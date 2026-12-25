// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/backup"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Agent-enrollment operator CLI (Sprint 11, ADR docs/adr/agent-enrollment.md;
// founder decision: admin API + CLI both mint through the same service path).

// runAgentCAInit generates the agent CA hierarchy ONCE and prints the ROOT key
// for offline custody — it is never persisted (ADR decision 2).
func runAgentCAInit(ctx context.Context, db *store.DB, args []string) error {
	fs := flag.NewFlagSet("agent-ca init", flag.ContinueOnError)
	keyOut := fs.String("key-out", "", "write the root private key to this file (0600) instead of stdout")
	seal := fs.Bool("seal", false, "with -key-out: encrypt the file with the envelope key; backup-open opens it")
	printKey := fs.Bool("print-key", false, "print the root private key to stdout even when stdout is not a terminal (it will be stored wherever that output goes)")
	ifMissing := fs.Bool("if-missing", false, "succeed and change nothing when the agent CA already exists (for repeatable bootstrap one-shots)")
	years := fs.Int("years", 1, "lifetime of the issuing intermediate, in years; agents stop when it ends, unless `agent-ca renew` came before")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *years < 1 || *years > 10 {
		return errors.New("agent-ca init: -years must be between 1 and 10 (the root itself lives ten years)")
	}
	// DPR-136: refusing to overwrite the trust root is right, but a bootstrap
	// one-shot that has to run exactly once is not repeatable — a second
	// `compose up`, a re-applied Job or a re-run pipeline step fails on a
	// deployment that is already correct, and takes everything downstream of it
	// with it. The refusal stays the default; -if-missing is the `certgen
	// --if-missing` idiom for the automated caller, and it never overwrites.
	if *ifMissing {
		if initialized, err := enroll.CAInitialized(ctx, db.Pool()); err != nil {
			return err
		} else if initialized {
			fmt.Println("agent CA already initialized — left untouched (-if-missing)")
			return nil
		}
	}
	// DPR-121: "shown once, never stored" is true of the DATABASE, and it used
	// to depend entirely on how the command was run. Through `kubectl exec` the
	// key reaches the operator's terminal; through a Job, a Helm hook or a CI
	// step — the ordinary way to automate a bootstrap — the same bytes land in
	// the cluster's log store, readable by anyone with pods/log, with nothing
	// said about it. Writing a root CA private key to a log is exactly what
	// guardrail 6 forbids, so a non-terminal stdout now has to be asked for.
	if *keyOut == "" && !*printKey && !isTerminal(os.Stdout) {
		return errors.New("refusing to print the root CA private key to a non-terminal: it would be stored " +
			"wherever that output goes (a Job's pod log, a CI artifact, a shell redirect). " +
			"Use -key-out <file> to write it 0600 for offline custody, or -print-key if the destination " +
			"really is safe custody (a pipe into your vault)")
	}
	if *seal && *keyOut == "" {
		return errors.New("agent-ca init: -seal needs -key-out, the file to write")
	}
	var keys crypto.KeyProvider
	if *seal { // before anything is made: this key is shown once
		var err error
		if keys, err = backupKeyProvider(os.Getenv("PROBECTL_ENVELOPE_KEY_FILE"), cmp.Or(os.Getenv("PROBECTL_ENVELOPE_KEY_ID"), "file")); err != nil {
			return fmt.Errorf("agent-ca init: %w", err)
		}
	}
	rootKey, err := enroll.InitCAFor(ctx, db.Pool(), *years)
	if err != nil {
		return err
	}
	defer crypto.Zeroize(rootKey)
	// AUD-09: the CA mint is the highest-value credential op; record it in the
	// provider/system stream (deployment-global, no tenant) — never the key.
	if err := auditProviderOneShot(ctx, db.Pool(), "agent_ca.initialized", "agent-ca", nil); err != nil {
		return err
	}
	fmt.Printf("agent CA initialized: root (10y) -> issuing intermediate (%dy, sealed at rest)\n", *years)
	fmt.Println()
	if *seal {
		var file bytes.Buffer
		if err := backup.Seal(ctx, &file, bytes.NewReader(rootKey), keys); err != nil {
			return fmt.Errorf("encrypt root key: %w", err)
		}
		if err := os.WriteFile(*keyOut, file.Bytes(), 0o600); err != nil {
			return fmt.Errorf("write root key: %w", err)
		}
		fmt.Printf("ROOT CA PRIVATE KEY written to %s, encrypted with the envelope key (open it with backup-open).\n", *keyOut)
		fmt.Println("It is needed only to issue a future intermediate; runtime operation does not use it.")
		return nil
	}
	if *keyOut != "" {
		if err := os.WriteFile(*keyOut, rootKey, 0o600); err != nil {
			return fmt.Errorf("write root key: %w", err)
		}
		fmt.Printf("ROOT CA PRIVATE KEY written to %s (0600) — never stored anywhere else.\n", *keyOut)
		fmt.Println("Move it to offline custody (HSM, sealed envelope, offline vault) and delete the file.")
		fmt.Println("It is needed only to issue a future intermediate; runtime operation does not use it.")
		return nil
	}
	fmt.Println("ROOT CA PRIVATE KEY — shown ONCE, never stored. Move it to offline custody")
	fmt.Println("(HSM, sealed envelope, offline vault). It is needed only to issue a future")
	fmt.Println("intermediate; runtime operation does not use it.")
	fmt.Println()
	os.Stdout.Write(rootKey)
	return nil
}

// maxRootKeyBytes bounds the stdin read in `agent-ca renew`. An Ed25519 or
// P-256 root key PEM is a few hundred bytes; 64 KiB is room for a PEM with a
// long comment header and nothing like enough to be a mistake worth allocating.
const maxRootKeyBytes = 64 << 10

// readRootKey loads the offline root CA private key for `agent-ca renew`. The
// key is a private key: read it, use it, and never copy it anywhere else.
// Guardrail 6 — it is not logged, not echoed, not stored.
//
// DPR-191: "-" means stdin, the same way `agent-ca export -` means stdout.
// Without it this command was unrunnable on the image the chart ships. That
// image is distroless — no shell, no tar — so `kubectl cp` into it fails with
// `exec: "tar": executable file not found in $PATH`, and there is no other way
// to put a file inside the container. The workaround an operator would reach
// for, mounting the root key as a Secret, writes the offline root into etcd and
// onto every replica — precisely what keeping the root offline exists to
// prevent. `ir-key-install` learned this already; this command had not.
func readRootKey(path string, stdin io.Reader) ([]byte, error) {
	if path != "-" {
		key, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("agent-ca renew: read root key: %w", err)
		}
		return key, nil
	}
	if stdin == nil {
		return nil, errors.New("agent-ca renew: -root-key - was given but this process has no stdin")
	}
	key, err := io.ReadAll(io.LimitReader(stdin, maxRootKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("agent-ca renew: read root key from stdin: %w", err)
	}
	if len(key) == 0 {
		return nil, errors.New("agent-ca renew: -root-key - was given but stdin is empty; pipe the root key PEM in " +
			"(with kubectl, remember `exec -i`)")
	}
	if len(key) > maxRootKeyBytes {
		return nil, fmt.Errorf("agent-ca renew: the root key on stdin exceeds %d bytes — that is not a private key PEM", maxRootKeyBytes)
	}
	return key, nil
}

// runAgentCARenew issues a NEW signing intermediate from the offline root and
// supersedes the current one, keeping the old certificate until it expires.
//
// DPR-177: the shipped intermediate lives one year. The root that can replace
// it is deliberately offline, so the deployment cannot renew itself — and
// before this command there was no way for an operator to do it either. At the
// one-year mark enrollment and rotation start refusing, and the whole fleet
// stops within one SVID lifetime, quietly, because each agent keeps working
// until its own leaf expires.
func runAgentCARenew(ctx context.Context, db *store.DB, args []string, stdin io.Reader) error {
	fs := flag.NewFlagSet("agent-ca renew", flag.ContinueOnError)
	rootKeyFile := fs.String("root-key", "", "file holding the OFFLINE root CA private key printed by `agent-ca init`, or \"-\" to read it from stdin (required)")
	years := fs.Int("years", 1, "lifetime of the new issuing intermediate, in years")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rootKeyFile == "" {
		return errors.New("agent-ca renew: -root-key <file> is required — renewal is signed by the offline root, " +
			"which this deployment deliberately does not hold. Retrieve it from custody, run this, and put it back. " +
			"The shipped image has no shell and no tar, so `kubectl cp` cannot reach it: pipe the key in instead — " +
			"kubectl exec -i deploy/probectl -c control -- probectl-control agent-ca renew -root-key - < root.key")
	}
	if *years < 1 || *years > 10 {
		return errors.New("agent-ca renew: -years must be between 1 and 10 (the root itself lives ten years)")
	}
	rootKey, err := readRootKey(*rootKeyFile, stdin)
	if err != nil {
		return err
	}
	notAfter, err := enroll.RenewIntermediate(ctx, db.Pool(), rootKey, time.Duration(*years)*365*24*time.Hour)
	if err != nil {
		return err
	}
	// AUD-09: record the intermediate renewal in the provider/system stream.
	if err := auditProviderOneShot(ctx, db.Pool(), "agent_ca.renewed", "agent-ca", map[string]any{"not_after": notAfter.UTC().Format(time.RFC3339)}); err != nil {
		return err
	}
	fmt.Printf("agent CA renewed: new issuing intermediate valid until %s\n", notAfter.UTC().Format(time.RFC3339))
	fmt.Println("The superseded intermediate is kept until its own expiry, so agents holding a leaf")
	fmt.Println("it signed keep verifying and move onto the new chain at their next rotation —")
	fmt.Println("nothing needs re-enrolling.")
	fmt.Println()
	// DPR-194: saying nothing here was the whole bug. The renewal writes the
	// database; a RUNNING control plane adopts it on its next periodic re-read,
	// the same way `revoke-agent` reaches a running deployment. An operator who
	// is not told that reads the unchanged health check as a failed renewal.
	fmt.Println("Every running control-plane replica adopts it within 30 seconds, on the same periodic")
	fmt.Println("re-read that installs revocations — no restart, no rollout. Confirm it took:")
	fmt.Println("  GET /v1/diagnostics -> checks[agent_ca].detail names the NEW expiry")
	fmt.Println()
	fmt.Println("Next: re-export the trust bundle wherever it is pinned, then put the root key back")
	fmt.Println("in offline custody:")
	fmt.Println("  probectl-control agent-ca export /etc/probectl/agent-ca.crt")
	return nil
}

// isTerminal reports whether f is a character device — an interactive terminal
// rather than a pipe, a file or a container log.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// runAgentCAExport writes the agent CA trust bundle (root + intermediate
// PUBLIC certificates — never the sealed key) to a file, so an operator can
// point the control plane's PROBECTL_AGENT_TLS_CA_FILE at the pool that
// verifies enrolling agents. "-" writes to stdout. It needs no envelope key
// (public material only), so it works anywhere the database is reachable.
func runAgentCAExport(ctx context.Context, db *store.DB, args []string) error {
	if len(args) < 1 || args[0] == "" {
		return fmt.Errorf(`usage: probectl-control agent-ca export <file>   ("-" for stdout)`)
	}
	bundle, err := enroll.PublicBundle(ctx, db.Pool())
	if err != nil {
		return err
	}
	if args[0] == "-" {
		_, err := os.Stdout.Write(bundle)
		return err
	}
	if err := os.WriteFile(args[0], bundle, 0o644); err != nil {
		return fmt.Errorf("write agent CA bundle: %w", err)
	}
	fmt.Printf("agent CA trust bundle (root + intermediate) written to %s\n", args[0])
	fmt.Println("point the control plane's PROBECTL_AGENT_TLS_CA_FILE at this file so it verifies enrolling agents.")
	return nil
}

// runEnrollToken mints a one-time, tenant-scoped join token and prints it
// once, plus the server-certificate pin agents can use on first contact.
func runEnrollToken(ctx context.Context, cfg *config.Config, db *store.DB, args []string) error {
	fs := flag.NewFlagSet("enroll-token", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant UUID the token is scoped to (REQUIRED — the token names the tenant)")
	agentID := fs.String("agent", "", "optionally pin the enrolling agent's id")
	name := fs.String("name", "", "operator label for the token")
	ttl := fs.Duration("ttl", enroll.DefaultTokenTTL, "token validity window (maximum 24h)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tenant == "" {
		return fmt.Errorf("-tenant is required (the token, not the agent, names the tenant)")
	}
	effectiveTTL, err := enroll.EffectiveTokenTTL(*ttl)
	if err != nil {
		return err
	}
	svc, err := enroll.Load(ctx, db.Pool(), nil)
	if err != nil {
		return err
	}
	var display, id string
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(*tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		var mintErr error
		display, id, mintErr = svc.MintTokenScoped(ctx, sc, *agentID, *name, "cli", effectiveTTL)
		if mintErr != nil {
			return mintErr
		}
		// AUD-09: both receipts and the live credential commit together.
		return auditCredentialInTenantTx(ctx, sc, "agent.enroll_token_minted", id, map[string]any{"agent_pin": *agentID, "name": *name, "ttl": effectiveTTL.String()})
	}); err != nil {
		return err
	}
	fmt.Println("enrollment token (shown ONCE; single-use; expires", time.Now().Add(effectiveTTL).UTC().Format(time.RFC3339)+"):")
	fmt.Println()
	fmt.Println("  " + display)
	fmt.Println()
	fmt.Println("token id (for revocation):", id)
	if pin := serverCertPin(cfg.TLSCertFile); pin != "" {
		fmt.Println("server cert pin (give the agent --ca-pin for first contact):", pin)
	}
	fmt.Println()
	fmt.Println("on the agent host:")
	fmt.Println("  probectl-agent enroll --server https://<control-host>:8443 --expected-tenant <tenant-uuid> --ca-file <trusted-control-ca.pem> --token-stdin --dir /var/lib/probectl-agent/identity")
	fmt.Println("  Supply the one-use token on standard input from a private source; do not put it in a command argument.")
	return nil
}

// runRegisterCollector registers a bus-publishing collector or BMP router
// from a one-time enroll token and prints the minted UUID identity for it to
// stamp on its records (ARCH-011). Bus collectors authenticate to the broker;
// plane=bmp additionally signs the router-owned CSR and records the resulting
// SVID in the same authoritative identity registry.
func readCollectorJoinToken(input io.Reader) (string, error) {
	const maxInput = 128
	raw, err := io.ReadAll(io.LimitReader(input, maxInput+1))
	defer crypto.Zeroize(raw)
	if err != nil || len(raw) > maxInput {
		return "", errors.New("register-collector: could not read one join token from standard input")
	}
	token := bytes.TrimSpace(raw)
	value, ok := bytes.CutPrefix(token, []byte("pjt_"))
	if !ok || len(value) != 64 {
		return "", errors.New("register-collector: standard input did not contain one valid join token")
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", errors.New("register-collector: standard input did not contain one valid join token")
		}
	}
	return string(token), nil
}

func refuseCollectorTokenArg(args []string) error {
	for _, arg := range args {
		if arg == "--token" || arg == "-token" || strings.HasPrefix(arg, "--token=") || strings.HasPrefix(arg, "-token=") {
			return errors.New("register-collector: token in process arguments is refused; use -token-stdin")
		}
	}
	return nil
}

func runRegisterCollector(ctx context.Context, cfg *config.Config, db *store.DB, log *slog.Logger, args []string) error {
	if err := refuseCollectorTokenArg(args); err != nil {
		return err
	}
	fs := flag.NewFlagSet("register-collector", flag.ContinueOnError)
	tokenStdin := fs.Bool("token-stdin", false, "read the one-time enrollment token from standard input")
	plane := fs.String("plane", "", "collector plane: bgp | bmp | ebpf | flow | device | endpoint | entity (REQUIRED)")
	hostname := fs.String("hostname", "", "operator label / source host")
	csrFile := fs.String("csr", "", "CSR PEM file (required for plane=bmp or entity)")
	certOut := fs.String("cert-out", "", "write issued leaf+intermediate chain here")
	caOut := fs.String("ca-out", "", "write issuing trust bundle here")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*tokenStdin || *plane == "" {
		return fmt.Errorf("-token-stdin and -plane are required (mint a token with enroll-token)")
	}
	// docs/guardrails.md G7-6: keep the one-use secret out of argv, shell
	// history and ordinary process-list snapshots. Read and validate it before
	// any database or provider operation can consume the token.
	token, err := readCollectorJoinToken(os.Stdin)
	if err != nil {
		return err
	}
	var csrPEM string
	if *plane == "bmp" || *plane == "entity" {
		if *csrFile == "" || *certOut == "" || *caOut == "" {
			return fmt.Errorf("plane=%s requires -csr, -cert-out, and -ca-out", *plane)
		}
		raw, err := os.ReadFile(*csrFile)
		if err != nil {
			return fmt.Errorf("read collector CSR: %w", err)
		}
		csrPEM = string(raw)
	}
	svc, err := enroll.Load(ctx, db.Pool(), nil)
	if err != nil {
		return err
	}
	// DPR-081: the control-host CLI registers through the same quota seam as
	// the API; a licensed metering deployment refuses a collector past the
	// tenant's agent cap here too.
	if lic, lerr := control.BuildLicense(cfg, log); lerr == nil {
		attachQuotaChecker(lic, db.Pool())
	} else {
		log.Warn("register-collector: license unavailable, quota not enforced", "error", lerr.Error())
	}
	// AUD-09: audit the registration (agent id, never any key material) in the
	// tenant and provider streams, matching the register-collector API route.
	// The spent token, the registry row and both receipts are saved together.
	id, err := svc.RegisterCollector(ctx, token, *hostname, *plane, csrPEM, func(ctx context.Context, sc tenancy.Scope, issued enroll.Issued) error {
		return auditCredentialInTenantTx(ctx, sc, enroll.CollectorAuditAction(issued.Plane), issued.AgentID, map[string]any{"plane": issued.Plane, "hostname": *hostname})
	})
	if err != nil {
		return err
	}
	if id.Plane == "entity" {
		fmt.Println("additional evidence SVID issued for an existing collector:")
	} else {
		fmt.Println("collector registered. Configure the collector with:")
	}
	fmt.Println("  tenant_id:", id.TenantID)
	fmt.Println("  agent_id: ", id.AgentID)
	fmt.Println("  plane:    ", id.Plane)
	// DPR-049: agent-published planes publish on the tenant's namespaced lane.
	if ns, nerr := store.NewTenants(db.Pool()).BusNamespace(ctx, id.TenantID); nerr == nil {
		if env := collectorLaneEnv(id.Plane); env != "" {
			fmt.Println("  bus: {namespace: " + ns + "}   (" + env + "; required in the multi-tenant/regulated profiles, where the shared lane is refused)")
			if line := collectorBrokersLine(ctx, id.Plane, ns); line != "" {
				fmt.Println(line)
			}
		}
	}
	if id.SVID != nil {
		if err := os.WriteFile(*certOut, []byte(id.SVID.CertPEM), 0o600); err != nil {
			return fmt.Errorf("write collector certificate: %w", err)
		}
		if err := os.WriteFile(*caOut, []byte(id.SVID.CABundle), 0o644); err != nil {
			return fmt.Errorf("write collector trust bundle: %w", err)
		}
		fmt.Println("  spiffe_id:", id.SVID.SPIFFEID)
		fmt.Println("  serial:   ", id.SVID.Serial)
		fmt.Println("  cert:     ", *certOut)
		fmt.Println("  ca_bundle:", *caOut)
	}
	fmt.Println()
	switch id.Plane {
	case "bmp":
		fmt.Println("install the issued certificate with the CSR's existing private key on the BMP router;")
		fmt.Println("the listener admits only this exact registry-issued tenant/plane/serial identity.")
	case "entity":
		fmt.Println("install this certificate with the CSR's private key on the existing collector;")
		fmt.Println("it may call only SubmitEntityEvidence, and the bus identity remains unchanged.")
	default:
		fmt.Println("stamp agent_id on every record the collector publishes to the bus;")
		fmt.Println("the control plane verifies it against this registry row.")
	}
	return nil
}

// serverCertPin is the sha256 of the serving certificate (DER), hex — the
// first-contact pin printed alongside minted tokens (ADR decision 3).
func serverCertPin(certFile string) string {
	if certFile == "" {
		return ""
	}
	pin, err := crypto.CertificatePinFile(certFile)
	if err != nil {
		return ""
	}
	return pin
}

// runRevokeAgent persists an agent revocation from the CLI (Sprint 12,
// WIRE-003): the running control plane's periodic deny-list refresh (30s)
// picks it up; enrollment/rotation refuse the id immediately.
func runRevokeAgent(ctx context.Context, db *store.DB, args []string) error {
	fs := flag.NewFlagSet("revoke-agent", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant UUID the agent belongs to (REQUIRED)")
	agent := fs.String("agent", "", "agent id to revoke (REQUIRED)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tenant == "" || *agent == "" {
		return fmt.Errorf("usage: probectl-control revoke-agent -tenant <uuid> -agent <id>")
	}
	svc, err := enroll.Load(ctx, db.Pool(), nil)
	if err != nil {
		return err
	}
	// The identity, pre-tenant deny-list, source closures and both audit
	// receipts must either commit together or all roll back.
	serials, spiffeID, err := svc.RevokeWithAudit(ctx, *tenant, *agent, "cli", func(ctx context.Context, sc tenancy.Scope, serials []string, spiffeID string) error {
		return auditCredentialInTenantTx(ctx, sc, "agent.revoked", *agent, map[string]any{"spiffe_id": spiffeID, "live_serials": len(serials)})
	})
	if err != nil {
		return err
	}
	fmt.Printf("revoked %s (%s): %d live serial(s) denied; a running control plane refuses its handshakes within 30s; re-enrollment/rotation refused immediately\n",
		*agent, spiffeID, len(serials))
	return nil
}

// runRevokeEnrollToken cancels an UNREDEEMED join token early — the
// "kill that invitation" button. The id is the value `enroll-token` printed
// at mint time. A token that was already redeemed is immutable history (the
// agent exists now — revoking the AGENT is `revoke-agent`'s job); this
// command only voids invitations that nobody has used yet.
func runRevokeEnrollToken(ctx context.Context, db *store.DB, args []string) error {
	fs := flag.NewFlagSet("revoke-enroll-token", flag.ContinueOnError)
	id := fs.String("id", "", "token id to void (printed by enroll-token; REQUIRED)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return fmt.Errorf("usage: probectl-control revoke-enroll-token -id <token-id>")
	}
	revoked, _, err := store.NewEnrollTokens(db.Pool()).RevokeReturningTenantWithAudit(ctx, *id, func(ctx context.Context, sc tenancy.Scope) error {
		return auditCredentialInTenantTx(ctx, sc, "agent.enroll_token_revoked", *id, nil)
	})
	if err != nil {
		return err
	}
	if !revoked {
		return fmt.Errorf("no unredeemed token with id %s — it was already redeemed, already revoked, or never existed; nothing changed (a redeemed token's agent is revoked with revoke-agent)", *id)
	}
	fmt.Printf("voided enroll token %s: it can no longer be redeemed (it was single-use and expiring anyway — this just ends it early)\n", *id)
	return nil
}

// collectorLaneEnv names the collector's bus-namespace setting for its plane
// (DPR-049); BGP/BMP publish through the listener and analyzer instead.
// collectorBrokersLine tells the operator which brokers a collector of a
// pinned tenant must publish to: any other brokers would hold the tenant's
// records outside its residency plane (FX-48, F34).
func collectorBrokersLine(ctx context.Context, collectorPlane, namespace string) string {
	env := strings.TrimSuffix(collectorLaneEnv(collectorPlane), "_NAMESPACE") + "_BROKERS"
	residency, brokers, err := bus.LaneBrokers(ctx, namespace)
	switch {
	case err != nil:
		return "  bus brokers: unresolved (" + err.Error() + "); the control plane refuses this tenant's lanes until its residency plane accounts for the bus"
	case len(brokers) == 0:
		return ""
	default:
		return "  bus: {brokers: [" + strings.Join(brokers, ", ") + "]}   (" + env + "; residency plane " + residency + " runs this tenant's lanes on its own brokers: publish nowhere else)"
	}
}

func collectorLaneEnv(plane string) string {
	switch plane {
	case "flow":
		return "PROBECTL_FLOW_BUS_NAMESPACE"
	case "device":
		return "PROBECTL_DEVICE_BUS_NAMESPACE"
	case "endpoint":
		return "PROBECTL_ENDPOINT_BUS_NAMESPACE"
	case "ebpf":
		return "PROBECTL_EBPF_BUS_NAMESPACE"
	}
	return ""
}
