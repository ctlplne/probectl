// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// probectl install is the customer installation front door. One signed
// deployment bundle carries every input; one secret-free intent says which
// environment, sites and telemetry the customer wants. The installer picks the
// matching sensor programs and the existing deployment path for each (Ansible,
// Helm, Terraform or an RMM job), then rolls out in human-approved waves and
// proves every sensor with a fresh tenant-scoped connection and measurement.
//
// The plan contains public deployment intent, never credentials. A one-use
// enrollment token is minted per sensor into an owner-only directory outside
// the plan. The API token stays on the deployment controller.
type installPlan struct {
	Version         string         `json:"version"`
	TenantID        string         `json:"tenant_id"`
	ControlURL      string         `json:"control_url"`
	AgentAddress    string         `json:"agent_address"`
	ControlCAFile   string         `json:"control_ca_file"`
	Mode            string         `json:"mode"`
	BundleDirectory string         `json:"bundle_directory,omitempty"`
	BundleDigest    string         `json:"bundle_digest,omitempty"`
	SignerIdentity  string         `json:"signer_identity,omitempty"`
	HostCosign      bool           `json:"host_cosign,omitempty"`
	SitesFile       string         `json:"sites_file,omitempty"`
	Bus             *installBus    `json:"bus,omitempty"`
	Rollout         installRollout `json:"rollout,omitempty"`
	Control         installControl `json:"control"`
	Sites           []installSite  `json:"sites"`
}

// installBus names the brokers bus collectors publish to. Bus credentials are
// never part of a plan: the operator stages them on the host as a systemd
// drop-in from their own secret store, and preflight checks that it is there.
type installBus struct {
	Brokers       []string `json:"brokers"`
	CredentialsOn string   `json:"credentials,omitempty"` // "dropin" (default) | "none" for an unauthenticated lab bus
}

type installRollout struct {
	MaxFailedPercent *int `json:"max_failed_percent,omitempty"` // nil means the default 20; explicit zero stops after any failure
	VerifyMinutes    int  `json:"verify_minutes,omitempty"`     // how long to wait for evidence per wave
}

type installControl struct {
	Environment string `json:"environment"` // existing | kubernetes
	Chart       string `json:"chart,omitempty"`
	Values      string `json:"values,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Release     string `json:"release,omitempty"`
	KubeContext string `json:"kube_context,omitempty"`
	RootKeyOut  string `json:"root_key_out,omitempty"` // private operator custody; never in the cluster or plan directory
}

type installSite struct {
	Name               string             `json:"name"`
	Host               string             `json:"host,omitempty"`
	Environment        string             `json:"environment"`
	Telemetry          []string           `json:"telemetry,omitempty"`
	AgentID            string             `json:"agent_id,omitempty"`
	SensorIDs          map[string]string  `json:"sensor_ids,omitempty"`
	Target             string             `json:"target,omitempty"`
	TargetCAFile       string             `json:"target_ca_file,omitempty"`
	AllowPrivateTarget bool               `json:"allow_private_target,omitempty"`
	SSHUser            string             `json:"ssh_user,omitempty"`
	SSHPort            int                `json:"ssh_port,omitempty"`
	Device             *installDevice     `json:"device,omitempty"`
	Flow               *installFlow       `json:"flow,omitempty"`
	Kubernetes         *installKubernetes `json:"kubernetes,omitempty"`
	Cloud              *installCloud      `json:"cloud,omitempty"`
	RMM                *installRMM        `json:"rmm,omitempty"`
}

type installDevice struct {
	Address    string `json:"address"`
	Transport  string `json:"transport"`  // snmpv2c | snmpv3 | gnmi
	Credential string `json:"credential"` // NAME of a runtime secret reference, never the secret
}

type installFlow struct {
	AllowedSources []string `json:"allowed_sources"` // exporter CIDRs
}

type installKubernetes struct {
	KubeContext string `json:"kube_context"`
	Namespace   string `json:"namespace"`
	Release     string `json:"release"`
	Values      string `json:"values"` // names EXISTING Secrets for bus TLS/SASL
}

type installCloud struct {
	Region           string          `json:"region"`
	EnrollmentSecret string          `json:"enrollment_secret"` // cloud secret REFERENCE holding the join token
	Placement        json.RawMessage `json:"placement"`         // passed to the cloud module unchanged
	// AgentPackage installs the canary at first boot on a stock image
	// instead of a prepared one (blind test G5).
	AgentPackage *installAgentPackage `json:"agent_package,omitempty"`
}

// installAgentPackage is a verified release package: an HTTPS URL to the
// .deb or .rpm and that file's SHA-256.
type installAgentPackage struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type installRMM struct {
	Vendor string `json:"vendor"` // ninjaone | connectwise-rmm | datto-rmm
	SiteID string `json:"site_id"`
}

var (
	installVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	installUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	installName    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	installToken   = regexp.MustCompile(`^pjt_[0-9a-f]{64}$`)
	installDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

const installHelp = `probectl install — deploy the control plane and sensors from one signed bundle

  probectl install platforms                         what this installer can and cannot deploy
  probectl install bundle verify                     check the bundle signature and every file digest
  probectl install plan --file intent.json --out deployment
  probectl install preflight --dir deployment        check the controller, control plane and hosts
  probectl install status --dir deployment           waves, approvals, every sensor and its last error
  probectl install approve --dir deployment --wave 1 --reason "..." record a named human's go-ahead for a wave
  probectl install run --dir deployment --token-dir /private/enroll-tokens
  probectl install defer --dir deployment --unit NAME --reason "..."   take one sensor out of the rollout
  probectl install token --dir deployment --unit NAME --token-dir ...  replace one enrollment token
  probectl install upgrade --from deployment --out deployment-next     plan the same sites at the new bundle's version

Run it as ./probectl from the extracted bundle; otherwise pass --bundle DIR.
"run" resumes where the last run stopped: verified sensors are skipped, failed
ones are retried alone, and it stops at the first wave that is not approved.
The plan never contains a credential. Set PROBECTL_TENANT and
PROBECTL_API_TOKEN in the controller's private environment.

Single steps: control, mint, apply, verify (each takes --dir and, for sites, --wave).`

type installFlags struct {
	dir, tokens, file, out, bundle, by, reason, unit, signer, version, kind, from string
	wave                                                                          int
	hosts, verbose                                                                bool
}

func parseInstallFlags(args []string, stderr io.Writer) (*installFlags, bool) {
	f := &installFlags{}
	fs := flag.NewFlagSet("install "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.dir, "dir", "", "deployment directory")
	fs.IntVar(&f.wave, "wave", 0, "1-based rollout wave")
	fs.StringVar(&f.tokens, "token-dir", "", "owner-only directory for one-time enrollment tokens")
	fs.StringVar(&f.file, "file", "", "JSON installation intent")
	fs.StringVar(&f.out, "out", "", "new deployment directory")
	fs.StringVar(&f.bundle, "bundle", os.Getenv("PROBECTL_INSTALL_BUNDLE"), "extracted deployment bundle directory (env PROBECTL_INSTALL_BUNDLE)")
	fs.StringVar(&f.by, "by", os.Getenv("USER"), "the approving person")
	fs.StringVar(&f.reason, "reason", "", "why a wave is approved or a sensor is deferred")
	fs.StringVar(&f.unit, "unit", "", "one sensor, as named by install status")
	fs.StringVar(&f.signer, "signer-identity", "", "exact signing identity of a private build pipeline (default: the official release workflow)")
	fs.StringVar(&f.from, "from", "", "finished deployment directory to upgrade from")
	fs.StringVar(&f.version, "version", "", "release version (bundle seal)")
	fs.StringVar(&f.kind, "kind", "deploy", "bundle kind (bundle seal)")
	fs.BoolVar(&f.hosts, "hosts", true, "preflight: also check every Ansible host over SSH")
	fs.BoolVar(&f.verbose, "verbose", false, "show the deployment tool's full output")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return nil, false
	}
	return f, true
}

func cmdInstall(cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, installHelp)
		return 0
	}
	if args[0] == "platforms" {
		printInstallPlatforms(stdout)
		return 0
	}
	if args[0] == "bundle" {
		return cmdInstallBundle(args[1:], stdout, stderr)
	}
	f, ok := parseInstallFlags(args, stderr)
	if !ok {
		fmt.Fprintln(stderr, installHelp)
		return 2
	}
	handler, known := map[string]func(Config, *installFlags, io.Writer, io.Writer) error{
		"plan": installCmdPlan, "preflight": installCmdPreflight, "status": installCmdStatus,
		"approve": installCmdApprove, "defer": installCmdDefer, "token": installCmdToken,
		"run": installCmdRun, "control": installCmdControl, "mint": installCmdMint,
		"apply": installCmdApply, "verify": installCmdVerify, "upgrade": installCmdUpgrade,
	}[args[0]]
	if !known {
		fmt.Fprintln(stderr, installHelp)
		return 2
	}
	err := handler(cfg, f, stdout, stderr)
	var usage installUsageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &usage):
		fmt.Fprintf(stderr, "install %s: %v\n", args[0], err)
		return 2
	case errors.Is(err, errInstallWaiting):
		fmt.Fprintf(stderr, "install %s: %v\n", args[0], err)
		return 3
	}
	fmt.Fprintf(stderr, "install %s: %v\n", args[0], err)
	return 1
}

// installUsageError is a mistake in how the command was called (exit 2).
type installUsageError string

func (e installUsageError) Error() string { return string(e) }

// errInstallWaiting marks a rollout that stopped for a human or an external
// system, not for a fault (exit 3): an unapproved wave, or sensors handed to
// Terraform or an RMM whose evidence has not arrived yet.
var errInstallWaiting = errors.New("waiting")

func cmdInstallBundle(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "verify" && args[0] != "seal") {
		fmt.Fprintln(stderr, installHelp)
		return 2
	}
	f, ok := parseInstallFlags(append([]string{"bundle"}, args[1:]...), stderr)
	if !ok {
		return 2
	}
	if args[0] == "seal" {
		if f.dir == "" {
			fmt.Fprintln(stderr, "install bundle seal: --dir, --version and --kind are required")
			return 2
		}
		if err := sealInstallBundle(f.dir, f.version, f.kind); err != nil {
			fmt.Fprintf(stderr, "install bundle seal: %v\n", err)
			return 1
		}
		return 0
	}
	if f.bundle == "" {
		fmt.Fprintln(stderr, "install bundle verify: run ./probectl from the extracted bundle, or pass --bundle DIR")
		return 2
	}
	b, err := openInstallBundle(f.bundle, "", f.signer, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "install bundle verify: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "bundle verified: probectl %s (%s), %d files match the signed ledger, %d pinned images\n",
		b.Version, b.Kind, len(b.Files), len(b.Images))
	return 0
}

// loadInstallDeployment reads the plan of an existing deployment directory and
// expands it into waves of sensors.
func loadInstallDeployment(f *installFlags) (installPlan, [][]installUnit, error) {
	if f.dir == "" {
		return installPlan{}, nil, installUsageError("--dir is required")
	}
	p, err := readInstallPlan(filepath.Join(f.dir, "plan.json"))
	if err != nil {
		return p, nil, err
	}
	waves := installWaves(p)
	if f.wave < 0 || f.wave > len(waves) {
		return p, nil, installUsageError("wave is outside this plan")
	}
	return p, waves, nil
}

// installAPI returns the API client for a plan. The tenant in the environment
// must be the plan's tenant: a token for another tenant can never be used to
// enroll or verify this plan's sensors.
func installAPI(cfg Config, p installPlan, dir string) (*client, Config, error) {
	if cfg.Tenant != p.TenantID || cfg.Token == "" {
		return nil, cfg, installUsageError("PROBECTL_TENANT must equal the plan tenant and PROBECTL_API_TOKEN is required")
	}
	cfg.BaseURL, cfg.CAFile = p.ControlURL, filepath.Join(dir, "control-ca.pem")
	return newClient(cfg), cfg, nil
}

func installTokenDir(f *installFlags) (string, error) {
	if f.tokens == "" {
		return "", installUsageError("--token-dir is required")
	}
	planRoot, err := filepath.Abs(f.dir)
	if err != nil {
		return "", installUsageError("invalid plan directory")
	}
	tokenRoot, err := filepath.Abs(f.tokens)
	if err != nil || tokenRoot == planRoot || strings.HasPrefix(tokenRoot, planRoot+string(os.PathSeparator)) {
		return "", installUsageError("token directory must be outside the deployment plan")
	}
	return tokenRoot, nil
}

func readInstallPlan(path string) (installPlan, error) {
	var p installPlan
	data, err := os.ReadFile(path) // #nosec G304 -- operator-named intent or plan file
	if err != nil {
		return p, err
	}
	if len(data) > 4<<20 {
		return p, errors.New("plan exceeds 4 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // a token field must never silently enter the plan
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return p, errors.New("plan must contain one JSON object")
	}
	if p.SitesFile != "" {
		sites, err := readInstallSitesCSV(resolveInstallPath(filepath.Dir(path), p.SitesFile))
		if err != nil {
			return p, err
		}
		p.Sites, p.SitesFile = append(p.Sites, sites...), ""
	}
	if err := validateInstallPlan(p); err != nil {
		return p, err
	}
	return p, nil
}

func resolveInstallPath(base, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

func validateInstallPlan(p installPlan) error {
	if !installVersion.MatchString(p.Version) || !installUUID.MatchString(p.TenantID) {
		return errors.New("version must be a release number and tenant_id a UUID")
	}
	if p.Mode != "online" && p.Mode != "airgap" {
		return errors.New("mode must be online or airgap")
	}
	if err := validateInstallControl(p); err != nil {
		return err
	}
	u, err := url.Parse(p.ControlURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("control_url must be an HTTPS URL without credentials or a query string")
	}
	if !validInstallHostPort(p.AgentAddress) {
		return errors.New("agent_address must be the mTLS gRPC host:port without a URL scheme")
	}
	if p.ControlCAFile == "" || len(p.Sites) == 0 || len(p.Sites) > 1000 {
		return errors.New("control_ca_file and 1–1000 sites are required")
	}
	if p.Rollout.MaxFailedPercent != nil && (*p.Rollout.MaxFailedPercent < 0 || *p.Rollout.MaxFailedPercent > 100) ||
		p.Rollout.VerifyMinutes < 0 || p.Rollout.VerifyMinutes > 120 {
		return errors.New("rollout.max_failed_percent must be 0–100 and rollout.verify_minutes 0–120")
	}
	names, ids := map[string]bool{}, map[string]bool{}
	for _, s := range p.Sites {
		if !installName.MatchString(s.Name) || names[s.Name] {
			return fmt.Errorf("site %q: each site needs a unique safe name", s.Name)
		}
		names[s.Name] = true
		if err := validateInstallSite(p, s, ids); err != nil {
			return fmt.Errorf("site %s: %w", s.Name, err)
		}
	}
	return nil
}

func validateInstallControl(p installPlan) error {
	c := p.Control
	if c.Environment != "existing" && c.Environment != "kubernetes" {
		return errors.New("control.environment must be existing or kubernetes")
	}
	if c.Environment != "kubernetes" {
		return nil
	}
	if c.Values == "" || !installName.MatchString(c.Namespace) || !installName.MatchString(c.Release) ||
		c.KubeContext == "" || strings.ContainsAny(c.KubeContext, " \t\n\r") || !filepath.IsAbs(c.RootKeyOut) {
		return errors.New("kubernetes control requires a values file, namespace, release, kube_context and absolute root_key_out custody path")
	}
	if c.ImageDigest != "" && !installDigest.MatchString(c.ImageDigest) {
		return errors.New("control.image_digest must be sha256:<64 hex>; omit it to use the bundle's verified digest")
	}
	return nil
}

func validInstallHostPort(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || (net.ParseIP(host) == nil && !validInstallDNS(host)) {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func validInstallDNS(host string) bool {
	if len(host) > 253 || host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || !installName.MatchString(label) || strings.Contains(label, "_") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

func validInstallHTTPS(target string) bool {
	u, err := url.Parse(target)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

func validInstallCA(data []byte) error {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("must contain a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if !cert.IsCA || time.Now().After(cert.NotAfter) || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
		return errors.New("must be a valid, unexpired certificate authority")
	}
	return nil
}

// installWaves orders sites by name and stages them as a 5% canary, a 20%
// early wave and the rest, then expands each site into its sensors. A site's
// sensors always travel in the same wave.
func installWaves(p installPlan) [][]installUnit {
	ordered := append([]installSite(nil), p.Sites...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	first := (len(ordered) + 19) / 20
	second := (len(ordered) + 4) / 5
	if first+second > len(ordered) {
		second = len(ordered) - first
	}
	groups := [][]installSite{ordered[:first]}
	if second > 0 {
		groups = append(groups, ordered[first:first+second])
	}
	if first+second < len(ordered) {
		groups = append(groups, ordered[first+second:])
	}
	waves := make([][]installUnit, 0, len(groups))
	for _, group := range groups {
		var units []installUnit
		for _, site := range group {
			units = append(units, siteInstallUnits(site)...)
		}
		waves = append(waves, units)
	}
	return waves
}

func writeInstallJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func installPublicEnv() []string {
	var clean []string
	for _, variable := range os.Environ() {
		key, _, _ := strings.Cut(variable, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "PROBECTL_") {
			clean = append(clean, variable)
		}
	}
	return clean
}
