// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func installCmdStatus(_ Config, f *installFlags, stdout, _ io.Writer) error {
	p, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	return printInstallStatus(f.dir, p, waves, stdout)
}

func installCmdApprove(_ Config, f *installFlags, stdout, _ io.Writer) error {
	_, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	if f.wave < 1 {
		return installUsageError("approve needs --wave N")
	}
	if f.wave > len(waves) {
		return installUsageError(fmt.Sprintf("approve wave %d is outside this plan's %d waves", f.wave, len(waves)))
	}
	if err := approveInstallWave(f.dir, f.wave, waves, f.by, f.reason); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wave %d approved by %s (%d sensors)\n", f.wave, strings.TrimSpace(f.by), len(waves[f.wave-1]))
	return nil
}

func installCmdDefer(_ Config, f *installFlags, stdout, _ io.Writer) error {
	_, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	if err := deferInstallUnit(f.dir, waves, f.unit, f.by, f.reason); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s deferred by %s; it is NOT installed and install status keeps saying so\n", f.unit, strings.TrimSpace(f.by))
	return nil
}

func installCmdToken(cfg Config, f *installFlags, stdout, _ io.Writer) error {
	p, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	tokens, err := installTokenDir(f)
	if err != nil {
		return err
	}
	c, _, err := installAPI(cfg, p, f.dir)
	if err != nil {
		return err
	}
	for _, wave := range waves {
		for _, u := range wave {
			if u.Name != f.unit {
				continue
			}
			if !u.Spec.MTLS {
				return errors.New("that sensor is a bus collector; it has a registry identity, not an enrollment token")
			}
			_ = os.Remove(filepath.Join(tokens, u.Name))
			if err := mintInstallToken(c, cfg.Tenant, u, tokens); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "a fresh one-time enrollment token for %s is in the private token directory\n", u.Name)
			return nil
		}
	}
	return fmt.Errorf("no sensor named %q in this plan", f.unit)
}

func installCmdMint(cfg Config, f *installFlags, stdout, _ io.Writer) error {
	p, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	if f.wave < 1 {
		return installUsageError("mint needs --wave N")
	}
	tokens, err := installTokenDir(f)
	if err != nil {
		return err
	}
	c, _, err := installAPI(cfg, p, f.dir)
	if err != nil {
		return err
	}
	if err := prepareInstallIdentities(c, cfg.Tenant, f.dir, waves[f.wave-1], tokens); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "install mint wave %d: complete\n", f.wave)
	return nil
}

func installCmdVerify(cfg Config, f *installFlags, stdout, _ io.Writer) error {
	p, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	if f.wave < 1 {
		return installUsageError("verify needs --wave N")
	}
	c, _, err := installAPI(cfg, p, f.dir)
	if err != nil {
		return err
	}
	return finishInstallWave(c, f.dir, p, f.wave, waves[f.wave-1], stdout)
}

func installCmdApply(cfg Config, f *installFlags, stdout, stderr io.Writer) error {
	p, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	if f.wave < 1 {
		return installUsageError("apply needs --wave N")
	}
	return applyInstallWave(cfg, f, p, waves, f.wave, stdout, stderr)
}

// installCmdRun is the one command an operator repeats. It deploys the control
// plane if the plan asks for it, then walks the waves in order: finished ones
// are skipped, an unapproved one stops the run, and a wave with failures stops
// the run with each failure named.
func installCmdRun(cfg Config, f *installFlags, stdout, stderr io.Writer) error {
	p, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	if p.Control.Environment == "kubernetes" && !installControlReady(f.dir, p) {
		fmt.Fprintln(stdout, "control plane: deploying from the signed chart")
		if err := applyInstallControl(p, f.dir, stdout, stderr); err != nil {
			return err
		}
	}
	for i, units := range waves {
		st, err := loadInstallState(f.dir)
		if err != nil {
			return err
		}
		if st.waveDone(units) {
			continue
		}
		if !st.approved(i + 1) {
			fmt.Fprintf(stdout, "wave %d (%d sensors) is waiting for a human: probectl install approve --dir %s --wave %d\n", i+1, len(units), f.dir, i+1)
			return fmt.Errorf("%w for approval of wave %d", errInstallWaiting, i+1)
		}
		if err := applyInstallWave(cfg, f, p, waves, i+1, stdout, stderr); err != nil {
			return err
		}
	}
	fmt.Fprintln(stdout, "every wave is complete: each sensor is verified or was explicitly deferred")
	return nil
}

func mintInstallToken(c *client, tenant string, u installUnit, tokenDir string) error {
	path := filepath.Join(tokenDir, u.Name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- validated sensor name in the private token directory
	if err != nil {
		return err
	}
	token, err := requestInstallToken(c, tenant, u)
	if err == nil {
		_, err = io.WriteString(f, token+"\n")
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("could not mint or persist a tenant-bound enrollment token for %s", u.Name)
	}
	return nil
}

func requestInstallToken(c *client, tenant string, u installUnit) (string, error) {
	var response struct {
		Token    string `json:"token"`
		TenantID string `json:"tenant_id"`
	}
	err := c.do(http.MethodPost, "/v1/agents/enroll-tokens", map[string]any{
		"agent_id": u.ID, "name": u.Name, "ttl_seconds": 3600,
	}, &response)
	if err != nil {
		return "", err
	}
	if response.TenantID != tenant || !installToken.MatchString(response.Token) {
		return "", errors.New("enrollment API returned a token outside the expected tenant or format")
	}
	return response.Token, nil
}

func requirePrivateInstallTokens(tokenDir string) error {
	info, err := os.Lstat(tokenDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("token directory must be a real private directory (mode 0700)")
	}
	return nil
}

// prepareInstallIdentities gives each unproven sensor what its first
// connection needs. An mTLS sensor gets a one-use token file; a bus collector
// is registered now, because its token is redeemed by the control plane and
// never travels to a host. A sensor the registry has already seen keeps its
// identity, which is what makes an upgrade need no new tokens.
func prepareInstallIdentities(c *client, tenant, dir string, units []installUnit, tokenDir string) error {
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return err
	}
	if err := requirePrivateInstallTokens(tokenDir); err != nil {
		return err
	}
	st, err := loadInstallState(dir)
	if err != nil {
		return err
	}
	agents, err := listInstallAgents(c)
	if err != nil {
		return err
	}
	known := map[string]Agent{}
	for _, a := range agents {
		known[strings.ToLower(a.ID)] = a
	}
	if taken := installNameConflicts(agents, units); len(taken) > 0 {
		return fmt.Errorf("nothing was changed: %s", strings.Join(taken, "; "))
	}
	for _, u := range units {
		s := st.unit(u.Name)
		if s.Status == unitVerified || s.Status == unitDeferred {
			continue
		}
		existing, exists := known[strings.ToLower(u.ID)]
		if !u.Spec.MTLS {
			if exists || s.BusNamespace != "" {
				continue
			}
			if s.BusNamespace, s.BusBrokers, err = registerInstallCollector(c, tenant, u); err != nil {
				return err
			}
			if err := st.save(dir); err != nil {
				return err
			}
			continue
		}
		if err := ensureInstallToken(c, tenant, u, tokenDir, exists && existing.LastSeenAt != nil); err != nil {
			return err
		}
	}
	return nil
}

func ensureInstallToken(c *client, tenant string, u installUnit, tokenDir string, enrolled bool) error {
	path := filepath.Join(tokenDir, u.Name)
	info, err := os.Lstat(path)
	switch {
	case os.IsNotExist(err):
		if enrolled {
			return nil // the host already holds this identity; the role keeps it
		}
		return mintInstallToken(c, tenant, u, tokenDir)
	case err != nil:
		return err
	case !info.Mode().IsRegular() || info.Mode().Perm() != 0o600:
		return errors.New("an existing enrollment token file is not private and regular")
	}
	value, err := os.ReadFile(path) // #nosec G304 -- validated sensor name in the private token directory
	if err != nil || !installToken.MatchString(strings.TrimSpace(string(value))) {
		return errors.New("an existing enrollment token file is invalid; remove it before minting a replacement")
	}
	if !enrolled && time.Since(info.ModTime()) > 50*time.Minute {
		// The token was never redeemed and has (nearly) expired: replace it,
		// so a retry an hour later does not fail on a dead token.
		if err := os.Remove(path); err != nil {
			return err
		}
		return mintInstallToken(c, tenant, u, tokenDir)
	}
	return nil // a repeat run never overwrites a possibly redeemed token
}

// registerInstallCollector registers a bus collector under its planned id and
// returns the tenant's bus lane, with its residency plane's brokers when the
// tenant is pinned to a plane that has its own. The one-use token is minted
// and consumed in this process and is never written anywhere.
func registerInstallCollector(c *client, tenant string, u installUnit) (string, []string, error) {
	token, err := requestInstallToken(c, tenant, u)
	if err != nil {
		return "", nil, fmt.Errorf("could not mint a registration token for %s: %w", u.Name, err)
	}
	var response struct {
		TenantID string `json:"tenant_id"`
		AgentID  string `json:"agent_id"`
		Config   struct {
			YAML map[string]any `json:"yaml"`
		} `json:"config"`
	}
	body := map[string]any{"token": token, "plane": u.Spec.Plane, "hostname": u.Name}
	if err := c.do(http.MethodPost, "/v1/collectors/register", body, &response); err != nil {
		return "", nil, fmt.Errorf("could not register collector %s: %w", u.Name, err)
	}
	if response.TenantID != tenant || !strings.EqualFold(response.AgentID, u.ID) {
		return "", nil, fmt.Errorf("collector %s was registered outside the expected tenant or id", u.Name)
	}
	namespace := "-" // registered; this tenant has no namespaced bus lane
	var brokers []string
	if bus, ok := response.Config.YAML["bus"].(map[string]any); ok {
		if ns, ok := bus["namespace"].(string); ok && ns != "" {
			namespace = ns
		}
		listed, _ := bus["brokers"].([]any)
		for _, b := range listed {
			if broker, ok := b.(string); ok && broker != "" {
				brokers = append(brokers, broker)
			}
		}
	}
	return namespace, brokers, nil
}

func installAttemptUnits(st *installState, units []installUnit) []installUnit {
	var attempt []installUnit
	for _, u := range units {
		if s := st.unit(u.Name).Status; s == unitPending || s == unitFailed {
			attempt = append(attempt, u)
		}
	}
	return attempt
}

// applyInstallWave deploys the unproven sensors of one approved wave and then
// requires evidence for each. It is safe to repeat.
func applyInstallWave(cfg Config, f *installFlags, p installPlan, waves [][]installUnit, wave int, stdout, stderr io.Writer) error {
	units := waves[wave-1]
	st, err := loadInstallState(f.dir)
	if err != nil {
		return err
	}
	if wave > 1 && !st.waveDone(waves[wave-2]) {
		return errors.New("the previous wave has not passed: every sensor in it must be verified or deferred first")
	}
	if !st.approved(wave) {
		return fmt.Errorf("wave %d is not approved: probectl install approve --dir %s --wave %d", wave, f.dir, wave)
	}
	if p.Control.Environment == "kubernetes" && !installControlReady(f.dir, p) {
		return errors.New("install the signed Kubernetes control plane before applying site waves")
	}
	tokens, err := installTokenDir(f)
	if err != nil {
		return err
	}
	c, cfg, err := installAPI(cfg, p, f.dir)
	if err != nil {
		return err
	}
	b, err := reopenInstallBundle(p, stderr)
	if err != nil {
		return err
	}
	attempt := installAttemptUnits(st, units)
	fmt.Fprintf(stdout, "wave %d: %d sensors, %d to deploy, %d already done\n", wave, len(units), len(attempt), len(units)-len(attempt)-st.counts(units)[unitInstalled])
	if len(attempt) > 0 {
		if err := prepareInstallIdentities(c, cfg.Tenant, f.dir, attempt, tokens); err != nil {
			return err
		}
		if st, err = loadInstallState(f.dir); err != nil { // registration recorded bus lanes
			return err
		}
		now := time.Now().UTC()
		for _, u := range attempt {
			s := st.unit(u.Name)
			s.Attempts, s.Started, s.Status, s.LastError = s.Attempts+1, now, unitPending, ""
		}
		if err := st.save(f.dir); err != nil {
			return err
		}
		run := &installRun{p: p, dir: f.dir, wave: wave, tokens: tokens, b: b, st: st, verbose: f.verbose, stdout: stdout, stderr: stderr}
		if err := run.deploy(attempt); err != nil {
			return err
		}
	}
	verdict := finishInstallWave(c, f.dir, p, wave, units, stdout)
	removeSettledInstallTokens(f.dir, tokens, units)
	return verdict
}

// removeSettledInstallTokens deletes the one-time enrollment tokens that have
// no further use on the controller's disk. A verified sensor holds its own
// identity, so its token is spent. A deferred sensor is out of the rollout, so
// its token would otherwise sit unused until it expired; `install token` mints
// a fresh one if the site is brought back. A failed or pending sensor keeps
// its token for the retry.
func removeSettledInstallTokens(dir, tokens string, units []installUnit) {
	st, err := loadInstallState(dir)
	if err != nil {
		return
	}
	for _, u := range units {
		if s := st.unit(u.Name).Status; s == unitVerified || s == unitDeferred {
			_ = os.Remove(filepath.Join(tokens, u.Name))
		}
	}
}

// finishInstallWave verifies a wave and turns its state into one verdict.
func finishInstallWave(c *client, dir string, p installPlan, wave int, units []installUnit, stdout io.Writer) error {
	fmt.Fprintf(stdout, "wave %d: waiting for a fresh tenant-scoped connection and measurement from each sensor\n", wave)
	if _, err := verifyInstallUnits(c, dir, p, units, true, stdout); err != nil {
		return err
	}
	st, err := loadInstallState(dir)
	if err != nil {
		return err
	}
	counts := st.counts(units)
	var failed []string
	for _, u := range units {
		if s := st.unit(u.Name); s.Status == unitFailed {
			failed = append(failed, fmt.Sprintf("  %s (%s): %s", u.Name, u.Site.Host, s.LastError))
		}
	}
	sort.Strings(failed)
	fmt.Fprintf(stdout, "wave %d: %d verified, %d failed, %d deferred, %d waiting on an external deployment\n",
		wave, counts[unitVerified], counts[unitFailed], counts[unitDeferred], counts[unitInstalled]+counts[unitPending])
	switch {
	case len(failed) > 0:
		fmt.Fprintln(stdout, strings.Join(failed, "\n"))
		return fmt.Errorf("wave %d has %d failed sensor(s); fix each and run again (only they are retried), or defer one with: probectl install defer", wave, len(failed))
	case !st.waveDone(units):
		return fmt.Errorf("%w for evidence from sensors handed to Terraform or an RMM; run again after they are deployed", errInstallWaiting)
	}
	fmt.Fprintf(stdout, "install wave %d: complete\n", wave)
	return nil
}

type installRun struct {
	p              installPlan
	dir            string
	wave           int
	tokens         string
	b              *installBundle
	st             *installState
	verbose        bool
	stdout, stderr io.Writer
}

// deploy sends each sensor down its environment's path and records the
// outcome per sensor. A path that fails for one host does not stop the others.
func (r *installRun) deploy(units []installUnit) error {
	byPath := map[string][]installUnit{}
	for _, u := range units {
		byPath[u.Path] = append(byPath[u.Path], u)
	}
	if hosts := byPath["ansible"]; len(hosts) > 0 {
		if err := r.ansible("install.yml", hosts, "install"); err != nil {
			return err
		}
	}
	for _, u := range byPath["helm"] {
		r.record(u, r.helm(u))
	}
	for _, u := range byPath["terraform"] {
		r.record(u, r.terraformKit(u))
	}
	for _, u := range byPath["rmm"] {
		r.record(u, r.rmmKit(u))
	}
	return r.st.save(r.dir)
}

func (r *installRun) record(u installUnit, err error) {
	s := r.st.unit(u.Name)
	if err != nil {
		s.Status, s.LastError = unitFailed, err.Error()
		fmt.Fprintf(r.stdout, "  %s: FAILED: %v\n", u.Name, err)
		return
	}
	s.Status = unitInstalled
}

type installHostResult struct {
	OK   bool   `json:"ok"`
	Task string `json:"task"`
	Msg  string `json:"msg"`
}

// ansible runs one playbook over a set of sensors. The play writes one small
// result file per host on the controller, which is how a failure is tied to
// its host and its step without parsing tool output.
func (r *installRun) ansible(playbook string, units []installUnit, label string) error {
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		return errors.New("ansible-playbook is required on the deployment controller for Linux hosts")
	}
	// Ansible runs inside the deployment directory, so every path handed to
	// it is absolute: a relative --dir must mean the same place to both.
	abs, err := filepath.Abs(r.dir)
	if err != nil {
		return err
	}
	tokens, err := filepath.Abs(r.tokens)
	if err != nil {
		return err
	}
	inventory, err := installInventory(r.p, abs, units, r.st, r.b)
	if err != nil {
		return err
	}
	stamp := fmt.Sprintf("wave-%d-%s-%s", r.wave, label, time.Now().UTC().Format("20060102T150405.000000Z"))
	results := filepath.Join(abs, "results", stamp)
	if err := os.MkdirAll(results, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(r.dir, "logs"), 0o700); err != nil {
		return err
	}
	inventoryPath := filepath.Join(abs, fmt.Sprintf("wave-%d.inventory.json", r.wave))
	if err := writeInstallJSON(inventoryPath, inventory); err != nil {
		return err
	}
	budget := 20
	if r.p.Rollout.MaxFailedPercent != nil {
		budget = *r.p.Rollout.MaxFailedPercent
	}
	// A batch is a quarter of the wave but never fewer than ten hosts, so one
	// dead host in a small wave cannot stop the hosts beside it.
	batch := (len(units) + 3) / 4
	if batch < 10 {
		batch = 10
	}
	extra, err := json.Marshal(map[string]any{"probectl_install_results_dir": results, "probectl_install_max_failed_percent": budget, "probectl_install_batch": batch})
	if err != nil {
		return err
	}
	logPath := filepath.Join(r.dir, "logs", stamp+".log")
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- generated name in the deployment directory
	if err != nil {
		return err
	}
	defer logFile.Close()
	command := exec.Command("ansible-playbook", "-i", inventoryPath, "-e", string(extra), playbook) // #nosec G204 -- fixed executable, generated arguments
	command.Dir = abs
	command.Env = append(installPublicEnv(), "PROBECTL_ENROLL_TOKEN_DIR="+tokens, "ANSIBLE_RETRY_FILES_ENABLED=0", "ANSIBLE_NOCOLOR=1")
	if os.Getenv("ANSIBLE_FORKS") == "" {
		command.Env = append(command.Env, "ANSIBLE_FORKS=10")
	}
	var out io.Writer = logFile
	if r.verbose {
		out = io.MultiWriter(logFile, r.stdout)
	}
	command.Stdout, command.Stderr = out, out
	fmt.Fprintf(r.stdout, "  %s: running Ansible on %d host(s); full log: %s\n", label, len(units), logPath)
	done := make(chan error, 1)
	go func() { done <- command.Run() }()
	runErr := r.watch(done, results, len(units))
	_ = logFile.Sync()
	transcript, _ := os.ReadFile(logPath) // #nosec G304 -- the log this run just wrote
	failed := 0
	for _, u := range units {
		s := r.st.unit(u.Name)
		res, err := readInstallHostResult(filepath.Join(results, u.Name+".json"))
		switch {
		case err != nil && bytes.Contains(transcript, []byte("fatal: ["+u.Name+"]: UNREACHABLE!")):
			s.Status, s.LastError = unitFailed, "unreachable over SSH from this controller; check the host is up, its address and the SSH key (details: "+logPath+")"
		case err != nil:
			s.Status, s.LastError = unitFailed, fmt.Sprintf("not attempted: the run stopped before this host because more than %d%% of a batch had failed; fix those hosts and run again", budget)
		case !res.OK:
			s.Status, s.LastError = unitFailed, installFirstLine(res.Task+": "+res.Msg)+" (details: "+logPath+")"
		case label == "install":
			s.Status = unitInstalled
		}
		if s.Status == unitFailed {
			failed++
			fmt.Fprintf(r.stdout, "  %s (%s): FAILED: %s\n", u.Name, u.Site.Host, s.LastError)
		}
	}
	if runErr != nil && failed == 0 {
		return fmt.Errorf("ansible-playbook failed before any host reported; see %s", logPath)
	}
	fmt.Fprintf(r.stdout, "  %s: %d ok, %d failed\n", label, len(units)-failed, failed)
	return nil
}

func (r *installRun) watch(done <-chan error, results string, total int) error {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ticker.C:
			entries, _ := os.ReadDir(results)
			fmt.Fprintf(r.stdout, "  ... %d of %d host(s) finished\n", len(entries), total)
		}
	}
}

func readInstallHostResult(path string) (installHostResult, error) {
	var res installHostResult
	data, err := os.ReadFile(path) // #nosec G304 -- generated name in the deployment directory
	if err != nil {
		return res, err
	}
	return res, json.Unmarshal(data, &res)
}

// installFirstLine keeps a host's failure to the one line that names it; the
// tool's full explanation stays in the log.
func installFirstLine(msg string) string {
	msg = strings.TrimSpace(msg)
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = strings.TrimSpace(msg[:i])
	}
	return msg
}

// installNameConflicts finds sensors whose name another identity already holds
// in this tenant. The control plane refuses a second agent of the same name,
// so deploying one would install a sensor that can never register; saying so
// before anything changes is the only useful place to say it.
func installNameConflicts(agents []Agent, units []installUnit) []string {
	byName := map[string]Agent{}
	for _, a := range agents {
		byName[a.Name] = a
	}
	var taken []string
	for _, u := range units {
		if a, ok := byName[u.Name]; ok && !strings.EqualFold(a.ID, u.ID) {
			taken = append(taken, fmt.Sprintf("%s is already registered in this tenant as agent %s: set that agent_id on the site to keep it, or delete the old agent first (Agents page, or DELETE /v1/agents/%s)", u.Name, a.ID, a.ID))
		}
	}
	return taken
}
