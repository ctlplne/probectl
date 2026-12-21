// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// Preflight answers "will this work?" before anything is changed. It checks
// the controller, the bundle, the control plane, the API token's tenant and
// read access, and (over SSH, read-only) every Linux host in the plan.
type installChecks struct {
	w      io.Writer
	failed int
}

func (c *installChecks) ok(what string) { fmt.Fprintf(c.w, "  ok    %s\n", what) }

func (c *installChecks) fail(what, fix string) {
	c.failed++
	fmt.Fprintf(c.w, "  FAIL  %s\n        fix: %s\n", what, fix)
}

func (c *installChecks) note(what string) { fmt.Fprintf(c.w, "  note  %s\n", what) }

func (c *installChecks) tool(name, why string) {
	if _, err := exec.LookPath(name); err != nil {
		c.fail(name+" is not on PATH", "install "+name+" on this controller ("+why+")")
		return
	}
	c.ok(name + " found")
}

func installCmdPreflight(cfg Config, f *installFlags, stdout, stderr io.Writer) error {
	p, waves, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	checks := &installChecks{w: stdout}
	var all []installUnit
	paths := map[string]bool{}
	for _, wave := range waves {
		for _, u := range wave {
			all = append(all, u)
			paths[u.Path] = true
		}
	}
	fmt.Fprintln(stdout, "controller:")
	preflightController(checks, p, paths)
	b, err := reopenInstallBundle(p, stderr)
	if err != nil {
		checks.fail("deployment bundle: "+err.Error(), "extract the signed bundle again and re-run install plan")
	} else {
		checks.ok(fmt.Sprintf("bundle %s still matches its signed ledger", b.Version))
	}
	fmt.Fprintln(stdout, "control plane:")
	preflightControl(checks, cfg, p, f.dir, all)
	if f.tokens != "" {
		if tokens, err := installTokenDir(f); err != nil {
			checks.fail(err.Error(), "use a directory outside the plan")
		} else if _, statErr := os.Lstat(tokens); statErr == nil && requirePrivateInstallTokens(tokens) != nil {
			checks.fail("token directory is readable by others", "chmod 700 "+tokens)
		}
	}
	if f.hosts && paths["ansible"] && b != nil && checks.failed == 0 {
		fmt.Fprintln(stdout, "hosts (read-only checks over SSH):")
		st, err := loadInstallState(f.dir)
		if err != nil {
			return err
		}
		probe := &installState{Units: map[string]*installUnitState{}, Waves: map[string]*installWaveState{}}
		for name, s := range st.Units { // host checks must not change the rollout's recorded state
			copied := *s
			probe.Units[name] = &copied
		}
		run := &installRun{p: p, dir: f.dir, tokens: os.DevNull, b: b, st: probe, verbose: f.verbose, stdout: stdout, stderr: stderr}
		if err := run.ansible("preflight.yml", all, "preflight"); err != nil {
			checks.fail(err.Error(), "see the log named above")
		}
		for _, u := range all {
			if u.Path == "ansible" && probe.unit(u.Name).Status == unitFailed && st.unit(u.Name).Status != unitFailed {
				checks.failed++
			}
		}
	}
	if checks.failed > 0 {
		return fmt.Errorf("%d check(s) failed; nothing was changed", checks.failed)
	}
	fmt.Fprintf(stdout, "preflight passed; nothing was changed\nnext: probectl install approve --dir %s --wave 1\n", f.dir)
	return nil
}

func preflightController(checks *installChecks, p installPlan, paths map[string]bool) {
	if runtime.GOOS == "linux" {
		checks.ok("Linux deployment controller (" + runtime.GOARCH + ")")
	} else {
		checks.note("this controller is " + runtime.GOOS + "; the released installer is built for Linux")
	}
	checks.tool("cosign", "it verifies the bundle signature")
	if paths["ansible"] {
		checks.tool("ansible-playbook", "it deploys Linux hosts")
		checks.tool("ssh", "Ansible reaches hosts over SSH")
	}
	if paths["helm"] || p.Control.Environment == "kubernetes" {
		checks.tool("helm", "it deploys to Kubernetes")
		checks.tool("kubectl", "it reaches the cluster")
	}
	if paths["terraform"] {
		if _, err := exec.LookPath("terraform"); err != nil {
			if _, err := exec.LookPath("tofu"); err != nil {
				checks.note("neither terraform nor tofu is on PATH; you will need one to run the prepared cloud roots")
			}
		}
	}
	if paths["rmm"] {
		checks.note("RMM sites use the MSP-tier site script; your license must include the MSP entitlement")
	}
}

func preflightControl(checks *installChecks, cfg Config, p installPlan, dir string, units []installUnit) {
	open := Config{BaseURL: p.ControlURL, CAFile: filepath.Join(dir, "control-ca.pem")}
	if p.Control.Environment == "kubernetes" && !installControlReady(dir, p) {
		checks.note("the plan deploys the control plane itself; its checks run after: probectl install control")
		return
	}
	if err := newClient(open).do(http.MethodGet, "/readyz", nil, nil); err != nil {
		checks.fail("control plane is not ready at "+p.ControlURL+" with the plan's CA: "+err.Error(),
			"check control_url, the CA file, and that the control plane is up")
		return
	}
	checks.ok("control plane answers /readyz over HTTPS trusted by the plan's CA")
	if conn, err := net.DialTimeout("tcp", p.AgentAddress, 5*time.Second); err != nil {
		checks.note("the agent listener " + p.AgentAddress + " is not reachable from this controller; sites must still reach it")
	} else {
		_ = conn.Close()
		checks.ok("agent mTLS listener " + p.AgentAddress + " accepts connections")
	}
	c, _, err := installAPI(cfg, p, dir)
	if err != nil {
		checks.fail(err.Error(), "export PROBECTL_TENANT="+p.TenantID+" and a tenant operator token in PROBECTL_API_TOKEN")
		return
	}
	agents, err := listInstallAgents(c)
	if err != nil {
		checks.fail("the API token cannot read this tenant's agent registry: "+err.Error(), "use a token of tenant "+p.TenantID+" with agent.read and agent.write")
		return
	}
	checks.ok("API token reads tenant " + p.TenantID + "'s agent registry")
	for _, taken := range installNameConflicts(agents, units) {
		checks.fail(taken, "choose one of the two, then run preflight again")
	}
	if _, err := collectInstallEvidence(c, onePerSensor(units), time.Now()); err != nil {
		checks.fail("the API token cannot read the measurements that prove these sensors: "+err.Error(),
			"grant test.read (synthetic), flow.read (flow), topology.read (device, ebpf) as your telemetry needs")
		return
	}
	checks.ok("API token can read the evidence for every telemetry type in the plan")
}

func onePerSensor(units []installUnit) []installUnit {
	seen := map[string]bool{}
	var out []installUnit
	for _, u := range units {
		if !seen[u.Sensor] {
			seen[u.Sensor] = true
			out = append(out, u)
		}
	}
	return out
}

// installCmdUpgrade makes a new plan from a finished deployment for the
// version of the bundle in use. Sensor ids and bus lanes carry over, so every
// sensor keeps its identity and no new enrollment token is needed.
func installCmdUpgrade(_ Config, f *installFlags, stdout, stderr io.Writer) error {
	if f.from == "" || f.out == "" || f.bundle == "" {
		return installUsageError("upgrade needs --from OLD_DEPLOYMENT --out NEW_DEPLOYMENT and the new bundle")
	}
	old, err := readInstallPlan(filepath.Join(f.from, "plan.json"))
	if err != nil {
		return err
	}
	b, err := openInstallBundle(f.bundle, "", f.signer, stderr)
	if err != nil {
		return err
	}
	if b.Version == old.Version {
		return errors.New("that deployment already pins this bundle's version")
	}
	oldState, err := loadInstallState(f.from)
	if err != nil {
		return err
	}
	next := old
	next.Version, next.Control.ImageDigest = b.Version, ""
	if err := generateInstallPlan(next, f.from, f.out, b, f.signer); err != nil {
		return err
	}
	st, err := loadInstallState(f.out)
	if err != nil {
		return err
	}
	for name, s := range oldState.Units {
		if s.BusNamespace != "" {
			st.unit(name).BusNamespace = s.BusNamespace
			st.unit(name).BusBrokers = s.BusBrokers
		}
	}
	if err := st.save(f.out); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "upgrade plan %s -> %s created in %s; identities are kept, so no new tokens are needed\nnext: probectl install preflight --dir %s\n",
		old.Version, b.Version, f.out, f.out)
	return nil
}
