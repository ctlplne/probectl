// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/ctlplne/probectl/internal/crypto"
)

const (
	installRolePrefix     = "packaging/ansible/roles/probectl_agents/"
	installPlaybookPrefix = "packaging/ansible/playbooks/"
	installHostPackages   = "/var/cache/probectl/packages"
)

func installCmdPlan(_ Config, f *installFlags, stdout, stderr io.Writer) error {
	if f.file == "" || f.out == "" {
		return installUsageError("plan needs --file intent.json and --out DIR")
	}
	if f.bundle == "" {
		return installUsageError("run ./probectl from the extracted bundle, or pass --bundle DIR")
	}
	p, err := readInstallPlan(f.file)
	if err != nil {
		return err
	}
	b, err := openInstallBundle(f.bundle, p.Version, f.signer, stderr)
	if err != nil {
		return err
	}
	if err := generateInstallPlan(p, filepath.Dir(f.file), f.out, b, f.signer); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "bundle verified: probectl %s, %d files match the signed ledger\n", b.Version, len(b.Files))
	fmt.Fprintf(stdout, "created secret-free plan in %s\n\n", f.out)
	planned, err := readInstallPlan(filepath.Join(f.out, "plan.json"))
	if err != nil {
		return err
	}
	if err := printInstallStatus(f.out, planned, installWaves(planned), stdout); err != nil {
		return err
	}
	// Preflight checks every site's route to the control plane and the API
	// token's scope, so on a plan that deploys the control plane it can pass
	// only once that control plane is up and its first token exists.
	if planned.Control.Environment == "kubernetes" {
		fmt.Fprintf(stdout, "first: probectl install control --dir %s deploys the control plane\n", f.out)
		fmt.Fprintf(stdout, "then: create the first admin and an API token on it (docs/ops/install-front-door.md, \"Deploy the control plane\")\n")
	}
	fmt.Fprintf(stdout, "before approving: probectl install preflight --dir %s\n", f.out)
	return nil
}

// installPackages lists the four package files of one sensor program.
func installPackages(program, version string) []string {
	return []string{
		"packages/probectl-" + program + "_" + version + "_amd64.deb",
		"packages/probectl-" + program + "_" + version + "_arm64.deb",
		"packages/probectl-" + program + "-" + version + "-1.x86_64.rpm",
		"packages/probectl-" + program + "-" + version + "-1.aarch64.rpm",
	}
}

// installBundleNeeds lists the bundle files a plan will use, so a bundle that
// lacks one is refused at planning time and not halfway through a wave.
func installBundleNeeds(p installPlan) []string {
	need := map[string]bool{}
	for _, wave := range installWaves(p) {
		for _, u := range wave {
			switch u.Path {
			case "ansible":
				for _, pkg := range installPackages(u.Spec.Program, p.Version) {
					need[pkg] = true
					need[pkg+".sigstore.json"] = true // staged beside the package as its offline proof
				}
				need[installRolePrefix+"tasks/main.yml"] = true
				need[installPlaybookPrefix+"install.yml"] = true
				need[installPlaybookPrefix+"preflight.yml"] = true
			case "helm":
				need["charts/probectl-agent-"+p.Version+".tgz"] = true
			case "terraform":
				need["terraform/modules/vantage-"+u.Site.Environment+"/main.tf"] = true
				need["terraform/modules/vantage-bootstrap/main.tf"] = true
			case "rmm":
				need["rmm/install-linux.sh"] = true
			}
		}
	}
	if p.Control.Environment == "kubernetes" {
		need["charts/probectl-"+p.Version+".tgz"] = true
	}
	list := make([]string, 0, len(need))
	for path := range need {
		list = append(list, path)
	}
	return list
}

func newInstallUUID() (string, error) {
	raw, err := crypto.Default.Random(16)
	if err != nil {
		return "", err
	}
	raw[6], raw[8] = raw[6]&0x0f|0x40, raw[8]&0x3f|0x80 // RFC 9562 version 4
	h := hex.EncodeToString(raw)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// assignInstallIDs gives every sensor without one a fresh agent UUID, so a
// customer with a hundred sites does not have to invent a hundred ids.
func assignInstallIDs(p *installPlan) error {
	for i := range p.Sites {
		s := &p.Sites[i]
		for _, t := range siteTelemetry(*s) {
			current := s.SensorIDs[t]
			if t == "synthetic" {
				current = s.AgentID
			}
			if current != "" {
				continue
			}
			id, err := newInstallUUID()
			if err != nil {
				return err
			}
			if t == "synthetic" {
				s.AgentID = id
				continue
			}
			if s.SensorIDs == nil {
				s.SensorIDs = map[string]string{}
			}
			s.SensorIDs[t] = id
		}
	}
	return nil
}

func readInstallCA(base, path, label string) ([]byte, error) {
	data, err := os.ReadFile(resolveInstallPath(base, path)) // #nosec G304 -- operator-named public CA
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if err := validInstallCA(data); err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	return data, nil
}

func generateInstallPlan(p installPlan, base, out string, b *installBundle, signer string) error {
	if p.Mode == "airgap" && p.Control.Environment == "kubernetes" && b.Kind != "airgap" {
		return errors.New("an air-gap Kubernetes control plane needs the air-gap bundle, which carries the image archives")
	}
	for _, need := range installBundleNeeds(p) {
		if !b.has(need) {
			return fmt.Errorf("this bundle does not carry %s, which the plan needs", need)
		}
	}
	ca, err := readInstallCA(base, p.ControlCAFile, "control CA")
	if err != nil {
		return err
	}
	probeCAs := map[string][]byte{}
	for _, site := range p.Sites {
		if site.TargetCAFile == "" {
			continue
		}
		data, err := readInstallCA(base, site.TargetCAFile, "site "+site.Name+" target CA")
		if err != nil {
			return err
		}
		probeCAs[site.Name] = data
	}
	if err := assignInstallIDs(&p); err != nil {
		return err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	if p.Control.Environment == "kubernetes" {
		if p.Control.RootKeyOut == out || strings.HasPrefix(p.Control.RootKeyOut, out+string(os.PathSeparator)) {
			return errors.New("root_key_out must be outside the deployment plan")
		}
		p.Control.Values = resolveInstallPath(base, p.Control.Values)
		if _, err := os.Stat(p.Control.Values); err != nil {
			return errors.New("kubernetes values file is missing")
		}
		p.Control.Chart = "charts/probectl-" + p.Version + ".tgz"
	}
	for i := range p.Sites {
		if k := p.Sites[i].Kubernetes; k != nil {
			k.Values = resolveInstallPath(base, k.Values)
			if _, err := os.Stat(k.Values); err != nil {
				return fmt.Errorf("site %s: kubernetes values file is missing", p.Sites[i].Name)
			}
		}
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return fmt.Errorf("new deployment directory: %w", err)
	}
	rollback := true
	defer func() {
		if rollback {
			_ = os.RemoveAll(out)
		}
	}()
	if err := copyInstallBundleTree(b, installRolePrefix, filepath.Join(out, "roles", "probectl_agents")); err != nil {
		return err
	}
	if err := copyInstallBundleTree(b, installPlaybookPrefix, out); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "control-ca.pem"), ca, 0o644); err != nil { // #nosec G306 -- public CA
		return err
	}
	p.ControlCAFile = "control-ca.pem"
	for i, site := range p.Sites {
		data, ok := probeCAs[site.Name]
		if !ok {
			continue
		}
		if err := os.MkdirAll(filepath.Join(out, "probe-ca"), 0o755); err != nil { // #nosec G301 -- public CAs
			return err
		}
		name := site.Name + ".pem"
		if err := os.WriteFile(filepath.Join(out, "probe-ca", name), data, 0o644); err != nil { // #nosec G306 -- public CA
			return err
		}
		p.Sites[i].TargetCAFile = filepath.Join("probe-ca", name)
	}
	p.BundleDirectory, p.SignerIdentity = b.dir, signer
	if p.BundleDigest, err = b.ledgerDigest(); err != nil {
		return err
	}
	if err := writeInstallJSON(filepath.Join(out, "plan.json"), p); err != nil {
		return err
	}
	rollback = false
	return nil
}

// copyInstallBundleTree copies the verified files under one bundle prefix. It
// re-checks each against the signed ledger as it copies.
func copyInstallBundleTree(b *installBundle, prefix, to string) error {
	copied := 0
	for _, f := range b.Files {
		if !strings.HasPrefix(f.Path, prefix) {
			continue
		}
		if err := b.verifyFiles(f.Path); err != nil {
			return err
		}
		data, err := os.ReadFile(b.path(f.Path))
		if err != nil {
			return err
		}
		dst := filepath.Join(to, filepath.FromSlash(strings.TrimPrefix(f.Path, prefix)))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { // #nosec G301 -- public role files
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil { // #nosec G306 -- public role files
			return err
		}
		copied++
	}
	if copied == 0 {
		return fmt.Errorf("bundle carries nothing under %s", prefix)
	}
	return nil
}

// reopenInstallBundle is called by every step that uses bundle files after
// planning. The ledger must be the exact one the plan was made from, and its
// signature must still verify.
func reopenInstallBundle(p installPlan, stderr io.Writer) (*installBundle, error) {
	b, err := readInstallBundleManifest(p.BundleDirectory)
	if err != nil {
		return nil, err
	}
	digest, err := b.ledgerDigest()
	if err != nil {
		return nil, err
	}
	if b.Version != p.Version || digest != p.BundleDigest {
		return nil, errors.New("the deployment bundle changed after this plan was made; verify the bundle and create a new plan")
	}
	if err := verifyInstallBundleSignature(b.dir, b.Version, p.SignerIdentity, stderr); err != nil {
		return nil, err
	}
	return b, nil
}

// installInventory renders the Ansible inventory for a set of sensors. Every
// value is public. The enrollment token is a lookup resolved on the controller
// at run time; the API token is not referenced at all, because the controller
// does the control-plane verification itself.
func installInventory(p installPlan, dir string, units []installUnit, st *installState, b *installBundle) (map[string]any, error) {
	hosts := map[string]any{}
	for _, u := range units {
		if u.Path != "ansible" {
			continue
		}
		vars, err := installHostVars(p, dir, u, st, b)
		if err != nil {
			return nil, err
		}
		hosts[u.Name] = vars
	}
	return map[string]any{"all": map[string]any{"children": map[string]any{"probectl_agents": map[string]any{"hosts": hosts}}}}, nil
}

// installUnitBrokers is where a bus collector publishes: its tenant's
// residency plane's brokers when the registration named them (FX-48, F34),
// otherwise the plan's bus.brokers.
func installUnitBrokers(p installPlan, st *installState, u installUnit) []string {
	if brokers := st.unit(u.Name).BusBrokers; len(brokers) > 0 {
		return brokers
	}
	return p.Bus.Brokers
}

func installHostVars(p installPlan, dir string, u installUnit, st *installState, b *installBundle) (map[string]any, error) {
	digests := map[string]string{}
	for _, pkg := range installPackages(u.Spec.Program, p.Version) {
		if err := b.verifyFiles(pkg); err != nil {
			return nil, err
		}
		digests[filepath.Base(pkg)] = b.digest(pkg)
	}
	control := hostPortOf(p.ControlURL)
	checks := []string{control}
	vars := map[string]any{
		"ansible_host":                       u.Site.Host,
		"probectl_agent_type":                u.Spec.Program,
		"probectl_version":                   p.Version,
		"probectl_tenant_id":                 p.TenantID,
		"probectl_agent_id":                  u.ID,
		"probectl_control_grpc_addr":         p.AgentAddress,
		"probectl_control_api_url":           p.ControlURL,
		"probectl_registry_agent_id":         u.ID,
		"probectl_verify_registry_heartbeat": false, // the controller verifies; the API token never reaches a host
		"probectl_install_method":            "airgap",
		"probectl_airgap_dir":                installHostPackages,
		"probectl_airgap_source_dir":         b.path("packages"),
		"probectl_package_digests":           digests,
		"probectl_verify_cosign":             p.HostCosign,
		"probectl_cosign_identity_regexp":    "^" + strings.ReplaceAll(installSignerOrDefault(p), ".", `\.`) + "$",
		"probectl_enroll_ca_source_file":     filepath.Join(dir, "control-ca.pem"),
		"probectl_enroll_ca_file":            "/etc/probectl/control-ca.pem",
		"probectl_preflight_host_cosign":     p.HostCosign,
	}
	if p.HostCosign {
		vars["probectl_cosign_trusted_root_source_file"] = b.path(installBundleRoot)
	}
	if u.Site.SSHUser != "" {
		vars["ansible_user"] = u.Site.SSHUser
	}
	if u.Site.SSHPort != 0 {
		vars["ansible_port"] = u.Site.SSHPort
	}
	if u.Spec.MTLS {
		checks = append(checks, p.AgentAddress)
		vars["probectl_enroll_token"] = "{{ lookup('ansible.builtin.file', lookup('ansible.builtin.env', 'PROBECTL_ENROLL_TOKEN_DIR') ~ '/" + u.Name + "', errors='ignore') }}"
	} else {
		brokers := installUnitBrokers(p, st, u)
		checks = append(checks, brokers...)
		vars["probectl_bus_mode"] = "kafka"
		vars["probectl_bus_brokers"] = brokers
		vars["probectl_bus_namespace"] = strings.TrimPrefix(st.unit(u.Name).BusNamespace, "-") // "-" records "registered, no namespaced lane"
		vars["probectl_preflight_bus_dropin"] = p.Bus.CredentialsOn != "none"
	}
	vars["probectl_preflight_tcp"] = checks
	installSensorVars(vars, p, dir, u)
	return vars, nil
}

func installSensorVars(vars map[string]any, p installPlan, dir string, u installUnit) {
	s := u.Site
	switch u.Sensor {
	case "synthetic":
		params := map[string]string{}
		if s.AllowPrivateTarget {
			params["allow_private_targets"] = "true"
		}
		if s.TargetCAFile != "" {
			params["ca_file"] = "/etc/probectl/canary-ca/" + s.Name + ".pem"
			vars["probectl_probe_ca_source_file"] = filepath.Join(dir, s.TargetCAFile)
			vars["probectl_probe_ca_file"] = "/etc/probectl/canary-ca/" + s.Name + ".pem"
			vars["probectl_probe_ca_dir"] = "/etc/probectl/canary-ca"
		}
		canary := map[string]any{"type": "http", "target": s.Target, "interval": "30s", "timeout": "10s"}
		if len(params) != 0 {
			canary["params"] = params
		}
		vars["probectl_canaries"] = []map[string]any{canary}
	case "endpoint":
		// Managed transport: the endpoint enrolls its own tenant-bound identity
		// and streams over the mTLS listener, so it needs no bus credential.
		vars["probectl_endpoint_transport"] = "control"
		vars["probectl_endpoint_grpc_address"] = p.AgentAddress
		vars["probectl_endpoint_enroll_ca_file"] = "/etc/probectl/control-ca.pem"
		vars["probectl_endpoint_targets"] = []string{s.Target}
	case "flow":
		for _, proto := range []string{"netflow", "ipfix", "sflow"} {
			vars["probectl_flow_"+proto+"_allowed_sources"] = s.Flow.AllowedSources
		}
	case "device":
		vars["probectl_device_address"] = s.Device.Address
		vars["probectl_device_transport"] = s.Device.Transport
		vars["probectl_device_credential"] = s.Device.Credential
	}
}

func installSignerOrDefault(p installPlan) string {
	if p.SignerIdentity != "" {
		return p.SignerIdentity
	}
	return installSignerIdentity(p.Version)
}

func hostPortOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), "443")
}
