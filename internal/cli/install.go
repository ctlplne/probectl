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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The front door contains public deployment intent, never credentials. A
// one-use enrollment token is minted per site into an owner-only directory
// outside the plan, then read by Ansible at execution time. The role handles
// tenant-bound mTLS enrollment and verifies the signed package before install.
type installPlan struct {
	Version         string         `json:"version"`
	TenantID        string         `json:"tenant_id"`
	ControlURL      string         `json:"control_url"`
	AgentAddress    string         `json:"agent_address"`
	ControlCAFile   string         `json:"control_ca_file"`
	Mode            string         `json:"mode"`
	BundleDirectory string         `json:"bundle_directory,omitempty"`
	Control         installControl `json:"control"`
	Sites           []installSite  `json:"sites"`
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
	Name               string `json:"name"`
	Host               string `json:"host"`
	Environment        string `json:"environment"`
	AgentID            string `json:"agent_id"`
	Target             string `json:"target"`
	TargetCAFile       string `json:"target_ca_file,omitempty"`
	AllowPrivateTarget bool   `json:"allow_private_target,omitempty"`
}

type installReceipt struct {
	Wave     int       `json:"wave"`
	Started  time.Time `json:"started"`
	Verified bool      `json:"verified"`
}

type installControlReceipt struct {
	Version     string    `json:"version"`
	ImageDigest string    `json:"image_digest"`
	VerifiedAt  time.Time `json:"verified_at"`
}

var (
	installVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	installUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	installName    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	installToken   = regexp.MustCompile(`^pjt_[0-9a-f]{64}$`)
)

const installHelp = `probectl install plan --file intent.json --out deployment --assets deploy/ansible
probectl install control --dir deployment
probectl install mint --dir deployment --wave 1 --token-dir /private/enroll-tokens
probectl install apply --dir deployment --wave 1 --token-dir /private/enroll-tokens
probectl install verify --dir deployment --wave 1

The branch-probe plan installs only probectl-agent. Mint a token per wave,
apply that wave, and require its fresh heartbeat and successful measurement
before continuing. Tokens and API credentials stay out of the plan.`

func cmdInstall(cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprintln(stdout, installHelp)
		return 0
	}
	fs := flag.NewFlagSet("install "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "generated deployment directory")
	wave := fs.Int("wave", 0, "1-based deployment wave")
	tokens := fs.String("token-dir", "", "owner-only directory for one-time enrollment tokens")
	file := fs.String("file", "", "JSON installation intent")
	out := fs.String("out", "", "new deployment directory")
	assets := fs.String("assets", "", "directory containing roles/probectl_agents")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, installHelp)
		return 2
	}
	if args[0] == "plan" {
		if *file == "" || *out == "" || *assets == "" {
			fmt.Fprintln(stderr, installHelp)
			return 2
		}
		if err := generateInstallPlan(*file, *out, *assets); err != nil {
			fmt.Fprintf(stderr, "install plan: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "created version-pinned deployment in %s\n", *out)
		return 0
	}
	if *dir == "" || *wave < 1 {
		if args[0] == "control" && *dir != "" && *wave == 0 {
			plan, err := readInstallPlan(filepath.Join(*dir, "plan.json"))
			if err != nil {
				fmt.Fprintf(stderr, "install control: %v\n", err)
				return 1
			}
			if err := applyInstallControl(plan, *dir, stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "install control: %v\n", err)
				return 1
			}
			fmt.Fprintln(stdout, "install control: complete")
			return 0
		}
		fmt.Fprintln(stderr, installHelp)
		return 2
	}
	plan, err := readInstallPlan(filepath.Join(*dir, "plan.json"))
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	waves := installWaves(plan.Sites)
	if *wave > len(waves) {
		fmt.Fprintln(stderr, "install: wave is outside this plan")
		return 2
	}
	if args[0] != "verify" && *tokens == "" {
		fmt.Fprintln(stderr, "install: --token-dir is required")
		return 2
	}
	if cfg.Tenant != plan.TenantID || cfg.Token == "" {
		fmt.Fprintln(stderr, "install: PROBECTL_TENANT must equal the plan tenant and PROBECTL_API_TOKEN is required")
		return 2
	}
	cfg.BaseURL, cfg.CAFile = plan.ControlURL, filepath.Join(*dir, "control-ca.pem")
	if args[0] != "verify" {
		planRoot, err := filepath.Abs(*dir)
		if err != nil {
			fmt.Fprintln(stderr, "install: invalid plan directory")
			return 2
		}
		tokenRoot, err := filepath.Abs(*tokens)
		if err != nil || tokenRoot == planRoot || strings.HasPrefix(tokenRoot, planRoot+string(os.PathSeparator)) {
			fmt.Fprintln(stderr, "install: token directory must be outside the deployment plan")
			return 2
		}
	}
	switch args[0] {
	case "mint":
		err = mintInstallWave(cfg, waves[*wave-1], *tokens)
	case "apply":
		err = applyInstallWave(cfg, *dir, *wave, waves, *tokens, stdout, stderr)
	case "verify":
		err = verifyInstallWave(cfg, *dir, *wave, waves[*wave-1])
	default:
		fmt.Fprintln(stderr, installHelp)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "install %s: %v\n", args[0], err)
		return 1
	}
	fmt.Fprintf(stdout, "install %s wave %d: complete\n", args[0], *wave)
	return 0
}

func readInstallPlan(path string) (installPlan, error) {
	var p installPlan
	data, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if len(data) > 1<<20 {
		return p, errors.New("plan exceeds 1 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // a token field must never silently enter the plan
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return p, errors.New("plan must contain one JSON object")
	}
	if err := validateInstallPlan(p); err != nil {
		return p, err
	}
	return p, nil
}

func validateInstallPlan(p installPlan) error {
	if !installVersion.MatchString(p.Version) || !installUUID.MatchString(p.TenantID) {
		return errors.New("version must be a release number and tenant_id a UUID")
	}
	if p.Mode != "online" && p.Mode != "airgap" {
		return errors.New("mode must be online or airgap")
	}
	if p.Mode == "airgap" && p.BundleDirectory == "" {
		return errors.New("airgap mode requires bundle_directory")
	}
	if p.Control.Environment != "existing" && p.Control.Environment != "kubernetes" {
		return errors.New("control.environment must be existing or kubernetes")
	}
	if p.Control.Environment == "kubernetes" {
		if p.Mode != "online" {
			return errors.New("kubernetes control deployment currently requires online artifact verification")
		}
		if p.Control.Chart == "" || p.Control.Values == "" ||
			!regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(p.Control.ImageDigest) ||
			!installName.MatchString(p.Control.Namespace) || !installName.MatchString(p.Control.Release) || p.Control.KubeContext == "" || strings.ContainsAny(p.Control.KubeContext, " \t\n\r") ||
			!filepath.IsAbs(p.Control.RootKeyOut) {
			return errors.New("kubernetes control requires a signed chart, values file, image digest, namespace, release and absolute root_key_out custody path")
		}
		if filepath.Base(p.Control.Chart) != "probectl-"+p.Version+".tgz" {
			return errors.New("kubernetes chart package filename must match the pinned release")
		}
	}
	u, err := url.Parse(p.ControlURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("control_url must be an HTTPS URL without credentials or a query string")
	}
	agentHost, agentPort, err := net.SplitHostPort(p.AgentAddress)
	if err != nil || agentPort == "" || (net.ParseIP(agentHost) == nil && !validInstallDNS(agentHost)) {
		return errors.New("agent_address must be the mTLS gRPC host:port without a URL scheme")
	}
	port, err := strconv.Atoi(agentPort)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("agent_address needs a numeric TCP port")
	}
	if p.ControlCAFile == "" || len(p.Sites) == 0 || len(p.Sites) > 1000 {
		return errors.New("control_ca_file and 1–1000 sites are required")
	}
	names, ids := map[string]bool{}, map[string]bool{}
	for _, s := range p.Sites {
		if s.Environment != "linux" {
			return fmt.Errorf("site %s: environment must be linux for the Ansible branch-probe path", s.Name)
		}
		if !installName.MatchString(s.Name) || !installUUID.MatchString(s.AgentID) || names[s.Name] || ids[s.AgentID] {
			return errors.New("each site needs a unique safe name and unique agent UUID")
		}
		names[s.Name], ids[s.AgentID] = true, true
		if net.ParseIP(s.Host) == nil && !validInstallDNS(s.Host) {
			return fmt.Errorf("site %s has an invalid host", s.Name)
		}
		u, err := url.Parse(s.Target)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("site %s needs an HTTPS probe target", s.Name)
		}
	}
	return nil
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

func installWaves(sites []installSite) [][]installSite {
	ordered := append([]installSite(nil), sites...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	first := (len(ordered) + 19) / 20
	second := (len(ordered) + 4) / 5
	if first+second > len(ordered) {
		second = len(ordered) - first
	}
	waves := [][]installSite{ordered[:first]}
	if second > 0 {
		waves = append(waves, ordered[first:first+second])
	}
	if first+second < len(ordered) {
		waves = append(waves, ordered[first+second:])
	}
	return waves
}

func generateInstallPlan(file, out, assets string) error {
	p, err := readInstallPlan(file)
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(p.ControlCAFile)
	if err != nil {
		return fmt.Errorf("read control CA: %w", err)
	}
	if err := validInstallCA(ca); err != nil {
		return fmt.Errorf("control CA: %w", err)
	}
	probeCAs := make(map[string][]byte)
	for _, site := range p.Sites {
		if site.TargetCAFile == "" {
			continue
		}
		data, err := os.ReadFile(site.TargetCAFile)
		if err != nil {
			return fmt.Errorf("site %s target CA: %w", site.Name, err)
		}
		if err := validInstallCA(data); err != nil {
			return fmt.Errorf("site %s target CA: %w", site.Name, err)
		}
		probeCAs[site.Name] = data
	}
	if p.Mode == "airgap" {
		manifest, err := os.ReadFile(filepath.Join(p.BundleDirectory, "MANIFEST.txt"))
		if err != nil || !strings.HasPrefix(string(manifest), "probectl air-gap bundle "+p.Version+"\n") {
			return errors.New("airgap bundle manifest must match the pinned release version")
		}
		if _, err := os.Stat(filepath.Join(p.BundleDirectory, "trusted-root.json")); err != nil {
			return errors.New("airgap bundle needs its offline Sigstore trusted root")
		}
		for _, pkg := range []string{
			"probectl-agent_" + p.Version + "_amd64.deb",
			"probectl-agent_" + p.Version + "_arm64.deb",
			"probectl-agent-" + p.Version + "-1.x86_64.rpm",
			"probectl-agent-" + p.Version + "-1.aarch64.rpm",
		} {
			for _, suffix := range []string{"", ".sig", ".pem", ".sigstore.json"} {
				if _, err := os.Stat(filepath.Join(p.BundleDirectory, "packages", pkg+suffix)); err != nil {
					return fmt.Errorf("airgap bundle is missing signed agent input %s%s", pkg, suffix)
				}
			}
		}
	}
	if _, err := os.Stat(filepath.Join(assets, "roles", "probectl_agents", "tasks", "main.yml")); err != nil {
		return errors.New("assets must contain roles/probectl_agents")
	}
	if p.Control.Environment == "kubernetes" {
		for _, suffix := range []string{"", ".sig", ".pem"} {
			if _, err := os.Stat(p.Control.Chart + suffix); err != nil {
				return fmt.Errorf("signed Kubernetes chart is missing %s", p.Control.Chart+suffix)
			}
		}
		if _, err := os.Stat(p.Control.Values); err != nil {
			return errors.New("kubernetes values file is missing")
		}
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return fmt.Errorf("new deployment directory: %w", err)
	}
	if p.Control.Environment == "kubernetes" && (p.Control.RootKeyOut == out || strings.HasPrefix(p.Control.RootKeyOut, out+string(os.PathSeparator))) {
		return errors.New("root_key_out must be outside the deployment plan")
	}
	rollback := true
	defer func() {
		if rollback {
			_ = os.RemoveAll(out)
		}
	}()
	if err := copyInstallTree(filepath.Join(assets, "roles", "probectl_agents"), filepath.Join(out, "roles", "probectl_agents")); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "control-ca.pem"), ca, 0o644); err != nil {
		return err
	}
	p.ControlCAFile = "control-ca.pem"
	for i, site := range p.Sites {
		if data, ok := probeCAs[site.Name]; ok {
			if err := os.MkdirAll(filepath.Join(out, "probe-ca"), 0o755); err != nil {
				return err
			}
			name := site.Name + ".pem"
			if err := os.WriteFile(filepath.Join(out, "probe-ca", name), data, 0o644); err != nil {
				return err
			}
			p.Sites[i].TargetCAFile = filepath.Join("probe-ca", name)
		}
	}
	if p.Control.Environment == "kubernetes" {
		for _, suffix := range []string{"", ".sig", ".pem"} {
			input := p.Control.Chart + suffix
			data, err := os.ReadFile(input)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(out, filepath.Base(input)), data, 0o644); err != nil {
				return err
			}
		}
		p.Control.Chart = filepath.Base(p.Control.Chart)
		p.Control.Values, err = filepath.Abs(p.Control.Values)
		if err != nil {
			return err
		}
	}
	if p.Mode == "airgap" {
		absolute, err := filepath.Abs(p.BundleDirectory)
		if err != nil {
			return err
		}
		p.BundleDirectory = absolute
	}
	if err := writeInstallJSON(filepath.Join(out, "plan.json"), p); err != nil {
		return err
	}
	play := "---\n- name: Install one verified probectl site wave\n  hosts: probectl_agents\n  become: true\n  serial: 20%\n  max_fail_percentage: 0\n  roles:\n    - role: probectl_agents\n"
	if err := os.WriteFile(filepath.Join(out, "install.yml"), []byte(play), 0o644); err != nil {
		return err
	}
	for i, wave := range installWaves(p.Sites) {
		hosts := map[string]any{}
		for _, s := range wave {
			params := map[string]string{}
			if s.AllowPrivateTarget {
				params["allow_private_targets"] = "true"
			}
			if s.TargetCAFile != "" {
				params["ca_file"] = "/etc/probectl/canary-ca/" + s.Name + ".pem"
			}
			canary := map[string]any{"type": "http", "target": s.Target, "interval": "30s", "timeout": "10s"}
			if len(params) != 0 {
				canary["params"] = params
			}
			vars := map[string]any{
				"ansible_host": s.Host, "probectl_agent_type": "agent",
				"probectl_version": p.Version, "probectl_tenant_id": p.TenantID,
				"probectl_control_grpc_addr":      p.AgentAddress,
				"probectl_control_api_url":        p.ControlURL,
				"probectl_registry_agent_id":      s.AgentID,
				"probectl_cosign_identity_regexp": "^https://github.com/ctlplne/probectl/\\.github/workflows/release\\.yml@refs/tags/v" + p.Version + "$",
				"probectl_enroll_ca_source_file":  filepath.Join(out, "control-ca.pem"),
				"probectl_enroll_ca_file":         "/etc/probectl/control-ca.pem",
				"probectl_verify_cosign":          true,
				"probectl_canaries":               []map[string]any{canary},
				"probectl_enroll_token":           "{{ lookup('ansible.builtin.file', lookup('ansible.builtin.env', 'PROBECTL_ENROLL_TOKEN_DIR') ~ '/" + s.Name + "', errors='ignore') }}",
				"probectl_control_api_token":      "{{ lookup('ansible.builtin.env', 'PROBECTL_API_TOKEN') }}",
			}
			if s.TargetCAFile != "" {
				vars["probectl_probe_ca_source_file"] = filepath.Join(out, s.TargetCAFile)
				vars["probectl_probe_ca_file"] = "/etc/probectl/canary-ca/" + s.Name + ".pem"
				vars["probectl_probe_ca_dir"] = "/etc/probectl/canary-ca"
			}
			if p.Mode == "online" {
				vars["probectl_install_method"] = "package_url"
				vars["probectl_package_base_url"] = "https://github.com/ctlplne/probectl/releases/download/v" + p.Version
			} else {
				vars["probectl_install_method"] = "airgap"
				vars["probectl_airgap_dir"] = "/var/cache/probectl/packages"
				vars["probectl_airgap_source_dir"] = filepath.Join(p.BundleDirectory, "packages")
				vars["probectl_cosign_trusted_root_source_file"] = filepath.Join(p.BundleDirectory, "trusted-root.json")
			}
			hosts[s.Name] = vars
		}
		inventory := map[string]any{"all": map[string]any{"children": map[string]any{"probectl_agents": map[string]any{"hosts": hosts}}}}
		if err := writeInstallJSON(filepath.Join(out, fmt.Sprintf("wave-%d.json", i+1)), inventory); err != nil {
			return err
		}
	}
	rollback = false
	return nil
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

func copyInstallTree(from, to string) error {
	root, err := os.OpenRoot(from)
	if err != nil {
		return err
	}
	defer root.Close()
	return filepath.WalkDir(from, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if !d.Type().IsRegular() {
			return errors.New("ansible assets contain a non-regular file")
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
}

func writeInstallJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func applyInstallControl(p installPlan, dir string, stdout, stderr io.Writer) error {
	if p.Control.Environment != "kubernetes" {
		return errors.New("this plan uses an existing control plane")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil || p.Control.RootKeyOut == absDir || strings.HasPrefix(p.Control.RootKeyOut, absDir+string(os.PathSeparator)) {
		return errors.New("root_key_out must be outside the deployment plan")
	}
	cosign, err := exec.LookPath("cosign")
	if err != nil {
		return errors.New("cosign is required to verify the signed chart and image")
	}
	helm, err := exec.LookPath("helm")
	if err != nil {
		return errors.New("helm is required for the Kubernetes control plane")
	}
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		return errors.New("kubectl is required to initialize the agent CA")
	}
	if err := requirePrivateInstallKeyParent(p.Control.RootKeyOut); err != nil {
		return err
	}
	chart := filepath.Join(dir, p.Control.Chart)
	identity := "^https://github.com/ctlplne/probectl/\\.github/workflows/release\\.yml@refs/tags/v" + p.Version + "$"
	verifyChart := exec.Command(cosign, "verify-blob", "--certificate", chart+".pem", "--signature", chart+".sig",
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", "--certificate-identity-regexp", identity, chart) // #nosec G204 -- fixed executable and validated release inputs
	verifyChart.Env, verifyChart.Stdout, verifyChart.Stderr = installPublicEnv(), io.Discard, stderr
	if err := verifyChart.Run(); err != nil {
		return errors.New("kubernetes chart signature did not verify")
	}
	image := "ghcr.io/ctlplne/probectl-control@" + p.Control.ImageDigest
	verifyImage := exec.Command(cosign, "verify", "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", "--certificate-identity-regexp", identity, image) // #nosec G204 -- fixed executable and validated image digest
	verifyImage.Env, verifyImage.Stdout, verifyImage.Stderr = installPublicEnv(), io.Discard, stderr
	if err := verifyImage.Run(); err != nil {
		return errors.New("kubernetes control image signature did not verify")
	}
	base := []string{p.Control.Release, chart, "--namespace", p.Control.Namespace, "--kube-context", p.Control.KubeContext, "--values", p.Control.Values,
		"--set-string", "image.repository=ghcr.io/ctlplne/probectl-control", "--set-string", "image.digest=" + p.Control.ImageDigest,
	}
	withListener := append(append([]string(nil), base...), "--set", "control.agentListener.enabled=true")
	withoutListener := append(append([]string(nil), base...), "--set", "control.agentListener.enabled=false")
	render := exec.Command(helm, append([]string{"template"}, withListener...)...) // #nosec G204 -- fixed executable and validated Helm inputs
	render.Env, render.Stdout, render.Stderr = installPublicEnv(), io.Discard, stderr
	if err := render.Run(); err != nil {
		return errors.New("kubernetes control chart did not render with the supplied existing Secrets and TLS settings")
	}
	phases := [][]string{withoutListener, withListener}
	if data, err := os.ReadFile(filepath.Join(dir, "control.receipt.json")); err == nil {
		var receipt installControlReceipt
		if json.Unmarshal(data, &receipt) == nil && receipt.Version == p.Version && receipt.ImageDigest == p.Control.ImageDigest && !receipt.VerifiedAt.IsZero() {
			phases = [][]string{withListener} // a repeat run must not disable a live agent listener
		}
	}
	for _, phase := range phases {
		deploy := exec.Command(helm, append([]string{"upgrade", "--install", "--atomic", "--wait", "--timeout", "5m"}, phase...)...) // #nosec G204 -- fixed executable and validated Helm inputs
		deploy.Env, deploy.Stdout, deploy.Stderr = installPublicEnv(), stdout, stderr
		if err := deploy.Run(); err != nil {
			return errors.New("kubernetes control deployment failed")
		}
		if phase[len(phase)-1] == "control.agentListener.enabled=false" {
			if err := initInstallAgentCA(kubectl, p); err != nil {
				return err
			}
		}
	}
	cfg := Config{BaseURL: p.ControlURL, CAFile: filepath.Join(dir, "control-ca.pem")}
	readyDeadline := time.Now().Add(2 * time.Minute)
	for {
		if err := newClient(cfg).do(http.MethodGet, "/readyz", nil, nil); err == nil {
			break
		}
		if time.Now().After(readyDeadline) {
			return errors.New("control plane did not become reachable over its trusted HTTPS endpoint")
		}
		time.Sleep(3 * time.Second)
	}
	return writeInstallJSON(filepath.Join(dir, "control.receipt.json"), installControlReceipt{
		Version: p.Version, ImageDigest: p.Control.ImageDigest, VerifiedAt: time.Now().UTC(),
	})
}

func requirePrivateInstallKeyParent(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("root_key_out needs an absolute path")
	}
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("root_key_out parent must exist and be an owner-only directory")
	}
	if keyInfo, err := os.Lstat(path); err == nil {
		if !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm() != 0o600 {
			return errors.New("existing root_key_out must be a private regular file (0600)")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func initInstallAgentCA(kubectl string, p installPlan) error {
	command := exec.Command(kubectl, "--context", p.Control.KubeContext, "--namespace", p.Control.Namespace, "exec", "deploy/"+p.Control.Release,
		"--", "/usr/local/bin/app", "agent-ca", "init", "-if-missing", "-print-key") // #nosec G204 -- validated namespace/release
	command.Env = installPublicEnv()
	output, err := command.Output() // key stays in memory; never routed to a log or Kubernetes Secret
	if err != nil {
		return errors.New("agent CA initialization failed")
	}
	marker := []byte("-----BEGIN EC PRIVATE KEY-----")
	start := bytes.Index(output, marker)
	if start < 0 {
		if bytes.Contains(output, []byte("agent CA already initialized")) {
			if err := requirePrivateInstallKeyParent(p.Control.RootKeyOut); err != nil {
				return err
			}
			if _, err := os.Stat(p.Control.RootKeyOut); err != nil {
				return errors.New("agent CA exists but its private root key custody file is missing")
			}
			return nil
		}
		return errors.New("agent CA init returned no root key for operator custody")
	}
	block, _ := pem.Decode(output[start:])
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return errors.New("agent CA init returned an invalid root key")
	}
	f, err := os.OpenFile(p.Control.RootKeyOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("cannot create the private root key custody file")
	}
	_, writeErr := f.Write(pem.EncodeToMemory(block))
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(p.Control.RootKeyOut)
		return errors.New("cannot persist the private root key for operator custody")
	}
	return nil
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

func mintInstallWave(cfg Config, sites []installSite, tokenDir string) error {
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return err
	}
	if err := requirePrivateInstallTokens(tokenDir); err != nil {
		return err
	}
	c := newClient(cfg)
	for _, site := range sites {
		path := filepath.Join(tokenDir, site.Name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(err) {
			info, statErr := os.Lstat(path)
			if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
				return errors.New("an existing enrollment token file is not private and regular")
			}
			value, readErr := os.ReadFile(path)
			if readErr != nil || !installToken.MatchString(strings.TrimSpace(string(value))) {
				return errors.New("an existing enrollment token file is invalid; remove it before minting a replacement")
			}
			continue // repeat mint never overwrites a possibly redeemed token
		}
		if err != nil {
			return err
		}
		var response struct {
			Token    string `json:"token"`
			TenantID string `json:"tenant_id"`
		}
		err = c.do(http.MethodPost, "/v1/agents/enroll-tokens", map[string]any{
			"agent_id": site.AgentID, "name": site.Name, "ttl_seconds": 3600,
		}, &response)
		if err == nil && (response.TenantID != cfg.Tenant || !installToken.MatchString(response.Token)) {
			err = errors.New("enrollment API returned a token outside the expected tenant or format")
		}
		if err == nil {
			_, err = io.WriteString(f, response.Token+"\n")
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			_ = os.Remove(path)
			return errors.New("could not mint or persist a tenant-bound enrollment token")
		}
	}
	return nil
}

func requirePrivateInstallTokens(tokenDir string) error {
	info, err := os.Lstat(tokenDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("token directory must be a real private directory (mode 0700)")
	}
	return nil
}

func installReceiptPath(dir string, wave int) string {
	return filepath.Join(dir, fmt.Sprintf("wave-%d.receipt.json", wave))
}

func readInstallReceipt(dir string, wave int) (installReceipt, error) {
	var receipt installReceipt
	data, err := os.ReadFile(installReceiptPath(dir, wave))
	if err != nil {
		return receipt, err
	}
	err = json.Unmarshal(data, &receipt)
	if err == nil && receipt.Wave != wave {
		err = errors.New("wave receipt does not match this wave")
	}
	return receipt, err
}

func applyInstallWave(cfg Config, dir string, wave int, waves [][]installSite, tokenDir string, stdout, stderr io.Writer) error {
	p, err := readInstallPlan(filepath.Join(dir, "plan.json"))
	if err != nil {
		return err
	}
	if p.Control.Environment == "kubernetes" {
		data, err := os.ReadFile(filepath.Join(dir, "control.receipt.json"))
		var receipt installControlReceipt
		if err != nil || json.Unmarshal(data, &receipt) != nil || receipt.Version != p.Version || receipt.ImageDigest != p.Control.ImageDigest || receipt.VerifiedAt.IsZero() {
			return errors.New("install the signed Kubernetes control plane before applying site waves")
		}
	}
	if wave > 1 {
		prior, err := readInstallReceipt(dir, wave-1)
		if err != nil || !prior.Verified {
			return errors.New("the previous wave has not passed heartbeat and measurement verification")
		}
	}
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		return errors.New("ansible-playbook is required on the deployment controller")
	}
	if tokenDir == "" {
		return errors.New("a private token directory is required")
	}
	if err := requirePrivateInstallTokens(tokenDir); err != nil {
		return err
	}
	started := time.Now().UTC()
	receipt := installReceipt{Wave: wave, Started: started}
	if err := writeInstallJSON(installReceiptPath(dir, wave), receipt); err != nil {
		return err
	}
	command := exec.Command("ansible-playbook", "-i", fmt.Sprintf("wave-%d.json", wave), "install.yml") // #nosec G204 -- fixed executable and validated wave
	command.Dir = dir
	command.Env = append(installPublicEnv(), "PROBECTL_ENROLL_TOKEN_DIR="+tokenDir, "PROBECTL_API_TOKEN="+cfg.Token)
	command.Stdout, command.Stderr = stdout, stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("ansible wave failed: %w", err)
	}
	return verifyInstallWave(cfg, dir, wave, waves[wave-1])
}

func verifyInstallWave(cfg Config, dir string, wave int, sites []installSite) error {
	receipt, err := readInstallReceipt(dir, wave)
	if err != nil {
		return errors.New("wave has no apply receipt")
	}
	c := newClient(cfg)
	deadline := time.Now().Add(3 * time.Minute)
	for {
		agents, err := listInstallAgents(c)
		if err != nil {
			return err
		}
		var results struct {
			Items []struct {
				AgentID    string    `json:"agent_id"`
				Type       string    `json:"type"`
				Target     string    `json:"target"`
				Success    bool      `json:"success"`
				ObservedAt time.Time `json:"observed_at"`
			} `json:"items"`
		}
		if err := c.do(http.MethodGet, "/v1/results/latest", nil, &results); err != nil {
			return err
		}
		ok := true
		for _, site := range sites {
			heartbeat, measurement := false, false
			for _, a := range agents {
				if a.ID == site.AgentID && a.Status == "online" && a.LastSeenAt != nil && !a.LastSeenAt.Before(receipt.Started) {
					heartbeat = true
				}
			}
			for _, r := range results.Items {
				if r.AgentID == site.AgentID && r.Type == "http" && r.Target == site.Target && r.Success && !r.ObservedAt.Before(receipt.Started) {
					measurement = true
				}
			}
			ok = ok && heartbeat && measurement
		}
		if ok {
			receipt.Verified = true
			return writeInstallJSON(installReceiptPath(dir, wave), receipt)
		}
		if time.Now().After(deadline) {
			return errors.New("fresh tenant-scoped heartbeat and successful measurement were not observed for every site")
		}
		time.Sleep(5 * time.Second)
	}
}

func listInstallAgents(c *client) ([]Agent, error) {
	var all []Agent
	seen := map[string]bool{}
	after := ""
	for page := 0; page < 100; page++ {
		var response struct {
			Items      []Agent `json:"items"`
			NextCursor string  `json:"next_cursor"`
		}
		path := "/v1/agents?limit=1000"
		if after != "" {
			path += "&after=" + url.QueryEscape(after)
		}
		if err := c.do(http.MethodGet, path, nil, &response); err != nil {
			return nil, err
		}
		all = append(all, response.Items...)
		if response.NextCursor == "" {
			return all, nil
		}
		if seen[response.NextCursor] {
			return nil, errors.New("agent registry cursor repeated")
		}
		seen[response.NextCursor] = true
		after = response.NextCursor
	}
	return nil, errors.New("agent registry exceeded 100 pages")
}
