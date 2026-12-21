// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type installControlReceipt struct {
	Version     string    `json:"version"`
	ImageDigest string    `json:"image_digest"`
	VerifiedAt  time.Time `json:"verified_at"`
}

func installControlReady(dir string, p installPlan) bool {
	data, err := os.ReadFile(filepath.Join(dir, "control.receipt.json")) // #nosec G304 -- fixed name in the deployment directory
	var receipt installControlReceipt
	return err == nil && json.Unmarshal(data, &receipt) == nil && receipt.Version == p.Version && !receipt.VerifiedAt.IsZero()
}

func installCmdControl(_ Config, f *installFlags, stdout, stderr io.Writer) error {
	p, _, err := loadInstallDeployment(f)
	if err != nil {
		return err
	}
	if err := applyInstallControl(p, f.dir, stdout, stderr); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "install control: complete")
	return nil
}

func installTool(name, why string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%s is required on the deployment controller %s", name, why)
	}
	return path, nil
}

// installControlImage returns the image arguments for the control-plane chart.
// Online, the image is the release image at the digest the signed ledger
// records. Behind an air gap the operator has loaded the bundle's archive into
// their own registry, so their values file names the repository and the intent
// names the digest that registry reports.
func installControlImage(p installPlan, b *installBundle) (string, []string, error) {
	if p.Mode == "airgap" {
		if p.Control.ImageDigest == "" {
			return "", nil, errors.New("air-gap control plane: set control.image_digest to the digest your registry reports for the loaded probectl-control image")
		}
		return p.Control.ImageDigest, []string{"--set-string", "image.digest=" + p.Control.ImageDigest}, nil
	}
	ref := b.Images["probectl-control"]
	repo, digest, ok := strings.Cut(ref, "@")
	if !ok {
		return "", nil, errors.New("the bundle ledger records no verified probectl-control image")
	}
	if p.Control.ImageDigest != "" && p.Control.ImageDigest != digest {
		return "", nil, errors.New("control.image_digest differs from the digest this signed bundle verified; omit it to use the bundle's")
	}
	return digest, []string{"--set-string", "image.repository=" + repo, "--set-string", "image.digest=" + digest}, nil
}

func applyInstallControl(p installPlan, dir string, stdout, stderr io.Writer) error {
	if p.Control.Environment != "kubernetes" {
		return errors.New("this plan uses an existing control plane")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil || p.Control.RootKeyOut == absDir || strings.HasPrefix(p.Control.RootKeyOut, absDir+string(os.PathSeparator)) {
		return errors.New("root_key_out must be outside the deployment plan")
	}
	helm, err := installTool("helm", "for the Kubernetes control plane")
	if err != nil {
		return err
	}
	kubectl, err := installTool("kubectl", "to initialize the agent CA")
	if err != nil {
		return err
	}
	if err := requirePrivateInstallKeyParent(p.Control.RootKeyOut); err != nil {
		return err
	}
	b, err := reopenInstallBundle(p, stderr)
	if err != nil {
		return err
	}
	if err := b.verifyFiles(p.Control.Chart); err != nil {
		return err
	}
	digest, image, err := installControlImage(p, b)
	if err != nil {
		return err
	}
	base := append([]string{p.Control.Release, b.path(p.Control.Chart), "--namespace", p.Control.Namespace,
		"--kube-context", p.Control.KubeContext, "--values", p.Control.Values}, image...)
	withListener := append(append([]string(nil), base...), "--set", "control.agentListener.enabled=true")
	withoutListener := append(append([]string(nil), base...), "--set", "control.agentListener.enabled=false")
	render := exec.Command(helm, append([]string{"template"}, withListener...)...) // #nosec G204 -- fixed executable and validated Helm inputs
	render.Env, render.Stdout, render.Stderr = installPublicEnv(), io.Discard, stderr
	if err := render.Run(); err != nil {
		return errors.New("kubernetes control chart did not render with the supplied existing Secrets and TLS settings")
	}
	phases := [][]string{withoutListener, withListener}
	if installControlReady(dir, p) || installAgentListenerLive(kubectl, p) {
		phases = [][]string{withListener} // a repeat run or an upgrade must not disable a live agent listener
	}
	for _, phase := range phases {
		deploy := exec.Command(helm, append([]string{"upgrade", "--install", "--atomic", "--wait", "--timeout", "5m"}, phase...)...) // #nosec G204 -- fixed executable and validated Helm inputs
		deploy.Env, deploy.Stdout, deploy.Stderr = installPublicEnv(), stdout, stderr
		if err := deploy.Run(); err != nil {
			return errors.New("kubernetes control deployment failed and Helm rolled it back; the usual causes are a missing namespace or Secret, " +
				"or a database login that is a superuser (the control plane refuses one): see \"Deploy the control plane\" in docs/ops/install-front-door.md")
		}
		if phase[len(phase)-1] == "control.agentListener.enabled=false" {
			if err := initInstallAgentCA(kubectl, p); err != nil {
				return err
			}
		}
	}
	if err := waitInstallControlReady(p, dir); err != nil {
		return err
	}
	return writeInstallJSON(filepath.Join(dir, "control.receipt.json"), installControlReceipt{
		Version: p.Version, ImageDigest: digest, VerifiedAt: time.Now().UTC(),
	})
}

func waitInstallControlReady(p installPlan, dir string) error {
	cfg := Config{BaseURL: p.ControlURL, CAFile: filepath.Join(dir, "control-ca.pem")}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		if err := newClient(cfg).do(http.MethodGet, "/readyz", nil, nil); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("control plane did not become reachable over its trusted HTTPS endpoint")
		}
		time.Sleep(3 * time.Second)
	}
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

// installKubectlNames lists one kind of the release's objects by the instance
// label the chart puts on everything it creates. The chart names its objects
// after the release only when the release name contains the chart name
// (otherwise <release>-probectl), so they are found by label, never by name.
func installKubectlNames(kubectl string, p installPlan, kind, extraSelector string, more ...string) []string {
	args := append([]string{"--context", p.Control.KubeContext, "--namespace", p.Control.Namespace, "get", kind,
		"--selector", "app.kubernetes.io/instance=" + p.Control.Release + extraSelector, "--output", "name"}, more...)
	command := exec.Command(kubectl, args...) // #nosec G204 -- validated namespace/release
	command.Env = installPublicEnv()
	output, err := command.Output()
	if err != nil {
		return nil
	}
	return strings.Fields(string(output))
}

// installAgentListenerLive reports whether this release already serves the
// agent listener: its <fullname>-agents Service exists only while the listener
// is enabled, and the installer enables it only after the agent CA exists. An
// upgrade plan (new directory, no receipt yet) or a run repeated after a failed
// readiness wait must then keep the listener on, and needs no root key file —
// the operator has moved that key to offline custody as documented.
func installAgentListenerLive(kubectl string, p installPlan) bool {
	for _, name := range installKubectlNames(kubectl, p, "services", "") {
		if strings.HasPrefix(name, "service/") && strings.HasSuffix(name, "-agents") {
			return true
		}
	}
	return false
}

func initInstallAgentCA(kubectl string, p installPlan) error {
	pods := installKubectlNames(kubectl, p, "pods", ",app.kubernetes.io/component=control", "--sort-by=.metadata.creationTimestamp")
	if len(pods) == 0 || !strings.HasPrefix(pods[len(pods)-1], "pod/") {
		return errors.New("agent CA initialization failed: no control-plane pod found for this release")
	}
	command := exec.Command(kubectl, "--context", p.Control.KubeContext, "--namespace", p.Control.Namespace, "exec", pods[len(pods)-1],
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

// helm installs the eBPF host agent DaemonSet for one Kubernetes site from the
// bundle's chart, at the image digest the signed ledger records. The chart
// keeps its own privilege contract; the customer's values file names existing
// Secrets for the bus, so no credential passes through the installer.
func (r *installRun) helm(u installUnit) error {
	helm, err := installTool("helm", "for Kubernetes sites")
	if err != nil {
		return err
	}
	chart := "charts/probectl-agent-" + r.p.Version + ".tgz"
	if err := r.b.verifyFiles(chart); err != nil {
		return err
	}
	_, digest, ok := strings.Cut(r.b.Images["probectl-ebpf-agent"], "@")
	if !ok {
		return errors.New("the bundle ledger records no verified probectl-ebpf-agent image")
	}
	k := u.Site.Kubernetes
	args := []string{"upgrade", "--install", "--atomic", "--wait", "--timeout", "5m", k.Release, r.b.path(chart),
		"--namespace", k.Namespace, "--kube-context", k.KubeContext, "--values", k.Values,
		"--set-string", "tenantID=" + r.p.TenantID, "--set-string", "agentID=" + u.ID,
		"--set-string", "image.tag=" + r.p.Version + "@" + digest,
		"--set", "bus.brokers={" + strings.Join(installUnitBrokers(r.p, r.st, u), ",") + "}"}
	if ns := r.st.unit(u.Name).BusNamespace; ns != "" && ns != "-" {
		args = append(args, "--set-string", "bus.namespace="+ns)
	}
	var detail bytes.Buffer
	command := exec.Command(helm, args...) // #nosec G204 -- fixed executable and validated Helm inputs
	command.Env, command.Stdout, command.Stderr = installPublicEnv(), io.Discard, &detail
	if err := command.Run(); err != nil {
		return fmt.Errorf("helm could not install the eBPF agent chart: %s", lastInstallLine(detail.String()))
	}
	return nil
}

func lastInstallLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
	if len(line) > 300 {
		line = line[:300]
	}
	return line
}

var installTerraformRoots = map[string][3]string{
	// provider source, provider block, the module's secret-reference argument
	"aws":   {"hashicorp/aws", `provider "aws" {}`, "enrollment_secret_arn"},
	"azure": {"hashicorp/azurerm", "provider \"azurerm\" {\n  features {}\n  resource_provider_registrations = \"none\"\n}", "enrollment_secret"},
	"gcp":   {"hashicorp/google", `provider "google" {}`, "enrollment_secret_name"},
}

// terraformKit writes a ready Terraform root for one cloud vantage. The root
// points at the bundle's verified module and carries only the cloud secret
// REFERENCE. The operator stores the minted join token in that secret and
// runs `probectl vantage deploy`, which asks for confirmation; the installer
// then waits for the vantage's evidence like any other sensor.
func (r *installRun) terraformKit(u installUnit) error {
	cloud := u.Site.Environment
	root := installTerraformRoots[cloud]
	module := "terraform/modules/vantage-" + cloud + "/main.tf"
	if err := r.b.verifyFiles(module, "terraform/modules/vantage-bootstrap/main.tf"); err != nil {
		return err
	}
	ca, err := os.ReadFile(filepath.Join(r.dir, "control-ca.pem")) // #nosec G304 -- fixed name in the deployment directory
	if err != nil {
		return err
	}
	kit := filepath.Join(r.dir, "terraform", u.Name)
	if err := os.MkdirAll(kit, 0o700); err != nil {
		return err
	}
	label := strings.ToLower(strings.ReplaceAll(u.Site.Name, "_", "-"))
	var secret any = u.Site.Cloud.EnrollmentSecret
	if cloud == "azure" {
		vault, name, ok := strings.Cut(u.Site.Cloud.EnrollmentSecret, "#")
		if !ok {
			return errors.New("an Azure enrollment_secret is written <key vault resource id>#<secret name>")
		}
		secret = map[string]string{"vault_id": vault, "name": name}
	}
	vars := map[string]any{"vantages": map[string]any{label: map[string]any{
		"vantage": map[string]string{"tenant_id": r.p.TenantID, "name": label, "site": label, "region": strings.ToLower(u.Site.Cloud.Region),
			"enrollment_url": strings.TrimRight(r.p.ControlURL, "/"), "agent_address": r.p.AgentAddress, "control_ca_pem": string(ca)},
		"placement": u.Site.Cloud.Placement, root[2]: secret,
	}}}
	if p := u.Site.Cloud.AgentPackage; p != nil {
		vars["vantages"].(map[string]any)[label].(map[string]any)["agent_package"] = map[string]string{"url": p.URL, "sha256": p.SHA256}
	}
	if err := writeInstallJSON(filepath.Join(kit, "terraform.tfvars.json"), vars); err != nil {
		return err
	}
	main := fmt.Sprintf(`# Generated by probectl install for site %s. No credential is stored here.
terraform {
  required_version = ">= 1.5"
  required_providers {
    %s = { source = %q }
  }
}

%s

variable "vantages" {
  type = any
}

module "vantages" {
  source   = %q
  for_each = var.vantages

  vantage       = each.value.vantage
  placement     = each.value.placement
  agent_package = try(each.value.agent_package, null)
  %s = each.value.%s
}

output "instance_ids" {
  value = { for name, deployed in module.vantages : name => deployed.instance_id }
}
`, u.Site.Name, strings.TrimPrefix(root[0], "hashicorp/"), root[0], root[1], filepath.Dir(r.b.path(module)), root[2], root[2])
	if err := os.WriteFile(filepath.Join(kit, "main.tf"), []byte(main), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(r.stdout, "  %s: Terraform root prepared in %s\n    1. store the one-time token from %s in the cloud secret %s\n    2. probectl vantage deploy --dir %s --apply\n    3. run probectl install run again; it waits for this vantage's evidence\n",
		u.Name, kit, filepath.Join(r.tokens, u.Name), u.Site.Cloud.EnrollmentSecret, kit)
	return nil
}

// rmmKit writes the job an MSP pastes into NinjaOne, ConnectWise RMM or Datto
// RMM for one site: the site script from the bundle and its public variables.
// The join token stays in the private token directory for the RMM's protected
// input. The RMM script is commercial code and needs the MSP entitlement.
func (r *installRun) rmmKit(u installUnit) error {
	if err := r.b.verifyFiles("rmm/install-linux.sh"); err != nil {
		return err
	}
	script, err := os.ReadFile(r.b.path("rmm/install-linux.sh"))
	if err != nil {
		return err
	}
	kit := filepath.Join(r.dir, "rmm", u.Name)
	if err := os.MkdirAll(kit, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(kit, "install-linux.sh"), script, 0o700); err != nil { // #nosec G306 -- executable site script
		return err
	}
	variables := fmt.Sprintf("PROBECTL_RMM_VENDOR=%s\nPROBECTL_RMM_SITE_ID=%s\nPROBECTL_RMM_TENANT_ID=%s\nPROBECTL_RMM_ENROLL_URL=%s\nPROBECTL_RMM_GRPC_ADDR=%s\n",
		u.Site.RMM.Vendor, u.Site.RMM.SiteID, strings.ToLower(r.p.TenantID), strings.TrimRight(r.p.ControlURL, "/"), r.p.AgentAddress)
	if err := os.WriteFile(filepath.Join(kit, "job-variables.env"), []byte(variables), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(r.stdout, "  %s: RMM job prepared in %s\n    1. stage control-ca.pem on the device as /etc/probectl-rmm/control-ca.pem\n    2. create the %s job from install-linux.sh with job-variables.env; put the token from %s in the protected PROBECTL_RMM_JOIN_TOKEN input\n    3. run probectl install run again; it waits for this device's evidence\n",
		u.Name, kit, u.Site.RMM.Vendor, filepath.Join(r.tokens, u.Name))
	return nil
}
