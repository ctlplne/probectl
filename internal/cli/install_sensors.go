// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
)

// A customer asks for telemetry; the installer picks the program. Each program
// stays a separate binary, package, service account and privilege set. Nothing
// here merges two sensors into one process or grants one the other's rights.
type installSensorSpec struct {
	Program   string // package and systemd unit suffix: probectl-<Program>
	Plane     string // collector registration plane; empty for the mTLS canary
	MTLS      bool   // enrolls a tenant-bound SVID and streams over the agent listener
	Privilege string // what the program runs with, shown in the plan
	Evidence  string // the measurement that proves it, shown in the plan
}

var installSensors = map[string]installSensorSpec{
	"synthetic": {Program: "agent", MTLS: true, Privilege: "own account, no capabilities",
		Evidence: "a successful HTTPS probe result from this agent for this site's target"},
	"endpoint": {Program: "endpoint", Plane: "endpoint", MTLS: true, Privilege: "own account, CAP_NET_RAW only",
		Evidence: "an endpoint session reported by this device"},
	"flow": {Program: "flow-agent", Plane: "flow", Privilege: "own account, no capabilities, UDP listeners",
		Evidence: "valid flow records received from an exporter by this collector"},
	"device": {Program: "device-agent", Plane: "device", Privilege: "own account, no capabilities",
		Evidence: "a successful device collection by this collector"},
	"ebpf": {Program: "ebpf-agent", Plane: "ebpf", Privilege: "own account, CAP_BPF and CAP_PERFMON only",
		Evidence: "service edges observed by this host agent"},
}

// installPaths maps an environment to the deployment path and the telemetry it
// can carry. A pair that is not listed cannot be installed through this door,
// and the plan says so instead of guessing.
var installPaths = map[string]struct {
	Path      string
	Telemetry []string
	Executes  bool // the installer runs the path itself; false = it prepares a kit and waits for evidence
}{
	"linux":      {"ansible", []string{"synthetic", "flow", "device", "ebpf", "endpoint"}, true},
	"kubernetes": {"helm", []string{"ebpf"}, true},
	"aws":        {"terraform", []string{"synthetic"}, false},
	"azure":      {"terraform", []string{"synthetic"}, false},
	"gcp":        {"terraform", []string{"synthetic"}, false},
	"rmm":        {"rmm", []string{"synthetic"}, false},
}

// installUnsupported lists what a customer may reasonably ask for and cannot
// yet get from this installer, with the reason and the manual route.
var installUnsupported = [][3]string{
	{"windows, macos", "endpoint", "no signed Windows MSI or macOS pkg is published yet; build and sign per docs/endpoint-deploy.md"},
	{"windows, macos", "synthetic, flow, device, ebpf", "sensor packages are Linux only (deb and rpm, amd64 and arm64)"},
	{"kubernetes", "synthetic, flow, device, endpoint", "only the eBPF host agent ships a Helm chart; run the others on a Linux host"},
	{"aws, azure, gcp", "flow, device, ebpf, endpoint", "the cloud vantage modules deploy the synthetic agent only"},
	{"rmm", "flow, device, ebpf, endpoint", "the RMM site script enrolls the synthetic agent only (MSP tier, Linux)"},
	{"linux (not systemd, or not Debian/RHEL family)", "all", "packages need systemd and apt or dnf/yum"},
	{"docker compose host", "control plane", "use docs/install.md; the installer deploys the control plane to Kubernetes only"},
	{"any", "BGP/BMP, cloud metrics, browser synthetics", "run from the control plane or their own images; see docs/advanced-operations.md"},
}

var installAgentPackageURL = regexp.MustCompile(`^https://[^\s]+\.(deb|rpm)$`)

func printInstallPlatforms(w io.Writer) {
	fmt.Fprintln(w, "Installable through probectl install:")
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  ENVIRONMENT\tTELEMETRY\tPROGRAM\tPATH\tRUNS WITH")
	envs := make([]string, 0, len(installPaths))
	for env := range installPaths {
		envs = append(envs, env)
	}
	sort.Strings(envs)
	for _, env := range envs {
		route := installPaths[env]
		for _, t := range route.Telemetry {
			spec := installSensors[t]
			path := route.Path
			if !route.Executes {
				path += " (prepared kit; you run it)"
			}
			fmt.Fprintf(tw, "  %s\t%s\tprobectl-%s\t%s\t%s\n", env, t, spec.Program, path, spec.Privilege)
		}
	}
	fmt.Fprintln(tw, "  kubernetes (control)\tcontrol plane\tprobectl-control\thelm\tsigned chart, digest-pinned image")
	_ = tw.Flush()
	fmt.Fprintln(w, "\nNot yet installable through this door:")
	tw = tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  ENVIRONMENT\tTELEMETRY\tWHY, AND WHAT TO DO INSTEAD")
	for _, row := range installUnsupported {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", row[0], row[1], row[2])
	}
	_ = tw.Flush()
	fmt.Fprintln(w, "\nController: Linux amd64 or arm64 with cosign; ansible-playbook for Linux hosts, helm and kubectl for Kubernetes, terraform or tofu for cloud.")
}

// installUnit is one sensor program on one site: the thing that is deployed,
// retried, deferred and proven on its own.
type installUnit struct {
	Name   string
	Sensor string
	Spec   installSensorSpec
	Path   string
	ID     string
	Site   installSite
}

func siteTelemetry(s installSite) []string {
	if len(s.Telemetry) == 0 {
		return []string{"synthetic"}
	}
	return s.Telemetry
}

func siteInstallUnits(s installSite) []installUnit {
	var units []installUnit
	for _, t := range siteTelemetry(s) {
		u := installUnit{Name: s.Name + "-" + t, Sensor: t, Spec: installSensors[t], Path: installPaths[s.Environment].Path, Site: s, ID: s.SensorIDs[t]}
		if t == "synthetic" {
			u.Name, u.ID = s.Name, s.AgentID // the canary keeps the site's own name and id
		}
		units = append(units, u)
	}
	return units
}

func validateInstallSite(p installPlan, s installSite, ids map[string]bool) error {
	route, ok := installPaths[s.Environment]
	if !ok {
		return fmt.Errorf("environment %q cannot be installed through this door (see: probectl install platforms)", s.Environment)
	}
	seen := map[string]bool{}
	for _, t := range siteTelemetry(s) {
		if _, known := installSensors[t]; !known || seen[t] {
			return fmt.Errorf("telemetry %q is unknown or repeated; choose from synthetic, flow, device, ebpf, endpoint", t)
		}
		seen[t] = true
		if !containsString(route.Telemetry, t) {
			return fmt.Errorf("%s telemetry cannot be installed on %s through this door (see: probectl install platforms)", t, s.Environment)
		}
		if err := validateInstallTelemetry(p, s, t); err != nil {
			return err
		}
	}
	for _, id := range append(mapValues(s.SensorIDs), s.AgentID) {
		if id == "" {
			continue
		}
		if !installUUID.MatchString(id) || ids[strings.ToLower(id)] {
			return errors.New("agent ids must be unique UUIDs (omit them to have the plan generate them)")
		}
		ids[strings.ToLower(id)] = true
	}
	return validateInstallSiteRoute(s, route.Path)
}

func validateInstallTelemetry(p installPlan, s installSite, t string) error {
	switch t {
	case "synthetic", "endpoint":
		// A cloud or RMM vantage runs the tenant's centrally assigned tests,
		// so only a host the installer configures itself needs a target here.
		if needsTarget := installPaths[s.Environment].Executes; (needsTarget || s.Target != "") && !validInstallHTTPS(s.Target) {
			return fmt.Errorf("%s telemetry needs an HTTPS target", t)
		}
	case "device":
		if s.Device == nil || s.Device.Address == "" || !installName.MatchString(s.Device.Credential) ||
			!containsString([]string{"snmpv2c", "snmpv3", "gnmi"}, s.Device.Transport) {
			return errors.New("device telemetry needs device.address, device.transport (snmpv2c, snmpv3 or gnmi) and device.credential, the NAME of a runtime secret reference")
		}
	case "flow":
		if s.Flow == nil || len(s.Flow.AllowedSources) == 0 {
			return errors.New("flow telemetry needs flow.allowed_sources, the exporter CIDRs this collector accepts")
		}
		for _, cidr := range s.Flow.AllowedSources {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("flow.allowed_sources entry %q is not a CIDR", cidr)
			}
		}
	}
	if spec := installSensors[t]; !spec.MTLS {
		if p.Bus == nil || len(p.Bus.Brokers) == 0 {
			return fmt.Errorf("%s telemetry publishes to the bus: set bus.brokers", t)
		}
		for _, broker := range p.Bus.Brokers {
			if !validInstallHostPort(broker) {
				return fmt.Errorf("bus broker %q must be host:port", broker)
			}
		}
		if c := p.Bus.CredentialsOn; c != "" && c != "dropin" && c != "none" {
			return errors.New("bus.credentials must be dropin or none")
		}
	}
	return nil
}

func validateInstallSiteRoute(s installSite, path string) error {
	switch path {
	case "ansible":
		if net.ParseIP(s.Host) == nil && !validInstallDNS(s.Host) {
			return errors.New("needs a valid host")
		}
		if s.SSHPort < 0 || s.SSHPort > 65535 || (s.SSHUser != "" && !installName.MatchString(s.SSHUser)) {
			return errors.New("ssh_user or ssh_port is invalid")
		}
	case "helm":
		k := s.Kubernetes
		if k == nil || k.KubeContext == "" || strings.ContainsAny(k.KubeContext, " \t\n\r") || !installName.MatchString(k.Namespace) ||
			!installName.MatchString(k.Release) || k.Values == "" {
			return errors.New("a kubernetes site needs kubernetes.kube_context, namespace, release and values")
		}
	case "terraform":
		c := s.Cloud
		if c == nil || !installName.MatchString(c.Region) || c.EnrollmentSecret == "" || strings.ContainsAny(c.EnrollmentSecret, " \t\n\r\"") ||
			!json.Valid(c.Placement) || len(c.Placement) < 2 || c.Placement[0] != '{' {
			return errors.New("a cloud site needs cloud.region, cloud.enrollment_secret (a secret REFERENCE) and a cloud.placement object")
		}
		if strings.HasPrefix(c.EnrollmentSecret, "pjt_") {
			return errors.New("cloud.enrollment_secret must name the cloud secret, not contain the join token")
		}
		if p := c.AgentPackage; p != nil && (!installAgentPackageURL.MatchString(p.URL) || !installSHA256.MatchString(p.SHA256)) {
			return errors.New("cloud.agent_package needs an HTTPS url ending in .deb or .rpm and the file's sha256 (64 lowercase hex)")
		}
	case "rmm":
		r := s.RMM
		if r == nil || !containsString([]string{"ninjaone", "connectwise-rmm", "datto-rmm"}, r.Vendor) || r.SiteID == "" || strings.ContainsAny(r.SiteID, " \t\n\r'\"") {
			return errors.New("an rmm site needs rmm.vendor (ninjaone, connectwise-rmm or datto-rmm) and rmm.site_id")
		}
	}
	return nil
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// readInstallSitesCSV reads a site list a customer already keeps in a
// spreadsheet. telemetry and flow_allowed_sources are "+"-joined lists;
// environment defaults to linux. Nested site settings use flat column names.
func readInstallSitesCSV(path string) ([]installSite, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-named site list
	if err != nil {
		return nil, fmt.Errorf("sites_file: %w", err)
	}
	defer f.Close()
	const maxSitesFileBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxSitesFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("sites_file: %w", err)
	}
	if len(data) > maxSitesFileBytes {
		return nil, errors.New("sites_file exceeds 4 MiB")
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil || len(rows) < 2 {
		return nil, errors.New("sites_file must be CSV with a header row and at least one site")
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(name))] = i
	}
	for _, need := range []string{"name", "host"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("sites_file header needs a %q column (name,host,environment,telemetry,target,target_ca_file,allow_private_target,ssh_user)", need)
		}
	}
	cell := func(row []string, name string) string {
		if i, ok := col[name]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	var sites []installSite
	for rowNumber, row := range rows[1:] {
		s := installSite{Name: cell(row, "name"), Host: cell(row, "host"), Environment: cell(row, "environment"), Target: cell(row, "target")}
		s.TargetCAFile = cell(row, "target_ca_file")
		if v := cell(row, "allow_private_target"); v != "" {
			s.AllowPrivateTarget, err = strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("sites_file row %d: allow_private_target must be true or false", rowNumber+2)
			}
		}
		s.SSHUser = cell(row, "ssh_user")
		if v := cell(row, "ssh_port"); v != "" {
			s.SSHPort, err = strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("sites_file row %d: ssh_port must be a number", rowNumber+2)
			}
		}
		s.AgentID = cell(row, "agent_id")
		if v := cell(row, "sensor_ids"); v != "" {
			if err := json.Unmarshal([]byte(v), &s.SensorIDs); err != nil || s.SensorIDs == nil {
				return nil, fmt.Errorf("sites_file row %d: sensor_ids must be a JSON object of sensor UUIDs", rowNumber+2)
			}
		}
		if s.Environment == "" {
			s.Environment = "linux"
		}
		if t := cell(row, "telemetry"); t != "" {
			s.Telemetry = strings.Split(t, "+")
		}
		if v := cell(row, "flow_allowed_sources"); v != "" {
			s.Flow = &installFlow{AllowedSources: strings.Split(v, "+")}
			for i := range s.Flow.AllowedSources {
				s.Flow.AllowedSources[i] = strings.TrimSpace(s.Flow.AllowedSources[i])
			}
		}
		if address, transport, credential := cell(row, "device_address"), cell(row, "device_transport"), cell(row, "device_credential"); address != "" || transport != "" || credential != "" {
			s.Device = &installDevice{Address: address, Transport: transport, Credential: credential}
		}
		if context, namespace, release, values := cell(row, "kubernetes_kube_context"), cell(row, "kubernetes_namespace"), cell(row, "kubernetes_release"), cell(row, "kubernetes_values"); context != "" || namespace != "" || release != "" || values != "" {
			s.Kubernetes = &installKubernetes{KubeContext: context, Namespace: namespace, Release: release, Values: values}
		}
		if region, secret, placement := cell(row, "cloud_region"), cell(row, "cloud_enrollment_secret"), cell(row, "cloud_placement"); region != "" || secret != "" || placement != "" {
			s.Cloud = &installCloud{Region: region, EnrollmentSecret: secret, Placement: json.RawMessage(placement)}
			if url, sum := cell(row, "cloud_agent_package_url"), cell(row, "cloud_agent_package_sha256"); url != "" || sum != "" {
				s.Cloud.AgentPackage = &installAgentPackage{URL: url, SHA256: sum}
			}
		}
		if vendor, siteID := cell(row, "rmm_vendor"), cell(row, "rmm_site_id"); vendor != "" || siteID != "" {
			s.RMM = &installRMM{Vendor: vendor, SiteID: siteID}
		}
		sites = append(sites, s)
	}
	return sites, nil
}
