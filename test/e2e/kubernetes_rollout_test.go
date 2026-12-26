// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
)

const (
	// The pins of scripts/kyverno_admission_smoke.sh; bump them together.
	kindNodeImage = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5" // kind v0.33.0 release notes
	registryImage = "registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
	craneImage    = "gcr.io/go-containerregistry/crane:v0.22.1@sha256:1f968817b95790bed063f71175aa6b8ff879fa17064020415f3e18bb6e6a36e1"

	registryHost  = "registry:5000"
	agentRepo     = registryHost + "/ctlplne/probectl-ebpf-agent"
	agentsSpace   = "probectl-agent"
	oldVersion    = "v0.7.10"
	targetVersion = "v0.7.11"

	redAgentID, redCollectorID   = "a7000000-0000-4000-8000-000000000011", "a7000000-0000-4000-8000-000000000012"
	blueAgentID, blueCollectorID = "a7000000-0000-4000-8000-000000000021", "a7000000-0000-4000-8000-000000000022"
)

// TestKubernetesRollout proves on real clusters that a rollout verifies the image
// its agents run (docs/ops/fleet-rollout.md): the release control plane, the
// shipped agent chart and image, and one kind cluster for each of two tenants.
func TestKubernetesRollout(t *testing.T) {
	if os.Getenv("PROBECTL_E2E_KIND") != "1" {
		t.Skip("set PROBECTL_E2E_KIND=1 to prove rollout evidence on kind (make e2e-kubernetes; needs docker, kind, kubectl and helm)")
	}
	r := bootRelease(t)
	reg := startRegistry(t, r)
	images := reg.publishAgents(t)
	red := startCluster(t, r, cluster{name: "red", tenant: tenantA, email: adminA, lane: laneA, agent: redAgentID, collector: redCollectorID})
	blue := startCluster(t, r, cluster{name: "blue", tenant: tenantB, email: adminB, lane: laneB, agent: blueAgentID, collector: blueCollectorID})
	red.install(t, images.old.index)
	blue.install(t, images.old.index)

	redRollout, blueRollout := red.plan(t, images.approved), blue.plan(t, images.approved)
	red.expect(t, redRollout, "still on "+oldVersion)

	// The version label says it is the target; the image is another one.
	red.install(t, images.other.index)
	red.expect(t, redRollout, "runs image "+images.other.index)

	refuseForeignTokens(t, r, red, blue)
	red.expect(t, redRollout, "runs image "+images.other.index)

	// The approved image counts only while its evidence is fresh.
	red.install(t, images.approved.index)
	red.kubectl(t, "-n", agentsSpace, "scale", "deployment/agent-probectl-agent-rollout-evidence", "--replicas=0")
	red.kubectl(t, "-n", agentsSpace, "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/instance=agent-rollout-evidence", "--timeout=60s")
	runCmd(t, r.root, r.stack.env, "docker", r.stack.args("exec", "-T", "postgres", "psql", "-U", "probectl", "-d", "probectl", "-v", "ON_ERROR_STOP=1", "-c",
		fmt.Sprintf("UPDATE kubernetes_rollout_reports SET observed_at = observed_at - interval '6 minutes' WHERE tenant_id = '%s'", red.tenant))...)
	red.expect(t, redRollout, "has not reported the deployed artifact digest")
	red.kubectl(t, "-n", agentsSpace, "scale", "deployment/agent-probectl-agent-rollout-evidence", "--replicas=1")
	red.expect(t, redRollout, "")

	// Blue's cluster has not moved, and neither tenant can see the other's rollout.
	blue.expect(t, blueRollout, "still on "+oldVersion)
	for _, c := range []struct {
		reader *cluster
		other  string
	}{{red, blueRollout}, {blue, redRollout}} {
		if code, body := c.reader.api.do(t, http.MethodGet, "/v1/rollouts/"+c.other, nil); code != http.StatusNotFound {
			t.Fatalf("CROSS-TENANT ACCESS: %s read the other tenant's rollout: %d %s", c.reader.name, code, body)
		}
	}
	// A cluster may report the platform's manifest where the rollout names the index.
	blue.install(t, images.approved.manifest)
	blue.expect(t, blueRollout, "")

	if out := runCmdOutput(t, r.root, nil, "docker", "logs", r.project+"-control"); regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.`).MatchString(out) {
		t.Fatal("the control plane logged a Pod token")
	}
	t.Logf("kubernetes rollout PASS: approved image verified on two clusters (by index %s and by manifest %s); another image, four refused tokens and stale evidence stayed unverified",
		images.approved.index, images.approved.manifest)

	t.Run("capture-consent", func(t *testing.T) { proveCaptureConsent(t, r, reg, images.approved.index, red, blue) })
	t.Run("control-plane-rolling-restart", func(t *testing.T) { proveRollingRestart(t, r, reg, red) })
	t.Run("control-plane-behind-a-gateway", func(t *testing.T) { proveGateway(t, r, red) })
}

// refuseForeignTokens presents, under red's own agent certificate, tokens that do
// not prove red's Pod: a cluster signed each of them, for something else.
func refuseForeignTokens(t *testing.T, r *release, red, blue *cluster) {
	t.Helper()
	config, err := crypto.ClientMTLSConfig(filepath.Join(red.identity, "cert.pem"), filepath.Join(red.identity, "key.pem"), r.serverCA)
	if err != nil {
		t.Fatal(err)
	}
	config.ServerName = "localhost"
	conn, err := grpc.NewClient("127.0.0.1:"+r.agentPort, grpc.WithTransportCredentials(credentials.NewTLS(config)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := agentv1.NewAgentServiceClient(conn)
	redPod, bluePod := red.agentPod(t), blue.agentPod(t)
	collectorPod := red.podNamed(t, "app.kubernetes.io/instance=agent-rollout-evidence")
	const audience = "probectl-rollout"
	for _, c := range []struct{ what, token, want string }{
		{"another cluster's token", blue.token(t, "agent-probectl-agent", bluePod, audience), "token_refused"},
		{"a token for the Kubernetes API", red.token(t, "agent-probectl-agent", redPod, "https://kubernetes.default.svc.cluster.local"), "token_refused"},
		{"the token of a Pod that is no agent", red.token(t, "agent-probectl-agent-rollout-evidence", collectorPod, audience), "unknown_pod"},
		{"a made-up token", "not.a.token", "token_refused"},
		{"its own Pod's token", red.token(t, "agent-probectl-agent", redPod, audience), ""},
	} {
		answer, err := client.PresentKubernetesPod(t.Context(), &agentv1.PresentKubernetesPodRequest{Token: c.token})
		if err != nil || answer.GetReason() != c.want || answer.GetAccepted() != (c.want == "") {
			t.Fatalf("%s was answered %q (%v), want %q", c.what, answer.GetReason(), err, c.want)
		}
	}
}

// agentImage is one image as a registry serves it: the index that a release signs
// and the manifest it names for this platform.
type agentImage struct{ index, manifest string }

type agentImages struct{ old, approved, other agentImage }

// registry is a TLS registry on the run's network, filled with crane there, so
// that neither this host's Docker daemon nor its trust store is involved.
type registry struct{ r *release }

func startRegistry(t *testing.T, r *release) registry {
	t.Helper()
	name, reg := r.project+"-registry", registry{r}
	runCmd(t, r.root, nil, "docker", "run", "-d", "--name", name, "--network", r.network, "--network-alias", "registry",
		"-v", r.tlsDir+":/certs:ro", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--tmpfs", "/var/lib/registry:mode=1777",
		"-e", "REGISTRY_HTTP_TLS_CERTIFICATE=/certs/tls.crt", "-e", "REGISTRY_HTTP_TLS_KEY=/certs/tls.key", registryImage)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", name).Run() })
	waitFor(t, "the run's registry", 30*time.Second, func() bool {
		return exec.Command("docker", reg.crane(t, "catalog", registryHost)...).Run() == nil
	})
	return reg
}

func (reg registry) crane(t *testing.T, args ...string) []string {
	t.Helper()
	return append([]string{"run", "--rm", "--network", reg.r.network, "-v", reg.r.work + ":" + containerWorkDir,
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "-e", "SSL_CERT_FILE=" + reg.r.ctl.path(t, reg.r.serverCA), "-e", "HOME=/tmp", craneImage}, args...)
}

// digest runs crane and returns the digest it names last.
func (reg registry) digest(t *testing.T, args ...string) string {
	t.Helper()
	out := runCmdOutput(t, reg.r.root, nil, "docker", reg.crane(t, args...)...)
	found := regexp.MustCompile(`sha256:[0-9a-f]{64}`).FindAllString(out, -1)
	if len(found) == 0 {
		t.Fatalf("crane named no digest: %s", out)
	}
	return found[len(found)-1]
}

// push copies an image of this host's daemon into the registry.
func (reg registry) push(t *testing.T, image, ref string) string {
	t.Helper()
	archive := filepath.Join(reg.r.work, "push.tar")
	runCmd(t, reg.r.root, nil, "docker", "save", "-o", archive, image)
	defer os.Remove(archive)
	return reg.digest(t, "push", reg.r.ctl.path(t, archive), ref)
}

// publishAgents builds the shipped agent image at two versions. The third image
// is the target version with one more label: the same version string and another
// digest.
func (reg registry) publishAgents(t *testing.T) agentImages {
	t.Helper()
	index := func(tag, manifest string) agentImage {
		t.Helper()
		return agentImage{manifest: manifest, index: reg.digest(t, "index", "append", "-m", agentRepo+"@"+manifest, "-t", agentRepo+":"+tag)}
	}
	build := func(version string) agentImage {
		t.Helper()
		image := reg.r.project + "/probectl-ebpf-agent:" + version
		if prebuilt := strings.TrimSpace(os.Getenv("PROBECTL_E2E_AGENT_IMAGE")); prebuilt != "" {
			image = prebuilt + ":" + version
		} else {
			runCmd(t, reg.r.root, nil, "docker", "buildx", "build", "--load", "--provenance=false", "-f", "deploy/docker/Dockerfile.ebpf",
				"--build-arg", "VERSION="+version, "-t", image, ".")
			t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", image).Run() })
		}
		return index(version, reg.push(t, image, agentRepo+":"+version+"-single"))
	}
	images := agentImages{old: build(oldVersion), approved: build(targetVersion)}
	images.other = index("other", reg.digest(t, "mutate", "--label", "example.other=true", "-t", agentRepo+":other-single", agentRepo+"@"+images.approved.manifest))
	return images
}

// cluster is one tenant's kind cluster with the shipped agent chart in it.
type cluster struct {
	name, tenant, email, lane, agent, collector string

	r                 *release
	api               api
	node, kubeconfig  string
	identity, binding string
	capture           map[string]any // the chart's l7Capture, when the tenant consents
}

func startCluster(t *testing.T, r *release, c cluster) *cluster {
	t.Helper()
	c.r = r
	// kind names the node "<cluster>-control-plane", and Kubernetes labels it with
	// that name: 63 characters at most.
	c.node = fmt.Sprintf("probectl-qa-e2e-%d-%s", os.Getpid(), c.name)
	c.kubeconfig = filepath.Join(r.work, c.name+".kubeconfig")
	c.api = r.as(t, c.tenant, c.email, []string{"tenant.read", "agent.read", "agent.write"})

	// The node trusts the run's registry the way containerd documents it.
	trust := filepath.Join(r.work, "registry-trust", registryHost)
	if err := os.MkdirAll(trust, 0o755); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(r.serverCA)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(trust, "ca.crt"), string(ca))
	writeFile(t, filepath.Join(trust, "hosts.toml"), fmt.Sprintf("server = \"https://%s\"\n\n[host.\"https://%s\"]\n  ca = \"/etc/containerd/certs.d/%s/ca.crt\"\n",
		registryHost, registryHost, registryHost))
	config := filepath.Join(r.work, c.name+"-kind.yaml")
	writeFile(t, config, fmt.Sprintf(`kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  extraMounts:
  - hostPath: %q
    containerPath: /etc/containerd/certs.d
    readOnly: true
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry]
    config_path = "/etc/containerd/certs.d"
`, filepath.Dir(trust)))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("---- %s cluster ----\n%s", c.name, c.diagnose())
		}
		_ = exec.Command("kind", "delete", "cluster", "--name", c.node).Run()
	})
	runCmd(t, r.root, []string{"KIND_EXPERIMENTAL_DOCKER_NETWORK=" + r.network}, "kind", "create", "cluster", "--name", c.node,
		"--config", config, "--image", kindNodeImage, "--kubeconfig", c.kubeconfig, "--wait", "180s")

	c.kubectl(t, "create", "namespace", agentsSpace)
	c.kubectl(t, "label", "namespace", agentsSpace, "pod-security.kubernetes.io/enforce=privileged")

	// The agent's channel certificate, the evidence collector's own identity and
	// its assignment to this namespace: the operator's steps.
	c.identity = registerIdentity(t, c.api, r.cli, c.tenant, c.agent, "ebpf", c.name+"-agents", r.serverCA)
	registerCollector(t, r.cli, r.cliWithInput, c.tenant, c.collector, c.name+"-evidence")
	evidence := registerIdentity(t, c.api, r.cli, c.tenant, c.collector, "entity", c.name+"-evidence", r.serverCA)
	var context struct {
		ID string `json:"context_id"`
	}
	c.api.json(t, http.StatusCreated, http.MethodPost, "/v1/entity-contexts", map[string]string{"site_label": c.name, "vrf_label": "default"}, &context)
	c.api.json(t, http.StatusOK, http.MethodPut, "/v1/entity-source-contexts", map[string]string{
		"agent_id": c.collector, "source_kind": "agent_site", "source_ref": c.collector, "context_id": context.ID}, nil)
	var source struct {
		ID string `json:"id"`
	}
	c.api.json(t, http.StatusCreated, http.MethodPost, "/v1/entity-contexts/"+context.ID+"/kubernetes-inventory-sources", map[string]string{
		"cluster_id": strings.TrimSpace(c.kubectl(t, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}")),
		"namespace":  agentsSpace, "agent_id": c.collector}, &source)
	c.binding = source.ID

	for name, directory := range map[string]string{"agent-identity": c.identity, "evidence-identity": evidence} {
		c.kubectl(t, "-n", agentsSpace, "create", "secret", "generic", name, "--from-file="+directory)
	}
	bus := mkdir(t, r.work, c.name+"-bus")
	writeFile(t, filepath.Join(bus, "ca.crt"), string(ca))
	writeFile(t, filepath.Join(bus, "username"), kafkaSASLUser)
	writeFile(t, filepath.Join(bus, "password"), r.secrets.kafkaSASL)
	c.kubectl(t, "-n", agentsSpace, "create", "secret", "generic", "bus", "--from-file="+bus)
	return &c
}

// install runs the shipped chart at one image digest and waits for its Pods.
func (c *cluster) install(t *testing.T, digest string) {
	t.Helper()
	capture := c.capture
	if capture == nil {
		capture = map[string]any{"enabled": false}
	}
	values, err := json.Marshal(map[string]any{
		"tenantID": c.tenant, "agentID": c.agent, "l7Capture": capture,
		"image": map[string]any{"repository": agentRepo, "tag": "e2e@" + digest},
		// Signatures are scripts/kyverno_admission_smoke.sh's subject.
		"admission": map[string]any{
			"imageIntegrity":    map[string]any{"enabled": false, "acceptedRisk": "throwaway cluster without Kyverno"},
			"capabilityPosture": map[string]any{"enabled": false}},
		"bus": map[string]any{"brokers": []string{kafkaInternalBroker}, "namespace": c.lane,
			"tls":  map[string]any{"existingSecret": "bus"},
			"sasl": map[string]any{"mechanism": "plain", "existingSecret": "bus"}},
		"controlPlane": map[string]any{"grpcAddr": "control:" + agentListen, "apiURL": "https://control:" + apiListen, "policyInterval": "30s",
			"identity": map[string]any{"existingSecret": "agent-identity"}},
		"rolloutEvidence": map[string]any{"kubernetes": map[string]any{"enabled": true, "interval": "10s",
			"collector": map[string]any{"agentID": c.collector, "bindingID": c.binding, "interval": "5s",
				"identity": map[string]any{"existingSecret": "evidence-identity"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(c.r.work, c.name+"-values.json")
	writeFile(t, file, string(values))
	runCmd(t, c.r.root, nil, "helm", "upgrade", "--install", "agent", "deploy/helm/probectl-agent", "--kubeconfig", c.kubeconfig,
		"-n", agentsSpace, "-f", file, "--wait", "--timeout", "5m")
	c.kubectl(t, "-n", agentsSpace, "rollout", "status", "daemonset/agent-probectl-agent", "--timeout=5m")
}

// plan creates a rollout to an image and releases its first wave. Planning
// refuses until the cluster has reported the agent's Pods.
func (c *cluster) plan(t *testing.T, target agentImage) string {
	t.Helper()
	var created struct {
		ID    string `json:"id"`
		Waves []struct {
			Agents int `json:"agents"`
		} `json:"waves"`
	}
	arch := strings.TrimSpace(runCmdOutput(t, c.r.root, nil, "docker", "version", "-f", "{{.Server.Arch}}"))
	waitFor(t, c.name+"'s agent to be reported by its cluster", 2*time.Minute, func() bool {
		c.r.running()
		code, body := c.api.do(t, http.MethodPost, "/v1/rollouts", map[string]any{
			"version": targetVersion, "digest": target.index, "kubernetes": true,
			"manifests": map[string]string{"linux/" + arch: target.manifest}, "verify_method": "cosign verify"})
		if code != http.StatusCreated {
			return false
		}
		return json.Unmarshal(body, &created) == nil && created.ID != ""
	})
	if len(created.Waves) != 1 || created.Waves[0].Agents != 1 {
		t.Fatalf("%s's rollout holds other than its one agent: %+v", c.name, created.Waves)
	}
	c.api.json(t, http.StatusOK, http.MethodPost, "/v1/rollouts/"+created.ID+"/advance", nil, nil)
	return created.ID
}

// expect verifies until the wave gives this reason, or completes for "".
func (c *cluster) expect(t *testing.T, rollout, reason string) {
	t.Helper()
	var state struct {
		Done       bool     `json:"done"`
		Stragglers []string `json:"stragglers"`
	}
	var last string
	defer func() {
		if t.Failed() {
			t.Logf("%s's last verification: %s", c.name, last)
		}
	}()
	waitFor(t, fmt.Sprintf("%s's rollout to answer %q", c.name, reason), 2*time.Minute, func() bool {
		c.r.running()
		code, body := c.api.do(t, http.MethodPost, "/v1/rollouts/"+rollout+"/verify", nil)
		last = string(body)
		state.Done, state.Stragglers = false, nil
		if code != http.StatusOK || json.Unmarshal(body, &state) != nil {
			return false
		}
		if state.Done && reason != "" {
			t.Fatalf("%s's wave completed; it should say %q", c.name, reason)
		}
		return state.Done || reason != "" && strings.Contains(strings.Join(state.Stragglers, "\n"), reason)
	})
}

func (c *cluster) kubectl(t *testing.T, args ...string) string {
	t.Helper()
	return runCmdOutput(t, c.r.root, nil, "kubectl", append([]string{"--kubeconfig", c.kubeconfig}, args...)...)
}

func (c *cluster) agentPod(t *testing.T) string {
	t.Helper()
	return c.podNamed(t, "probectl.dev/agent-id="+c.agent)
}

func (c *cluster) podNamed(t *testing.T, selector string) string {
	t.Helper()
	return strings.TrimSpace(c.kubectl(t, "-n", agentsSpace, "get", "pod", "-l", selector, "-o", "jsonpath={.items[0].metadata.name}"))
}

// token asks the cluster itself for a token bound to one of its Pods.
func (c *cluster) token(t *testing.T, account, pod, audience string) string {
	t.Helper()
	return strings.TrimSpace(c.kubectl(t, "-n", agentsSpace, "create", "token", account, "--audience", audience,
		"--bound-object-kind", "Pod", "--bound-object-name", pod))
}

func (c *cluster) diagnose() string {
	var out strings.Builder
	for _, args := range [][]string{
		{"get", "pods", "-A", "-o", "wide"},
		{"-n", agentsSpace, "describe", "pods"},
		{"-n", agentsSpace, "logs", "daemonset/agent-probectl-agent", "--all-containers", "--tail=60"},
		{"-n", agentsSpace, "logs", "deployment/agent-probectl-agent-rollout-evidence", "--tail=60"},
	} {
		text, _ := exec.Command("kubectl", append([]string{"--kubeconfig", c.kubeconfig}, args...)...).CombinedOutput()
		if len(text) > 12000 {
			text = text[len(text)-12000:]
		}
		fmt.Fprintf(&out, "$ kubectl %s\n%s\n", strings.Join(args, " "), text)
	}
	return out.String()
}
