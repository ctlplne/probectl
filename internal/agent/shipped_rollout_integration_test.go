// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package agent_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/ctlplne/probectl/internal/agent"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/endpoint/wire"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

const (
	rolloutRunningVersion = "v0.2.0"
	rolloutTargetVersion  = "v0.2.1"
)

// rolloutLane is one tenant: its operator session and CLI credential, its one
// enrolled managed device, and the installer its operator approved.
type rolloutLane struct {
	slug, tenant, cookie, token string
	device, identityDir, config string
	installer                   []byte
	digest, executable          string
	rollout                     string
}

// rolloutView is the public shape of GET /v1/rollouts and its actions.
type rolloutView struct {
	ID       string `json:"id"`
	Target   string `json:"target"`
	Digest   string `json:"digest"`
	Halted   bool   `json:"halted"`
	Done     bool   `json:"done"`
	Progress string `json:"progress"`
	// ExcludedCollectors is absent (nil) on a rollout without executables.
	ExcludedCollectors *int `json:"excluded_collectors"`
	Waves              []struct {
		Cohort string `json:"cohort"`
		Agents int    `json:"agents"`
		Status string `json:"status"`
	} `json:"waves"`
	Stragglers  []string          `json:"stragglers"`
	Executables map[string]string `json:"executables"`
	Endpoint    *struct {
		Platform           string `json:"platform"`
		ExecutableIdentity string `json:"executable_identity"`
	} `json:"endpoint"`
}

// rolloutDevice is the enrolled device's side of the agent mTLS channel: the
// production client over the identity the shipped endpoint binary enrolled.
type rolloutDevice struct {
	client  *agent.Client
	id      string
	process wire.ManagedProcess
}

// TestEndpointRolloutReachesOnlyItsEnrolledTenantDevice is the F28 receipt:
// two tenants' operators plan, release and verify a staged rollout on the
// shipped control plane through the CLI, the API and the rendered console,
// and the control plane delivers each released installer to that tenant's
// enrolled device over the agent mTLS listener — and to nobody else.
func TestEndpointRolloutReachesOnlyItsEnrolledTenantDevice(t *testing.T) {
	stack := shipped.Start(t, shipped.Options{Name: "fleetrollout", TenantBand: 3})
	operator := stack.OnboardOperator(t, "root@msp-rollout-receipt.example")
	platform := rolloutPlatform()
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	var lanes [2]*rolloutLane
	var running [2]*rolloutDevice
	for i, email := range []string{"ada@acme.example", "bob@globex.example"} {
		lanes[i] = newRolloutLane(t, stack, operator, fmt.Sprintf("rollout-%s-%d", stamp, i), email, platform)
		running[i] = lanes[i].connect(t, stack, platform, rolloutRunningVersion)
		running[i].beat(t, "")
		lanes[i].plan(t, stack, platform)
	}
	owner, sibling := lanes[0], lanes[1]
	checkRolloutListsStayApart(t, stack, lanes)

	// A planned wave is not a release: nothing reaches the device yet.
	for i, lane := range lanes {
		running[i].refused(t, lane.rollout, platform, "its wave was not released")
	}
	// The sibling's operator can neither read nor move the owner's rollout.
	sibling.cannotOperate(t, stack, owner)
	owner.cannotOperate(t, stack, sibling)

	// Release: the owner through the CLI, the sibling through the console.
	var advanced rolloutView
	stack.MustCLI(t, owner.env(), &advanced, "rollout", "advance", owner.rollout)
	if advanced.ID != owner.rollout || len(advanced.Waves) != 1 || advanced.Waves[0].Status != "applying" {
		t.Fatalf("the CLI advance did not release the owner's one wave: %+v", advanced)
	}
	sibling.console(t, stack, "dark", owner, "Advance one wave", "Applying externally")
	if got := sibling.read(t, stack); len(got.Waves) != 1 || got.Waves[0].Status != "applying" {
		t.Fatalf("the console advance did not reach the server: %+v", got)
	}

	// Controller to device: each released installer arrives intact over mTLS.
	for i, lane := range lanes {
		other := lanes[1-i]
		running[i].refused(t, other.rollout, platform, "it belongs to another tenant")
		staged := filepath.Join(t.TempDir(), "installer.pkg")
		meta, err := running[i].client.DownloadEndpointPackage(t.Context(), lane.rollout, platform, staged)
		if err != nil {
			t.Fatalf("%s: the released installer did not reach its enrolled device: %v", lane.slug, err)
		}
		got, err := os.ReadFile(staged)
		if err != nil || !bytes.Equal(got, lane.installer) || bytes.Equal(got, other.installer) {
			t.Fatalf("%s: the device staged different bytes than its operator approved (%d bytes): %v", lane.slug, len(got), err)
		}
		if meta.GetPackageDigest() != lane.digest || meta.GetExecutableIdentity() != lane.executable ||
			meta.GetVersion() != rolloutTargetVersion || meta.GetPlatform() != platform {
			t.Fatalf("%s: the delivered release metadata is not the approved plan: %v", lane.slug, meta)
		}
		lane.stageWithShippedBinary(t, stack, platform)
	}

	// The wave stays open until the registry sees the new code running.
	var pending struct {
		Complete   bool     `json:"complete"`
		Stragglers []string `json:"stragglers"`
	}
	stack.MustCLI(t, owner.env(), &pending, "rollout", "verify", owner.rollout)
	if got := owner.read(t, stack); got.Done || len(got.Stragglers) != 1 || !strings.Contains(got.Stragglers[0], owner.device) {
		t.Fatalf("a wave whose device still runs %s was not held open with its straggler: %+v", rolloutRunningVersion, got)
	}

	// The device management system installs the staged package; the new
	// process registers and reports the identity of the code it runs.
	for i, lane := range lanes {
		_ = running[i].client.Close()
		installed := lane.connect(t, stack, platform, rolloutTargetVersion)
		installed.beat(t, lane.executable)
	}
	var verified rolloutView
	stack.MustCLI(t, owner.env(), &verified, "rollout", "verify", owner.rollout)
	if !verified.Done || verified.Waves[0].Status != "complete" {
		t.Fatalf("the CLI verify did not complete the owner's wave: %+v", verified)
	}
	sibling.console(t, stack, "dark", owner, "Verify health gate", "Verified complete")

	for i, lane := range lanes {
		lane.checkCompleted(t, stack, lanes[1-i])
	}
	checkRolloutListsStayApart(t, stack, lanes)
	testsupport.RenderUI(t, testsupport.RenderSpec{
		URL: stack.BaseURL + "/ui/admin", CAFile: stack.CAFile, TrustCertFiles: stack.TrustCerts(), Theme: "light",
		Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: owner.cookie}},
		Expect:  []string{"Staged rollout control", owner.rollout, owner.digest, owner.executable, "Verified complete"},
		Absent:  []string{sibling.rollout, sibling.digest, sibling.executable, sibling.device},
	})
	checkAgentRolloutVerifiesTheMeasuredExecutable(t, stack, owner, sibling)
}

// checkAgentRolloutVerifiesTheMeasuredExecutable rolls the owner's shipped
// gRPC agent from the development build to a stamped release build. The
// operator supplies the release binary's SHA-256; the agent measures the
// executable it runs and reports it over mTLS; verification completes only on
// a matching measurement observed after the wave was released.
func checkAgentRolloutVerifiesTheMeasuredExecutable(t *testing.T, stack *shipped.Stack, owner, sibling *rolloutLane) {
	t.Helper()
	const release = "v0.2.2"
	platform := runtime.GOOS + "/" + runtime.GOARCH
	name, agentID := owner.slug+"-agent", uuid.NewString()
	identity := stack.EnrollAgent(t, owner.tenant, agentID, name)
	development := stack.Agent
	t.Cleanup(func() { stack.Agent = development })
	stack.StartAgent(t, identity, name, []string{"noop"}, "")
	awaitAgentBuild(t, stack, owner, agentID, "0.0.0-dev")

	// The operator's inputs: the release binary's digest, as the release's
	// signed checksums list it, and the digest of the artifact that ships it.
	released := stack.BuildAgentRelease(t, release)
	expected, wrong := fileDigest(t, released), fileDigest(t, development)
	artifact := "sha256:" + hex.EncodeToString(crypto.Hash([]byte("agent image "+owner.slug)))
	plan := func(executable string) rolloutView {
		body, err := json.Marshal(map[string]string{"version": release, "digest": artifact,
			"verify_method": "cosign verify-blob --bundle checksums.txt.sigstore.json checksums.txt"})
		if err != nil {
			t.Fatal(err)
		}
		var planned rolloutView
		stack.MustCLI(t, owner.env(), &planned, "rollout", "create", "--body", string(body), "--executable", platform+"="+executable)
		// Neither the tenant's managed device nor its registered flow
		// collector is a member of an agent rollout; the collector is counted.
		if planned.ID == "" || len(planned.Waves) != 1 || planned.Waves[0].Agents != 1 || planned.Executables[platform] != executable ||
			planned.ExcludedCollectors == nil || *planned.ExcludedCollectors != 1 {
			t.Fatalf("the agent rollout is not one wave holding the one pending gRPC agent, with its expected digest and one collector left out: %+v", planned)
		}
		return planned
	}
	verify := func(id string) rolloutVerification {
		code, body := stack.Do(t, owner.cookie, http.MethodPost, "/v1/rollouts/"+id+"/verify", nil)
		var got rolloutVerification
		if code != http.StatusOK || json.Unmarshal(body, &got) != nil {
			t.Fatalf("POST verify %s = %d: %s", id, code, body)
		}
		return got
	}
	collector := owner.registerFlowCollector(t, stack)
	rollout := plan(expected)
	theirs := *owner
	theirs.rollout = rollout.ID

	// The operator's orchestrator deploys early, then the agent stops: its
	// matching measurement predates the release and must not count.
	stack.Stop(t, "agent-"+name)
	stack.Agent = released
	stack.StartAgent(t, identity, name, []string{"noop"}, "")
	awaitAgentBuild(t, stack, owner, agentID, release)
	stack.Stop(t, "agent-"+name)
	time.Sleep(3 * time.Second) // the last coalesced heartbeat lands before the release
	stack.MustCLI(t, owner.env(), nil, "rollout", "advance", rollout.ID)
	if got := verify(rollout.ID); got.Done || len(got.Stragglers) != 1 || !strings.Contains(got.Stragglers[0], agentID) ||
		!strings.Contains(got.Stragglers[0], "after wave release") {
		t.Fatalf("a measurement taken before the release completed the wave or lost its straggler: %+v", got)
	}
	sibling.cannotOperate(t, stack, &theirs)

	// The agent runs again: a fresh measurement of the expected binary.
	stack.StartAgent(t, identity, name, []string{"noop"}, "")
	shipped.Await(t, "the running release agent to verify the wave", 40*time.Second, func() bool { return verify(rollout.ID).Done })
	if got := theirs.read(t, stack); !got.Done || got.Halted || len(got.Stragglers) != 0 {
		t.Fatalf("the agent rollout is not complete after the agent reported the expected executable: %+v", got)
	}

	// Same version label, another binary expected: the running agent is named
	// and the wave stays open until the operator halts it.
	mismatch := plan(wrong)
	theirs.rollout = mismatch.ID
	stack.MustCLI(t, owner.env(), nil, "rollout", "advance", mismatch.ID)
	for range 3 { // across several fresh heartbeats
		if got := verify(mismatch.ID); got.Done || len(got.Stragglers) != 1 || !strings.Contains(got.Stragglers[0], agentID) ||
			!strings.Contains(got.Stragglers[0], "runs executable "+expected+", not the expected "+wrong) {
			t.Fatalf("an agent running another binary than expected was not held as the named straggler: %+v", got)
		}
		time.Sleep(time.Second)
	}
	sibling.cannotOperate(t, stack, &theirs)
	stack.MustCLI(t, owner.env(), nil, "rollout", "halt", mismatch.ID, "--body", `{"reason":"expected digest does not match the deployed binary"}`)
	if got := theirs.read(t, stack); !got.Halted || got.Done || len(got.Stragglers) != 1 || !strings.Contains(got.Stragglers[0], agentID) {
		t.Fatalf("the mismatched rollout is not halted with its agent named: %+v", got)
	}

	// A second gRPC agent on a build that measures nothing joins, already
	// carrying the release's version label. It is a member and holds the wave
	// by name: only the collector is left out.
	silent := uuid.NewString()
	silentDir := stack.EnrollAgent(t, owner.tenant, silent, owner.slug+"-silent")
	client, err := agent.Dial(stack.AgentAddr, filepath.Join(silentDir, agent.IdentityCertFile),
		filepath.Join(silentDir, agent.IdentityKeyFile), filepath.Join(silentDir, agent.IdentityServerCAFile), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := client.Register(ctx, &agentv1.RegisterRequest{Hostname: owner.slug + "-silent", AgentVersion: release}); err != nil {
		t.Fatalf("the unmeasured agent could not register: %v", err)
	}
	blocked := plan(expected)
	theirs.rollout = blocked.ID
	stack.MustCLI(t, owner.env(), nil, "rollout", "advance", blocked.ID)
	for range 3 {
		if _, err := client.Heartbeat(ctx, &agentv1.HeartbeatRequest{AgentId: silent}); err != nil {
			t.Fatalf("the unmeasured agent's heartbeat was refused: %v", err)
		}
		time.Sleep(2 * time.Second) // the coalesced heartbeat lands
		if got := verify(blocked.ID); got.Done || len(got.Stragglers) != 1 || !strings.Contains(got.Stragglers[0], silent) ||
			!strings.Contains(got.Stragglers[0], "has not reported a measured executable digest") ||
			strings.Contains(got.Stragglers[0], collector) {
			t.Fatalf("a gRPC agent with no measurement did not hold the wave as the named straggler: %+v", got)
		}
	}
	stack.MustCLI(t, owner.env(), nil, "rollout", "halt", blocked.ID, "--body", `{"reason":"one agent runs a build that measures nothing"}`)

	var listed struct {
		Items []rolloutView `json:"items"`
	}
	stack.MustCLI(t, sibling.env(), &listed, "rollout", "list")
	if len(listed.Items) != 1 || listed.Items[0].ID != sibling.rollout {
		t.Fatalf("the sibling tenant lists rollouts that are not its own: %+v", listed.Items)
	}
}

// registerFlowCollector registers a bus collector the way the install front
// door does: a one-use token from the enrollment API, redeemed at collector
// registration. It returns the collector's registry id, online in the tenant.
func (l *rolloutLane) registerFlowCollector(t *testing.T, stack *shipped.Stack) string {
	t.Helper()
	id, name := uuid.NewString(), l.slug+"-flow"
	post := func(path string, request map[string]any, into any) {
		code, body := stack.Do(t, l.cookie, http.MethodPost, path, request)
		if (code != http.StatusOK && code != http.StatusCreated) || json.Unmarshal(body, into) != nil {
			t.Fatalf("%s: POST %s = %d: %s", l.slug, path, code, body)
		}
	}
	var minted struct {
		Token string `json:"token"`
	}
	post("/v1/agents/enroll-tokens", map[string]any{"agent_id": id, "name": name, "ttl_seconds": 600}, &minted)
	var registered struct {
		TenantID string `json:"tenant_id"`
		AgentID  string `json:"agent_id"`
	}
	post("/v1/collectors/register", map[string]any{"token": minted.Token, "plane": "flow", "hostname": name}, &registered)
	if registered.TenantID != l.tenant || !strings.EqualFold(registered.AgentID, id) {
		t.Fatalf("%s: the collector was registered outside its tenant or id: %+v", l.slug, registered)
	}
	code, body := stack.Do(t, l.cookie, http.MethodGet, "/v1/agents/"+id, nil)
	var row struct {
		Status string `json:"status"`
	}
	// Nothing has been heard from it yet, so nobody may call it online.
	if code != http.StatusOK || json.Unmarshal(body, &row) != nil || row.Status != "registered" {
		t.Fatalf("%s: the new collector is not registered: %d %s", l.slug, code, body)
	}
	return id
}

// rolloutVerification is the answer of POST /v1/rollouts/{id}/verify.
type rolloutVerification struct {
	Done       bool     `json:"done"`
	Stragglers []string `json:"stragglers"`
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return "sha256:" + hex.EncodeToString(crypto.Hash(raw))
}

// awaitAgentBuild waits until the registry shows the agent online on build.
func awaitAgentBuild(t *testing.T, stack *shipped.Stack, lane *rolloutLane, agentID, build string) {
	t.Helper()
	shipped.Await(t, "agent "+agentID+" online on "+build, 40*time.Second, func() bool {
		code, body := stack.Do(t, lane.cookie, http.MethodGet, "/v1/agents/"+agentID, nil)
		var got struct {
			Version string `json:"agent_version"`
			Status  string `json:"status"`
		}
		return code == http.StatusOK && json.Unmarshal(body, &got) == nil && got.Status == "online" && got.Version == build
	})
}

// rolloutPlatform is the managed platform the devices report. A managed host
// uses its own, so the shipped endpoint binary can stage there too; elsewhere
// the devices declare the macOS platform the wire contract accepts.
func rolloutPlatform() string {
	if host := runtime.GOOS + "/" + runtime.GOARCH; wire.IsManagedPlatform(host) {
		return host
	}
	return "darwin/arm64"
}

func newRolloutLane(t *testing.T, stack *shipped.Stack, operator, slug, email, platform string) *rolloutLane {
	t.Helper()
	lane := &rolloutLane{slug: slug, device: uuid.NewString()}
	var tenant struct{ ID string }
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant, "provider", "create-tenant", "--body",
		fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, slug, slug))
	lane.tenant = tenant.ID
	lane.cookie = stack.SignIn(t, lane.tenant, email, slug)
	lane.token = stack.APIToken(t, lane.cookie, "agent.read", "agent.write")
	lane.enroll(t, stack)

	// The approved installer, placed where docs/endpoint-deploy.md tells the
	// object-store operator to put it: under this tenant's own prefix.
	lane.installer = []byte(strings.Repeat("approved installer for "+slug+"\n", 6000))
	sum := hex.EncodeToString(crypto.Hash(lane.installer))
	lane.digest = "sha256:" + sum
	lane.executable = executableIdentityFor(t, platform, slug)
	object := filepath.Join(append([]string{stack.ObjectDir, "tenant", lane.tenant, "endpoint-packages"},
		append(strings.Split(platform, "/"), sum)...)...)
	if err := os.MkdirAll(filepath.Dir(object), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(object, lane.installer, 0o600); err != nil {
		t.Fatal(err)
	}
	return lane
}

// executableIdentityFor derives a distinct, well-formed running-code identity
// per tenant: a code-directory hash on macOS, an image digest on Windows.
func executableIdentityFor(t *testing.T, platform, slug string) string {
	t.Helper()
	sum := hex.EncodeToString(crypto.Hash([]byte("running code of " + slug)))
	identity := "sha256:" + sum
	if strings.HasPrefix(platform, "darwin/") {
		identity = "cdhash:" + sum[:40]
	}
	if !wire.ValidExecutableIdentity(platform, identity) {
		t.Fatalf("no well-formed executable identity for %s", platform)
	}
	return identity
}

// enroll mints a one-time join token with the shipped control binary and
// redeems it with the shipped endpoint binary, token on standard input.
func (l *rolloutLane) enroll(t *testing.T, stack *shipped.Stack) {
	t.Helper()
	l.identityDir = filepath.Join(stack.Dir, "identity-"+l.slug)
	l.config = filepath.Join(stack.Dir, "endpoint-"+l.slug+".yaml")
	config := fmt.Sprintf(`apiVersion: probectl.io/endpoint/v1
tenant_id: %q
agent_id: %q
control:
  address: %q
  enrollment_url: %q
  identity_dir: %q
`, l.tenant, l.device, stack.AgentAddr, stack.BaseURL, l.identityDir)
	if err := os.WriteFile(l.config, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	minted := stack.Subcommand(t, "enroll-token", "-tenant", l.tenant, "-agent", l.device, "-name", l.slug, "-ttl", "10m")
	token := ""
	for _, line := range strings.Split(minted, "\n") {
		if candidate := strings.TrimSpace(line); strings.HasPrefix(candidate, "pjt_") {
			token = candidate
		}
	}
	if token == "" {
		t.Fatal("enroll-token printed no join token")
	}
	cmd := exec.Command(stack.Binary(t, "probectl-endpoint"), "enroll", "--config", l.config, "--ca-file", stack.CAFile)
	cmd.Dir, cmd.Stdin = stack.Dir, strings.NewReader(token+"\n")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "Endpoint enrolled until") {
		t.Fatalf("%s: the shipped endpoint did not enroll: %v\n%s", l.slug, err, out)
	}
	id, err := crypto.SPIFFEIDFromCertFile(filepath.Join(l.identityDir, agent.IdentityCertFile))
	if err != nil || id.TenantID != l.tenant || id.AgentID != l.device {
		t.Fatalf("%s: the enrolled identity is not bound to its tenant and device: %+v, %v", l.slug, id, err)
	}
}

// connect opens the device's control connection the way the shipped endpoint
// does (its enrolled certificate, key and recorded control-plane CA) and
// registers a new process of the given build.
func (l *rolloutLane) connect(t *testing.T, stack *shipped.Stack, platform, version string) *rolloutDevice {
	t.Helper()
	client, err := agent.Dial(stack.AgentAddr, filepath.Join(l.identityDir, agent.IdentityCertFile),
		filepath.Join(l.identityDir, agent.IdentityKeyFile), filepath.Join(l.identityDir, agent.IdentityServerCAFile), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	device := &rolloutDevice{client: client, id: l.device, process: wire.ManagedProcess{Platform: platform, RunID: uuid.NewString()}}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, wire.ManagedProcessMetadata, device.process.HeaderValue())
	registered, err := client.Register(ctx, &agentv1.RegisterRequest{Hostname: l.slug, AgentVersion: version})
	if err != nil {
		t.Fatalf("%s: the enrolled device could not register: %v", l.slug, err)
	}
	if registered.GetTenantId() != l.tenant || registered.GetAgentId() != l.device ||
		!slices.Contains(registered.GetServerCapabilities(), wire.ManagedProcessCapability) {
		t.Fatalf("%s: the control plane did not accept the managed process for this identity: %v", l.slug, registered)
	}
	return device
}

// beat sends the next authenticated heartbeat of this process, carrying the
// identity of the code it runs (empty while that cannot be measured).
func (d *rolloutDevice) beat(t *testing.T, executable string) {
	t.Helper()
	d.process.Sequence++
	d.process.ExecutableIdentity = executable
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, wire.ManagedProcessMetadata, d.process.HeaderValue())
	if _, err := d.client.Heartbeat(ctx, &agentv1.HeartbeatRequest{AgentId: d.id}); err != nil {
		t.Fatalf("the enrolled device heartbeat was refused: %v", err)
	}
}

// refused requires the control plane to withhold a rollout's installer from
// this device, and the device to publish no file.
func (d *rolloutDevice) refused(t *testing.T, rollout, platform, why string) {
	t.Helper()
	staged := filepath.Join(t.TempDir(), "refused.pkg")
	meta, err := d.client.DownloadEndpointPackage(t.Context(), rollout, platform, staged)
	if status.Code(err) != codes.NotFound || meta != nil {
		t.Fatalf("device %s received rollout %s although %s: %v, %v", d.id, rollout, why, meta, err)
	}
	if _, err := os.Lstat(staged); !os.IsNotExist(err) {
		t.Fatalf("device %s published an installer although %s: %v", d.id, why, err)
	}
}

func (l *rolloutLane) env() map[string]string {
	return map[string]string{"PROBECTL_API_TOKEN": l.token}
}

// plan creates the rollout with the shipped CLI, as docs/ops/fleet-rollout.md
// tells the operator to.
func (l *rolloutLane) plan(t *testing.T, stack *shipped.Stack, platform string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"version": rolloutTargetVersion, "digest": l.digest,
		"verify_method": "cosign verify-blob --bundle installer.sigstore.json installer.pkg",
		"endpoint":      map[string]string{"platform": platform, "executable_identity": l.executable},
	})
	if err != nil {
		t.Fatal(err)
	}
	var planned rolloutView
	stack.MustCLI(t, l.env(), &planned, "rollout", "create", "--body", string(body))
	if planned.ID == "" || planned.Target != rolloutTargetVersion || planned.Digest != l.digest || planned.Endpoint == nil ||
		len(planned.Waves) != 1 || planned.Waves[0].Agents != 1 || planned.Waves[0].Status != "pending" {
		t.Fatalf("%s: the plan is not one pending wave holding the tenant's one device: %+v", l.slug, planned)
	}
	l.rollout = planned.ID
}

func (l *rolloutLane) read(t *testing.T, stack *shipped.Stack) rolloutView {
	t.Helper()
	code, body := stack.Do(t, l.cookie, http.MethodGet, "/v1/rollouts/"+l.rollout, nil)
	var view rolloutView
	if code != http.StatusOK || json.Unmarshal(body, &view) != nil || view.ID != l.rollout {
		t.Fatalf("%s: GET its rollout = %d: %s", l.slug, code, body)
	}
	return view
}

// cannotOperate proves this lane's operator can neither see nor move the
// other tenant's rollout, by API or by CLI, and that the attempt changed
// nothing.
func (l *rolloutLane) cannotOperate(t *testing.T, stack *shipped.Stack, other *rolloutLane) {
	t.Helper()
	before := other.read(t, stack)
	path := "/v1/rollouts/" + other.rollout
	for _, attempt := range []struct{ method, path string }{
		{http.MethodGet, path}, {http.MethodPost, path + "/advance"}, {http.MethodPost, path + "/verify"},
		{http.MethodPost, path + "/halt"},
	} {
		if code, body := stack.Do(t, l.cookie, attempt.method, attempt.path, nil); code != http.StatusNotFound {
			t.Fatalf("%s: %s %s on another tenant's rollout = %d, want 404: %s", l.slug, attempt.method, attempt.path, code, body)
		}
	}
	for _, verb := range []string{"advance", "halt", "verify"} {
		if stdout, stderr, code := stack.CLI(l.env(), "rollout", verb, other.rollout); code == 0 {
			t.Fatalf("%s: probectl rollout %s moved another tenant's rollout: %s%s", l.slug, verb, stdout, stderr)
		}
	}
	if after := other.read(t, stack); after.Progress != before.Progress || after.Halted != before.Halted {
		t.Fatalf("%s: another tenant's refused attempts changed the rollout: %q -> %q", other.slug, before.Progress, after.Progress)
	}
}

func checkRolloutListsStayApart(t *testing.T, stack *shipped.Stack, lanes [2]*rolloutLane) {
	t.Helper()
	for i, lane := range lanes {
		other := lanes[1-i]
		var cli struct {
			Items []rolloutView `json:"items"`
		}
		stack.MustCLI(t, lane.env(), &cli, "rollout", "list")
		code, body := stack.Do(t, lane.cookie, http.MethodGet, "/v1/rollouts", nil)
		var api struct {
			Items []rolloutView `json:"items"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &api) != nil {
			t.Fatalf("%s: GET /v1/rollouts = %d: %s", lane.slug, code, body)
		}
		for surface, items := range map[string][]rolloutView{"probectl rollout list": cli.Items, "GET /v1/rollouts": api.Items} {
			if len(items) != 1 || items[0].ID != lane.rollout || items[0].Digest != lane.digest || items[0].ID == other.rollout {
				t.Fatalf("%s: %s is not exactly the tenant's own rollout: %+v", lane.slug, surface, items)
			}
		}
	}
}

// console drives the rendered Admin page as this lane's signed-in operator:
// it opens the named rollout control, confirms the human gate, and waits for
// the server's answer to render. The other tenant's rollout must not appear.
func (l *rolloutLane) console(t *testing.T, stack *shipped.Stack, theme string, other *rolloutLane, action, outcome string) {
	t.Helper()
	testsupport.RenderUI(t, testsupport.RenderSpec{
		URL: stack.BaseURL + "/ui/admin", CAFile: stack.CAFile, TrustCertFiles: stack.TrustCerts(), Theme: theme,
		Cookies: []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: l.cookie}},
		Expect:  []string{"Staged rollout control", l.rollout, l.digest, l.executable},
		Absent:  []string{other.rollout, other.digest, other.executable, other.device},
		Steps: []testsupport.RenderStep{
			{Click: action, Expect: []string{"Human gate.", l.rollout}},
			{Click: "Confirm " + action, Gone: true, Expect: []string{action + " accepted.", outcome}},
		},
	})
}

// stageWithShippedBinary runs the shipped endpoint's own stage-update on a
// host whose platform the product manages (macOS, Windows). Linux hosts have
// no managed endpoint build, so there the production client above is the
// whole device side.
func (l *rolloutLane) stageWithShippedBinary(t *testing.T, stack *shipped.Stack, platform string) {
	t.Helper()
	if runtime.GOOS+"/"+runtime.GOARCH != platform {
		return
	}
	staged := filepath.Join(t.TempDir(), "installer.pkg")
	cmd := exec.Command(stack.Binary(t, "probectl-endpoint"), "stage-update", "--config", l.config,
		"--rollout", l.rollout, "--output", staged)
	cmd.Dir = stack.Dir
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Staged "+rolloutTargetVersion+" ("+l.digest+")") {
		t.Fatalf("%s: probectl-endpoint stage-update: %v\n%s", l.slug, err, out)
	}
	if got, err := os.ReadFile(staged); err != nil || !bytes.Equal(got, l.installer) {
		t.Fatalf("%s: the shipped endpoint staged different bytes than approved: %v", l.slug, err)
	}
}

// checkCompleted reads the finished rollout back through the public API as
// its own tenant, and requires the other tenant to see none of it.
func (l *rolloutLane) checkCompleted(t *testing.T, stack *shipped.Stack, other *rolloutLane) {
	t.Helper()
	if got := l.read(t, stack); !got.Done || got.Halted || len(got.Stragglers) != 0 || got.Waves[0].Status != "complete" {
		t.Fatalf("%s: the rollout is not complete after its device reported the target: %+v", l.slug, got)
	}
	code, body := stack.Do(t, l.cookie, http.MethodGet, "/v1/agents/"+l.device, nil)
	var device struct {
		Version string `json:"agent_version"`
		Status  string `json:"status"`
		Rollout string `json:"rollout_id"`
		Target  string `json:"rollout_target"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &device) != nil || device.Version != rolloutTargetVersion ||
		device.Status != "online" || device.Rollout != l.rollout || device.Target != rolloutTargetVersion {
		t.Fatalf("%s: the registry does not show the device on the rolled-out build: %d %s", l.slug, code, body)
	}
	if code, body := stack.Do(t, other.cookie, http.MethodGet, "/v1/agents/"+l.device, nil); code != http.StatusNotFound {
		t.Fatalf("%s: read another tenant's device = %d: %s", other.slug, code, body)
	}
	for action, actor := range map[string]string{"rollout.package_read": "agent:" + l.device, "rollout.advance": "", "rollout.verify": ""} {
		query := "/v1/audit?" + url.Values{"action": {action}, "target": {l.rollout}}.Encode()
		if got := rolloutAudit(t, stack, l.cookie, query); len(got) == 0 || (actor != "" && !slices.Contains(got, actor)) {
			t.Fatalf("%s: its audit trail holds no %s by %q for the rollout: %v", l.slug, action, actor, got)
		}
		if got := rolloutAudit(t, stack, other.cookie, query); len(got) != 0 {
			t.Fatalf("%s: another tenant's audit trail shows %s of this rollout: %v", l.slug, action, got)
		}
	}
}

// rolloutAudit returns the actors of the audit events a query matches.
func rolloutAudit(t *testing.T, stack *shipped.Stack, cookie, query string) []string {
	t.Helper()
	code, body := stack.Do(t, cookie, http.MethodGet, query, nil)
	var page struct {
		Items []struct {
			Actor string `json:"actor"`
		} `json:"items"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &page) != nil {
		t.Fatalf("GET %s = %d: %s", query, code, body)
	}
	actors := make([]string, 0, len(page.Items))
	for _, item := range page.Items {
		actors = append(actors, item.Actor)
	}
	return actors
}
