// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
)

// The report holds the agents' own Pods, the image the runtime says it started,
// and the keys that check their tokens. Nothing else in the namespace is read.
func TestKubernetesRolloutReportNamesWhatTheRuntimeStarted(t *testing.T) {
	const ns, binding = "agents", "11111111-1111-4111-8111-111111111111"
	digest := "sha256:" + strings.Repeat("a", 64)
	pod := func(name, extra, image string, ready bool) string {
		return fmt.Sprintf(`{"metadata":{"namespace":%q,"uid":"uid-%s","name":%q,"labels":{"probectl.dev/agent-id":"agent-1"}%s},
			"status":{"containerStatuses":[{"name":"sidecar","imageID":"example/sidecar@sha256:%s","ready":true,"state":{"running":{}}},
			{"name":"agent","imageID":%q,"ready":%v,"state":{"running":{}}}]}}`, ns, name, name, extra, strings.Repeat("b", 64), image, ready)
	}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = io.WriteString(w, `{"issuer":"https://cluster.example","jwks_uri":"https://elsewhere.example/keys"}`)
		case "/openid/v1/jwks":
			// The API server offers its keys in this type alone.
			if !strings.Contains(r.Header.Get("Accept"), "application/jwk-set+json") {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			_, _ = io.WriteString(w, `{"keys":[]}`)
		case "/api/v1/namespaces/" + ns + "/pods":
			if got := r.URL.Query().Get("labelSelector"); got != "probectl.dev/agent-id" {
				t.Errorf("the collector asked for every Pod (selector %q)", got)
			}
			page, next := pod("one", "", "registry.example/agent@"+digest, true)+","+pod("leaving", `,"deletionTimestamp":"2026-12-22T12:00:00Z"`, "registry.example/agent@"+digest, true), "more"
			if r.URL.Query().Get("continue") == "more" {
				page, next = pod("starting", "", "registry.example/agent@"+digest, false)+","+pod("loaded", "", digest, true), ""
			}
			_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"7","continue":%q},"items":[%s]}`, next, page)
		default:
			t.Errorf("the collector reached %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(api.Close)
	dir := t.TempDir()
	caFile, tokenFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "token")
	for file, body := range map[string][]byte{caFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), tokenFile: []byte("collector-token")} {
		if err := os.WriteFile(file, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reporter, err := NewKubernetesRolloutReporter(KubernetesInventoryConfig{Namespace: ns, APIServer: api.URL, TokenFile: tokenFile, CAFile: caFile, BindingID: binding},
		nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	report, err := reporter.report(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if report.BindingId != binding || report.Issuer != "https://cluster.example" || string(report.Jwks) != `{"keys":[]}` || len(report.Pods) != 4 {
		t.Fatalf("report: %+v", report)
	}
	for i, want := range []struct {
		name, digest string
		ready        bool
	}{{"one", digest, true}, {"leaving", digest, false}, {"starting", digest, false}, {"loaded", "", true}} {
		got := report.Pods[i]
		if got.Name != want.name || got.Uid != "uid-"+want.name || got.AgentId != "agent-1" || got.ImageDigest != want.digest || got.Ready != want.ready {
			t.Errorf("Pod %d: %+v, want %+v", i, got, want)
		}
	}
}

type fakePodPresenter struct {
	agentv1.AgentServiceClient
	answers []string // a reason, "" for accepted, "down" for an error
	tokens  []string
	done    context.CancelFunc
}

func (f *fakePodPresenter) PresentKubernetesPod(_ context.Context, req *agentv1.PresentKubernetesPodRequest, _ ...grpc.CallOption) (*agentv1.PresentKubernetesPodResponse, error) {
	if len(f.answers) == 0 {
		return nil, context.Canceled // the loop may ask once more before it sees that it is done
	}
	f.tokens = append(f.tokens, req.Token)
	answer := f.answers[0]
	if f.answers = f.answers[1:]; len(f.answers) == 0 {
		f.done()
	}
	if answer == "down" {
		return nil, errors.New("unreachable")
	}
	return &agentv1.PresentKubernetesPodResponse{Accepted: answer == "", Reason: answer}, nil
}

// Kubernetes replaces the projected file, so each presentation reads it again,
// and the log says why a Pod is not verified without ever holding the token.
func TestAgentPresentsItsCurrentPodToken(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("first-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &fakePodPresenter{answers: []string{"no_cluster_report"}, done: func() {}}
	if got := presentRolloutToken(t.Context(), file, client); got != "no_cluster_report" {
		t.Errorf("reason %q", got)
	}
	if err := os.WriteFile(file, []byte("second-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	client.answers, client.done = []string{"", "", "down"}, cancel
	var logged strings.Builder
	presentRolloutTokens(ctx, RolloutEvidenceConfig{TokenFile: file, Interval: 1}, client, slog.New(slog.NewTextHandler(&logged, nil)))
	if strings.Join(client.tokens, " ") != "first-token second-token second-token second-token" {
		t.Errorf("presented %q", client.tokens)
	}
	if text := logged.String(); strings.Count(text, "accepted this Pod") != 1 || strings.Contains(text, "-token") {
		t.Errorf("log:\n%s", text)
	}
	if got := presentRolloutToken(t.Context(), filepath.Join(t.TempDir(), "absent"), client); got != "token_unreadable" {
		t.Errorf("a missing token file: %q", got)
	}
}

func TestRolloutEvidenceNeedsItsTokenAndChannel(t *testing.T) {
	channel := ControlPlaneConfig{GRPCAddr: "control:9443"}
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"off":              {Config{}, ""},
		"complete":         {Config{ControlPlane: channel, RolloutEvidence: &RolloutEvidenceConfig{TokenFile: "/token"}}, ""},
		"no token":         {Config{ControlPlane: channel, RolloutEvidence: &RolloutEvidenceConfig{}}, "requires token_file"},
		"no channel":       {Config{RolloutEvidence: &RolloutEvidenceConfig{TokenFile: "/token"}}, "control_plane.grpc_addr"},
		"too often to say": {Config{ControlPlane: channel, RolloutEvidence: &RolloutEvidenceConfig{TokenFile: "/token", Interval: 1}}, "at least 10s"},
	} {
		if err := tc.cfg.validateRolloutEvidence(); (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
