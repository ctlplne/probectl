// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package agenttransport_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// An agent's images count only when its own cluster reports every Pod it has,
// and each of those Pods has proved itself with a token of that cluster. Both
// tenants' clusters use the same issuer name, namespace and Pod names.
func TestKubernetesRolloutEvidenceTakesTheClustersWordAndEveryPodsProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := setup(ctx, t)
	t.Cleanup(pool.Close)
	testsupport.LockPostgresPublicCatalog(t, pool)
	server := startTestServer(ctx, t, pool)
	contextID, clusterID := newUUID(t), newUUID(t)
	red := seedKubernetesWireLane(ctx, t, pool, server, contextID, clusterID, "red")
	blue := seedKubernetesWireLane(ctx, t, pool, server, contextID, clusterID, "blue")
	redCluster, blueCluster := testsupport.NewPodIssuer(t), testsupport.NewPodIssuer(t)
	approved, old := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("0", 64)

	dial := func(tenant, agentID, spiffe string) agentv1.AgentServiceClient {
		t.Helper()
		cert, key, err := server.ca.IssueClientCert(agentID, spiffe, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		cfg, err := crypto.ClientMTLSConfig(writeTemp(t, dir, "c.crt", cert), writeTemp(t, dir, "c.key", key), server.caFile)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ServerName = "localhost"
		conn, err := grpc.NewClient(server.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return agentv1.NewAgentServiceClient(conn)
	}
	node, other, blueNode := newUUID(t), newUUID(t), newUUID(t)
	agentClient := dial(red.tenant, node, crypto.EBPFSPIFFEID(red.tenant, node))
	blueClient := dial(blue.tenant, blueNode, crypto.EBPFSPIFFEID(blue.tenant, blueNode))

	present := func(client agentv1.AgentServiceClient, token, want string) {
		t.Helper()
		answer, err := client.PresentKubernetesPod(ctx, &agentv1.PresentKubernetesPodRequest{Token: token})
		if err != nil {
			t.Fatal(err)
		}
		if answer.Reason != want || answer.Accepted != (want == "") {
			t.Errorf("the token was answered %q (accepted %v), want %q", answer.Reason, answer.Accepted, want)
		}
	}
	report := func(lane kubernetesWireLane, cluster testsupport.PodIssuer, pods ...*agentv1.KubernetesRolloutPod) {
		t.Helper()
		if err := lane.client.SubmitKubernetesRollout(ctx, &agentv1.KubernetesRolloutReport{
			BindingId: lane.binding, Issuer: testsupport.KubernetesIssuer, Jwks: cluster.JWKS, Pods: pods}); err != nil {
			t.Fatal(err)
		}
	}
	pod := func(uid, agentID, digest string, ready bool) *agentv1.KubernetesRolloutPod {
		return &agentv1.KubernetesRolloutPod{Uid: uid, Name: "agent-" + uid, AgentId: agentID, ImageDigest: digest, Ready: ready}
	}
	token := func(cluster testsupport.PodIssuer, uid string) string {
		return cluster.Token(t, "inventory", "agent-"+uid, uid, time.Now(), nil)
	}
	images := func(tenant string) map[string]store.KubernetesAgentImages {
		t.Helper()
		var out map[string]store.KubernetesAgentImages
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
			out, err = (store.KubernetesRollouts{}).AgentImages(ctx, sc)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	expect := func(what string, digests []string, problem string) {
		t.Helper()
		got := images(red.tenant)[node]
		if !slices.Equal(got.Digests, digests) || !strings.Contains(got.Problem, problem) || (problem == "") != (got.Problem == "") {
			t.Errorf("%s: images %v, problem %q; want %v, %q", what, got.Digests, got.Problem, digests, problem)
		}
	}

	present(agentClient, token(redCluster, "one"), "no_cluster_report")
	report(red, redCluster, pod("one", node, approved, true), pod("two", node, approved, true), pod("else", other, approved, true))
	report(blue, blueCluster, pod("one", blueNode, old, true))
	expect("before any proof", nil, "agent-one has not proved itself")

	present(agentClient, token(redCluster, "one"), "")
	expect("one Pod of two proved", nil, "agent-two has not proved itself")
	for name, tc := range map[string]struct{ token, want string }{
		"a forged token for the same Pod": {token(blueCluster, "two"), "token_refused"},
		"another agent's Pod":             {token(redCluster, "else"), "another_agents_pod"},
		"a Pod the cluster does not list": {token(redCluster, "gone"), "unknown_pod"},
		"a Pod of another namespace":      {redCluster.Token(t, "elsewhere", "agent-two", "two", time.Now(), nil), "unknown_pod"},
		"an expired token":                {redCluster.Token(t, "inventory", "agent-two", "two", time.Now().Add(-time.Hour), nil), "token_refused"},
		"a token for the API server": {redCluster.Token(t, "inventory", "agent-two", "two", time.Now(), func(c map[string]any) {
			c["aud"] = []string{testsupport.KubernetesIssuer}
		}), "token_refused"},
	} {
		t.Run(name, func(t *testing.T) { present(agentClient, tc.token, tc.want) })
	}
	expect("after six refused tokens", nil, "agent-two has not proved itself")
	present(agentClient, token(redCluster, "two"), "")
	expect("every Pod proved", []string{approved}, "")

	// The other tenant's cluster has the same names and other keys.
	present(blueClient, token(redCluster, "one"), "token_refused")
	present(blueClient, token(blueCluster, "one"), "")
	if got := images(blue.tenant); len(got) != 1 || !slices.Equal(got[blueNode].Digests, []string{old}) {
		t.Errorf("blue sees %+v, want only its own Pod on its own image", got)
	}
	foreign := red.client.SubmitKubernetesRollout(ctx, &agentv1.KubernetesRolloutReport{BindingId: blue.binding, Issuer: testsupport.KubernetesIssuer, Jwks: redCluster.JWKS})
	if status.Code(foreign) != codes.PermissionDenied {
		t.Errorf("red's collector reported for blue's cluster: %v", foreign)
	}
	var collector string
	if err := pool.QueryRow(ctx, `SELECT agent_id FROM kubernetes_inventory_sources WHERE id=$1`, red.binding).Scan(&collector); err != nil {
		t.Fatal(err)
	}
	if err := red.client.SubmitKubernetesRollout(ctx, &agentv1.KubernetesRolloutReport{BindingId: red.binding, Issuer: testsupport.KubernetesIssuer,
		Jwks: redCluster.JWKS, Pods: []*agentv1.KubernetesRolloutPod{pod("one", collector, approved, true)}}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("a collector vouched for its own identity: %v", err)
	}
	for plane, spiffe := range map[string]string{"canary agent": crypto.AgentSPIFFEID(red.tenant, node), "evidence collector": crypto.EntitySPIFFEID(red.tenant, node)} {
		if _, err := dial(red.tenant, node, spiffe).PresentKubernetesPod(ctx, &agentv1.PresentKubernetesPodRequest{Token: token(redCluster, "one")}); status.Code(err) != codes.Unauthenticated {
			t.Errorf("a %s certificate presented a Pod: %v", plane, err)
		}
	}

	// A Pod that came back on another image, is not ready or names no image holds
	// the agent back; so does anything that has gone stale.
	report(red, redCluster, pod("one", node, approved, true), pod("three", node, old, true))
	expect("a replaced Pod", nil, "agent-three has not proved itself")
	present(agentClient, token(redCluster, "three"), "")
	expect("a Pod on another image", []string{approved, old}, "")
	report(red, redCluster, pod("one", node, approved, true), pod("three", node, approved, false))
	expect("a Pod that is not ready", nil, "agent-three is not ready")
	report(red, redCluster, pod("one", node, approved, true), pod("three", node, "", true))
	expect("an image without a digest", nil, "names no digest")
	report(red, redCluster, pod("one", node, approved, true))
	expect("one Pod left", []string{approved}, "")
	age := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, red.tenant); err != nil {
			t.Fatal(err)
		}
	}
	age(`UPDATE kubernetes_pod_proofs SET proved_at=proved_at-interval '6 minutes' WHERE tenant_id=$1`)
	expect("a stale proof", nil, "agent-one has not proved itself")
	present(agentClient, token(redCluster, "one"), "")
	expect("proved again", []string{approved}, "")
	age(`UPDATE kubernetes_rollout_reports SET observed_at=observed_at-interval '6 minutes' WHERE tenant_id=$1`)
	if got := images(red.tenant); len(got) != 0 {
		t.Errorf("a stale report still counts: %+v", got)
	}
	report(red, redCluster, pod("one", node, approved, true))
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(red.tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := store.RevokeKubernetesInventorySourceInScope(ctx, sc, contextID, red.binding)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := images(red.tenant); len(got) != 0 {
		t.Errorf("a revoked cluster source still counts: %+v", got)
	}
	if got := images(blue.tenant); len(got) != 1 {
		t.Errorf("revoking red's source changed blue's evidence: %+v", got)
	}
}
