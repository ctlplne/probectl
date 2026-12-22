// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// KubernetesRolloutEvidenceAge is how long a cluster's report and a Pod's proof
// count. A collector or an agent that stops leaves the agent unverified.
const KubernetesRolloutEvidenceAge = 5 * time.Minute

const maxKubernetesRolloutPods = 5000

var kubernetesImageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// KubernetesRolloutPod is one Pod of an agent as its cluster reports it.
type KubernetesRolloutPod struct {
	UID         string `json:"uid"`
	Name        string `json:"name"`
	AgentID     string `json:"agent_id"`
	ImageDigest string `json:"image_digest,omitempty"`
	Ready       bool   `json:"ready"`
}

// KubernetesRolloutReport is the latest report of one bound cluster namespace.
type KubernetesRolloutReport struct {
	BindingID  string
	Namespace  string
	Issuer     string
	JWKS       []byte
	Pods       []KubernetesRolloutPod
	ObservedAt time.Time
}

// KubernetesRollouts stores what clusters report and what agents prove.
type KubernetesRollouts struct{}

// WriteReport replaces the report of the collector's own binding. The binding,
// the collector and its certificate must be current, as for the inventory; the
// namespace comes from the binding, never from the report. A collector cannot
// vouch for Pods of its own identity.
func (KubernetesRollouts) WriteReport(ctx context.Context, sc tenancy.Scope, collector, serial string, report *agentv1.KubernetesRolloutReport) error {
	if report == nil || len(report.ProtoReflect().GetUnknown()) != 0 || len(report.Pods) > maxKubernetesRolloutPods {
		return ErrKubernetesInventoryInput
	}
	pods := make([]KubernetesRolloutPod, 0, len(report.Pods))
	for _, pod := range report.Pods {
		if pod == nil || pod.Uid == "" || len(pod.Uid) > 128 || pod.Name == "" || len(pod.Name) > 253 ||
			!canonicalKubernetesUploadID(pod.AgentId) || pod.AgentId == collector ||
			(pod.ImageDigest != "" && !kubernetesImageDigest.MatchString(pod.ImageDigest)) {
			return ErrKubernetesInventoryInput
		}
		pods = append(pods, KubernetesRolloutPod{UID: pod.Uid, Name: pod.Name, AgentID: pod.AgentId, ImageDigest: pod.ImageDigest, Ready: pod.Ready})
	}
	scope, err := lockKubernetesUploadAuthority(ctx, sc, collector, serial, report.BindingId, report.BindingId)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(pods)
	if err != nil {
		return err
	}
	_, err = sc.Q.Exec(ctx, `INSERT INTO kubernetes_rollout_reports (tenant_id, binding_id, namespace, issuer, jwks, pods, observed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id, binding_id) DO UPDATE
		   SET namespace = EXCLUDED.namespace, issuer = EXCLUDED.issuer, jwks = EXCLUDED.jwks, pods = EXCLUDED.pods, observed_at = EXCLUDED.observed_at`,
		sc.Tenant.String(), report.BindingId, scope.Namespace, report.Issuer, report.Jwks, raw, scope.CheckedAt)
	return err
}

// Reports returns the tenant's fresh reports from bindings that are still open.
func (KubernetesRollouts) Reports(ctx context.Context, sc tenancy.Scope) ([]KubernetesRolloutReport, error) {
	rows, err := sc.Q.Query(ctx, `SELECT r.binding_id::text, r.namespace, r.issuer, r.jwks, r.pods, r.observed_at
		FROM kubernetes_rollout_reports r
		JOIN kubernetes_inventory_sources b ON b.tenant_id = r.tenant_id AND b.id = r.binding_id AND b.closed_at IS NULL
		WHERE r.tenant_id = $1 AND r.observed_at > clock_timestamp() - $2::interval
		ORDER BY r.binding_id`, sc.Tenant.String(), KubernetesRolloutEvidenceAge)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (r KubernetesRolloutReport, err error) {
		var pods []byte
		if err = row.Scan(&r.BindingID, &r.Namespace, &r.Issuer, &r.JWKS, &pods, &r.ObservedAt); err == nil {
			err = json.Unmarshal(pods, &r.Pods)
		}
		return r, err
	})
}

// RecordProof notes that an agent has proved one Pod to be its own, and forgets
// that agent's proofs that no longer count.
func (KubernetesRollouts) RecordProof(ctx context.Context, sc tenancy.Scope, agentID, podUID, bindingID string) error {
	if _, err := sc.Q.Exec(ctx, `DELETE FROM kubernetes_pod_proofs
		WHERE tenant_id = $1 AND agent_id = $2 AND proved_at <= clock_timestamp() - $3::interval`,
		sc.Tenant.String(), agentID, KubernetesRolloutEvidenceAge); err != nil {
		return err
	}
	_, err := sc.Q.Exec(ctx, `INSERT INTO kubernetes_pod_proofs (tenant_id, agent_id, pod_uid, binding_id, proved_at)
		VALUES ($1, $2, $3, $4, clock_timestamp())
		ON CONFLICT (tenant_id, agent_id, pod_uid) DO UPDATE SET binding_id = EXCLUDED.binding_id, proved_at = EXCLUDED.proved_at`,
		sc.Tenant.String(), agentID, podUID, bindingID)
	return err
}

// KubernetesAgentImages is what the evidence says about one agent: the images
// all of its Pods run and the age of the oldest piece behind them, or the first
// thing that is missing.
type KubernetesAgentImages struct {
	Digests    []string
	Problem    string
	ObservedAt time.Time
}

// AgentImages joins the fresh reports with the fresh proofs. An agent that no
// report names is absent. Every Pod that carries the agent's ID must be ready, name
// its image and have proved itself; one that has not leaves the agent without
// images and with the reason.
func (k KubernetesRollouts) AgentImages(ctx context.Context, sc tenancy.Scope) (map[string]KubernetesAgentImages, error) {
	reports, err := k.Reports(ctx, sc)
	if err != nil || len(reports) == 0 {
		return nil, err
	}
	proved := map[string]time.Time{}
	rows, err := sc.Q.Query(ctx, `SELECT agent_id::text, pod_uid, binding_id::text, proved_at FROM kubernetes_pod_proofs
		WHERE tenant_id = $1 AND proved_at > clock_timestamp() - $2::interval`, sc.Tenant.String(), KubernetesRolloutEvidenceAge)
	if err != nil {
		return nil, err
	}
	var agentID, podUID, bindingID string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&agentID, &podUID, &bindingID, &at}, func() error {
		proved[agentID+"\x00"+bindingID+"\x00"+podUID] = at
		return nil
	}); err != nil {
		return nil, err
	}
	out := map[string]KubernetesAgentImages{}
	for _, report := range reports {
		for _, pod := range report.Pods {
			seen, known := out[pod.AgentID]
			if !known {
				seen.ObservedAt = report.ObservedAt
			}
			at, ok := proved[pod.AgentID+"\x00"+report.BindingID+"\x00"+pod.UID]
			var problem string
			switch {
			case !pod.Ready:
				problem = "is not ready"
			case pod.ImageDigest == "":
				problem = "runs an image its cluster names no digest for"
			case !ok:
				problem = "has not proved itself to the control plane"
			}
			if problem != "" && seen.Problem == "" {
				seen.Problem = fmt.Sprintf("Pod %s/%s %s", report.Namespace, pod.Name, problem)
			}
			if ok && at.Before(seen.ObservedAt) {
				seen.ObservedAt = at
			}
			if report.ObservedAt.Before(seen.ObservedAt) {
				seen.ObservedAt = report.ObservedAt
			}
			if problem == "" && !slices.Contains(seen.Digests, pod.ImageDigest) {
				seen.Digests = append(seen.Digests, pod.ImageDigest)
			}
			out[pod.AgentID] = seen
		}
	}
	for id, images := range out {
		if images.Problem != "" {
			images.Digests = nil
			out[id] = images
		}
	}
	return out, nil
}
