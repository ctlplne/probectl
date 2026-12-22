// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/entity"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// maxKubernetesPodTokenBytes is far above any projected token.
const maxKubernetesPodTokenBytes = 16 << 10

// submitKubernetesRollout stores what the collector's own bound namespace runs
// now. The certificate names tenant and collector, and the operator's binding
// names the namespace.
func (svc *service) submitKubernetesRollout(ctx context.Context, id crypto.SPIFFEID, serial string,
	request *agentv1.SubmitEntityEvidenceRequest) (*agentv1.SubmitEntityEvidenceResponse, error) {
	report, size := request.GetKubernetesRollout(), proto.Size(request)
	if size > entity.KubernetesInventoryRequestBytes {
		return nil, status.Error(codes.ResourceExhausted, "Kubernetes rollout report exceeds evidence admission")
	}
	if !auth.ValidKubernetesJWKS(report.GetJwks()) {
		return nil, status.Error(codes.InvalidArgument, "the report carries no usable cluster public keys")
	}
	if svc.pool == nil {
		return nil, status.Error(codes.Unavailable, "Kubernetes rollout persistence is unavailable")
	}
	if !svc.admitEntityEvidence(ctx, id.TenantID, 1+len(report.GetPods()), size) {
		return nil, status.Error(codes.ResourceExhausted, "tenant Kubernetes rollout evidence rate exceeded")
	}
	if err := svc.kubernetesWrite(ctx, id.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.KubernetesRollouts{}).WriteReport(ctx, sc, id.AgentID, serial, report)
	}); err != nil {
		return nil, kubernetesInventoryWriteError(err)
	}
	return &agentv1.SubmitEntityEvidenceResponse{KubernetesRollout: &agentv1.KubernetesRolloutReceipt{Pods: uint32(len(report.GetPods()))}}, nil
}

func (svc *service) kubernetesWrite(ctx context.Context, tenant string, fn func(context.Context, tenancy.Scope) error) error {
	ctx = tenancy.WithSiloTableLock(tenancy.WithTenant(ctx, tenancy.ID(tenant)))
	return tenancy.FencedTenantWrite(ctx, svc.fence, tenant, entity.ErrScopeMismatch, func(ctx context.Context) error {
		return tenancy.InTenant(ctx, svc.pool, fn)
	})
}

// PresentKubernetesPod checks the token of the Pod the calling agent runs in
// against what that agent's own tenant's clusters reported, and notes the Pod as
// the agent's. The token itself is neither stored nor logged.
func (svc *service) PresentKubernetesPod(ctx context.Context, req *agentv1.PresentKubernetesPodRequest) (*agentv1.PresentKubernetesPodResponse, error) {
	id, err := svc.authenticateEBPFCollector(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	token := req.GetToken()
	if token == "" || len(token) > maxKubernetesPodTokenBytes {
		return nil, status.Error(codes.InvalidArgument, "a projected Pod token is required")
	}
	if svc.pool == nil {
		return nil, status.Error(codes.Unavailable, "Kubernetes rollout persistence is unavailable")
	}
	if !svc.admitEntityEvidence(ctx, id.TenantID, 1, len(token)) {
		return nil, status.Error(codes.ResourceExhausted, "tenant Kubernetes rollout evidence rate exceeded")
	}
	var reason string
	if err := svc.kubernetesWrite(ctx, id.TenantID, func(ctx context.Context, sc tenancy.Scope) error {
		reports, err := (store.KubernetesRollouts{}).Reports(ctx, sc)
		if err != nil {
			return err
		}
		var binding, pod string
		if binding, pod, reason = provenPod(ctx, reports, id.AgentID, token, time.Now()); reason != "" {
			return nil
		}
		return (store.KubernetesRollouts{}).RecordProof(ctx, sc, id.AgentID, pod, binding)
	}); err != nil {
		return nil, kubernetesInventoryWriteError(err)
	}
	if reason != "" {
		svc.log.Warn("an agent did not prove its Kubernetes Pod", "tenant", id.TenantID, "agent", id.AgentID, "reason", reason)
	}
	return &agentv1.PresentKubernetesPodResponse{Accepted: reason == "", Reason: reason}, nil
}

// provenPod finds the reported Pod that a token was issued to. The reason is one
// of a fixed set, so that an agent's log can say what to fix.
func provenPod(ctx context.Context, reports []store.KubernetesRolloutReport, agentID, token string, now time.Time) (binding, uid, reason string) {
	if len(reports) == 0 {
		return "", "", "no_cluster_report"
	}
	reason = "token_refused"
	for _, report := range reports {
		holder, err := auth.VerifyKubernetesPodToken(ctx, report.Issuer, report.JWKS, token, now)
		if err != nil {
			continue
		}
		reason = "unknown_pod"
		if holder.Namespace != report.Namespace {
			continue
		}
		for _, pod := range report.Pods {
			switch {
			case pod.UID != holder.UID || pod.Name != holder.Name:
			case pod.AgentID != agentID:
				return "", "", "another_agents_pod"
			default:
				return report.BindingID, pod.UID, ""
			}
		}
	}
	return "", "", reason
}
