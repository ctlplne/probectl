// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
)

// Kubernetes rollout evidence: how a rollout learns which image an agent's Pods
// were started from (docs/ops/fleet-rollout.md). Off by default. The agent proves
// which Pod it is with the token Kubernetes projected into that Pod, and a
// collector beside it reports what the cluster's API server says that Pod runs.
// The control plane never calls the cluster.
const (
	// kubernetesAgentLabel marks a Pod as belonging to one registered agent. The
	// chart sets it; the collector reports no other Pod.
	kubernetesAgentLabel       = "probectl.dev/agent-id"
	kubernetesAgentContainer   = "agent"
	defaultRolloutEvidenceTime = time.Minute
	minRolloutEvidenceTime     = 10 * time.Second
	maxRolloutPods             = 5000
	rolloutDocumentBytes       = 64 << 10
)

var kubernetesImageID = regexp.MustCompile(`@(sha256:[0-9a-f]{64})$`)

// RolloutEvidenceConfig turns on the agent's half: presenting its Pod's token.
type RolloutEvidenceConfig struct {
	// TokenFile is a projected service-account token with the audience
	// probectl-rollout, read again each time.
	TokenFile string        `yaml:"token_file"`
	Interval  time.Duration `yaml:"interval"`
}

func (c *Config) validateRolloutEvidence() error {
	settings := c.RolloutEvidence
	switch {
	case settings == nil:
		return nil
	case settings.TokenFile == "" || c.ControlPlane.GRPCAddr == "":
		return errors.New("ebpf: rollout_evidence requires token_file (a projected token for the audience probectl-rollout) and control_plane.grpc_addr")
	case settings.Interval != 0 && settings.Interval < minRolloutEvidenceTime:
		return fmt.Errorf("ebpf: rollout_evidence.interval must be 0 (the %s default) or at least %s", defaultRolloutEvidenceTime, minRolloutEvidenceTime)
	}
	return nil
}

// RunRolloutEvidence presents the agent's Pod token until ctx ends. It reports
// only what changed, and never the token.
func RunRolloutEvidence(ctx context.Context, cfg *Config, log *slog.Logger) error {
	cp := cfg.ControlPlane
	tlsConfig, _, err := crypto.ClientMTLSConfigRotating(cp.CertFile, cp.KeyFile, cp.CAFile, cp.ServerName)
	if err != nil {
		return fmt.Errorf("ebpf: control-plane mTLS identity: %w", err)
	}
	conn, err := grpc.NewClient(cp.GRPCAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)), grpc.WithDisableServiceConfig())
	if err != nil {
		return fmt.Errorf("ebpf: control-plane channel: %w", err)
	}
	defer conn.Close()
	presentRolloutTokens(ctx, *cfg.RolloutEvidence, agentv1.NewAgentServiceClient(conn), log)
	return nil
}

func presentRolloutTokens(ctx context.Context, settings RolloutEvidenceConfig, client agentv1.AgentServiceClient, log *slog.Logger) {
	interval := settings.Interval
	if interval == 0 {
		interval = defaultRolloutEvidenceTime
	}
	last := "none yet"
	for {
		state := presentRolloutToken(ctx, settings.TokenFile, client)
		if state != last && ctx.Err() == nil {
			if state == "" {
				log.Info("rollout evidence: the control plane accepted this Pod")
			} else {
				log.Warn("rollout evidence: this Pod is not verified", "reason", state)
			}
			last = state
		}
		if !waitKubernetesInventory(ctx, interval) {
			return
		}
	}
}

// presentRolloutToken returns why the Pod is not verified, or nothing.
func presentRolloutToken(ctx context.Context, file string, client agentv1.AgentServiceClient) string {
	token, err := os.ReadFile(file)
	if err != nil || len(token) == 0 {
		return "token_unreadable"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	answer, err := client.PresentKubernetesPod(ctx, &agentv1.PresentKubernetesPodRequest{Token: strings.TrimSpace(string(token))})
	if err != nil {
		return "control_plane_unavailable"
	}
	return answer.GetReason()
}

// KubernetesRolloutReporter reports what the agents' Pods in one namespace run.
type KubernetesRolloutReporter struct {
	reader    *kubernetesPodReader
	bindingID string
	interval  time.Duration
	send      func(context.Context, *agentv1.KubernetesRolloutReport) error
	log       *slog.Logger
}

// NewKubernetesRolloutReporter uses the inventory collector's namespace, binding
// and credentials. Its service account needs only to list Pods there.
func NewKubernetesRolloutReporter(settings KubernetesInventoryConfig, send func(context.Context, *agentv1.KubernetesRolloutReport) error,
	log *slog.Logger) (*KubernetesRolloutReporter, error) {
	reader, err := newKubernetesPodReader(settings.APIServer, settings.Namespace, settings.TokenFile, settings.CAFile, maxKubernetesPageItems, 10*time.Second)
	if err != nil {
		return nil, err
	}
	interval := settings.Interval
	if interval == 0 {
		interval = defaultKubernetesInterval
	}
	return &KubernetesRolloutReporter{reader: reader, bindingID: settings.BindingID, interval: interval, send: send, log: log}, nil
}

// Run reports until ctx ends. A report that could not be read or sent is only
// missing: the control plane stops counting the last one within minutes.
func (r *KubernetesRolloutReporter) Run(ctx context.Context) {
	for {
		report, err := r.report(ctx)
		if err == nil {
			err = r.send(ctx, report)
		}
		if err != nil && ctx.Err() == nil {
			r.log.Warn("Kubernetes rollout report unavailable", "binding_id", r.bindingID, "error", err.Error())
		}
		if !waitKubernetesInventory(ctx, r.interval) {
			return
		}
	}
}

func (r *KubernetesRolloutReporter) report(ctx context.Context) (*agentv1.KubernetesRolloutReport, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var discovery struct {
		Issuer string `json:"issuer"`
	}
	raw, err := r.document(ctx, "/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &discovery); err != nil || discovery.Issuer == "" {
		return nil, errors.New("kubernetes: the API server names no service-account issuer")
	}
	keys, err := r.document(ctx, "/openid/v1/jwks")
	if err != nil {
		return nil, err
	}
	pods, err := r.pods(ctx)
	if err != nil {
		return nil, err
	}
	return &agentv1.KubernetesRolloutReport{BindingId: r.bindingID, Issuer: discovery.Issuer, Jwks: keys, Pods: pods}, nil
}

func (r *KubernetesRolloutReporter) document(ctx context.Context, path string) ([]byte, error) {
	reader := *r.reader
	reader.endpoint, reader.accept = reader.apiOrigin+path, "application/json, application/jwk-set+json"
	response, err := reader.get(ctx, reader.client, url.Values{})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, rolloutDocumentBytes+1))
	if err != nil || len(raw) > rolloutDocumentBytes {
		return nil, fmt.Errorf("%s: %w", path, errKubernetesPodList)
	}
	return raw, nil
}

func (r *KubernetesRolloutReporter) pods(ctx context.Context) ([]*agentv1.KubernetesRolloutPod, error) {
	query := url.Values{"limit": {r.reader.pageLimit}, "labelSelector": {kubernetesAgentLabel}}
	budget := int64(kubernetesInventoryBudget)
	var pods []*agentv1.KubernetesRolloutPod
	for {
		page, err := r.reader.inventoryPage(ctx, kubernetesPodsResource, query, budget)
		if err != nil {
			return nil, err
		}
		budget -= page.wireBytes
		for _, item := range page.Items {
			pod, err := rolloutPod(item, r.reader.namespace)
			if err != nil {
				return nil, err
			}
			pods = append(pods, pod)
		}
		if page.Continue == "" {
			return pods, nil
		}
		if budget <= 0 || len(pods) > maxRolloutPods {
			return nil, errKubernetesPodList
		}
		query.Set("continue", page.Continue)
	}
}

// rolloutPod reads one Pod. The image is the one the container runtime says it
// started, never the reference in the Pod's spec.
func rolloutPod(raw json.RawMessage, namespace string) (*agentv1.KubernetesRolloutPod, error) {
	var object struct {
		Metadata struct {
			UID               string            `json:"uid"`
			Name              string            `json:"name"`
			Namespace         string            `json:"namespace"`
			Labels            map[string]string `json:"labels"`
			DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
		} `json:"metadata"`
		Status struct {
			Containers []struct {
				Name    string `json:"name"`
				ImageID string `json:"imageID"`
				Ready   bool   `json:"ready"`
				State   struct {
					Running *struct{} `json:"running"`
				} `json:"state"`
			} `json:"containerStatuses"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &object); err != nil || object.Metadata.Namespace != namespace ||
		!validKubernetesMetadataString(object.Metadata.UID) || !validKubernetesMetadataString(object.Metadata.Name) {
		return nil, errKubernetesPodList
	}
	pod := &agentv1.KubernetesRolloutPod{Uid: object.Metadata.UID, Name: object.Metadata.Name, AgentId: object.Metadata.Labels[kubernetesAgentLabel]}
	for _, container := range object.Status.Containers {
		if container.Name != kubernetesAgentContainer {
			continue
		}
		pod.Ready = container.Ready && container.State.Running != nil && object.Metadata.DeletionTimestamp == nil
		if match := kubernetesImageID.FindStringSubmatch(container.ImageID); match != nil {
			pod.ImageDigest = match[1]
		}
	}
	return pod, nil
}
