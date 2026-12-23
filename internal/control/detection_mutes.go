// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
)

// DetectionMuted says whether the signal's tenant has muted it
// (store.NewDetectionMuted).
type DetectionMuted func(ctx context.Context, sig incident.Signal) (bool, error)

// detectionOutputs is the one way a detection leaves its consumer: into the
// tenant's incidents, the triage list and the SIEM. A muted one goes nowhere. It
// is still counted, so quiet can be told from broken.
type detectionOutputs struct {
	correlator *incident.Correlator
	detections *threat.DetectionStore // the fallback list without a database
	siem       SIEMSink
	muted      DetectionMuted
	log        *slog.Logger
}

// detectionRepeats is how long an open incident takes in the same detection again. A
// detector fires about once an hour while the behavior lasts.
const detectionRepeats = 24 * time.Hour

var detectionsMuted atomic.Int64

// RegisterDetectionMetrics publishes the count of muted detections.
func RegisterDetectionMetrics(reg *metrics.Registry) {
	reg.CounterFunc("probectl_detections_muted_total", "Detections not raised because their tenant muted them.",
		func() float64 { return float64(detectionsMuted.Load()) })
}

// raise returns the incident the detection joined, and false when it is muted.
func (o detectionOutputs) raise(ctx context.Context, sig incident.Signal) (incidentID string, raised bool) {
	if o.muted != nil {
		muted, err := o.muted(ctx, sig)
		if err != nil {
			// A mute that cannot be read must not hide a detection.
			o.log.Warn("detection mutes could not be read; raising the detection", "tenant_id", sig.TenantID, "kind", sig.Kind, "error", err)
		} else if muted {
			detectionsMuted.Add(1)
			return "", false
		}
	}
	sig.RepeatWithin = detectionRepeats
	if o.correlator != nil {
		inc, err := o.correlator.Ingest(ctx, sig)
		if err != nil {
			o.log.Warn("correlate detection into incident failed", "kind", sig.Kind, "error", err)
		} else if inc != nil {
			incidentID = inc.ID
		}
	}
	if o.detections != nil {
		if d, ok := threat.DetectionFromSignal(sig, incidentID); ok {
			o.detections.Record(sig.TenantID, d)
		}
	}
	if o.siem != nil {
		if err := o.siem.Enqueue(ctx, signalToSIEM(sig)); err != nil {
			o.log.Warn("forward detection to siem failed", "kind", sig.Kind, "error", err)
		}
	}
	return incidentID, true
}

func (s *Server) handleListDetectionMutes(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("detection mutes need the database")
	}
	items := []store.DetectionMute{}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		found, err := (store.DetectionMutes{}).List(ctx, sc)
		items = append(items, found...)
		return err
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Server) handleSaveDetectionMute(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("detection mutes need the database")
	}
	p := auth.PrincipalFrom(r.Context())
	if p == nil {
		return apierror.Unauthorized("authentication required")
	}
	var req struct {
		Kind      string     `json:"kind"`
		Target    string     `json:"target"`
		Reason    string     `json:"reason"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	var saved store.DetectionMute
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		saved, err = (store.DetectionMutes{}).Save(ctx, sc, store.DetectionMute{
			Kind: req.Kind, Target: req.Target, Reason: req.Reason, CreatedBy: p.UserID, ExpiresAt: req.ExpiresAt})
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "threat.mute", saved.ID, detectionMuteAudit(saved))
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, saved)
	return nil
}

func (s *Server) handleRemoveDetectionMute(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.Unavailable("detection mutes need the database")
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		removed, err := (store.DetectionMutes{}).Remove(ctx, sc, r.PathValue("id"))
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "threat.unmute", removed.ID, detectionMuteAudit(removed))
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func detectionMuteAudit(m store.DetectionMute) map[string]any {
	return map[string]any{"kind": m.Kind, "target": m.Target, "expires_at": m.ExpiresAt}
}
