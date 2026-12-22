// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package anomaly provides local, pluggable anomaly models over tenant-scoped
// feature vectors. The default model is in-process and deterministic: it makes
// no network calls, needs no external model server, and treats every input row as
// untrusted until its tenant matches the query tenant.
package anomaly

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"
)

var (
	// ErrNoTenant refuses unscoped model evaluation.
	ErrNoTenant = errors.New("anomaly: tenant_id is required")
	// ErrCrossTenantFeature refuses feature vectors that do not belong to the
	// query tenant. A model must not learn from another tenant's data.
	ErrCrossTenantFeature = errors.New("anomaly: feature tenant does not match query tenant")
)

// Feature is one numeric observation available to an anomaly model.
type Feature struct {
	TenantID string            `json:"tenant_id"`
	Plane    string            `json:"plane"`
	Source   string            `json:"source"`
	Subject  string            `json:"subject"`
	Metric   string            `json:"metric"`
	TS       time.Time         `json:"ts"`
	Value    float64           `json:"value"`
	Citation string            `json:"citation"`
	Attrs    map[string]string `json:"attrs,omitempty"`
}

// Citation is evidence behind a finding. Ref is intentionally a caller-owned
// pointer such as an event id, fixture id, or file:line style receipt; the model
// does not fetch it.
type Citation struct {
	Ref    string `json:"ref"`
	Plane  string `json:"plane"`
	Source string `json:"source"`
	Metric string `json:"metric"`
}

// TrainingWindow records the local samples the model learned normal behavior
// from before scoring the current observation.
type TrainingWindow struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Samples int       `json:"samples"`
}

// Query controls one tenant-scoped model evaluation.
type Query struct {
	TenantID    string
	Sensitivity float64
	MinValue    float64
}

// Finding is one anomalous subject/metric, with model and training provenance.
type Finding struct {
	TenantID string    `json:"tenant_id"`
	Plane    string    `json:"plane"`
	Source   string    `json:"source"`
	Subject  string    `json:"subject"`
	Metric   string    `json:"metric"`
	TS       time.Time `json:"ts"`
	Current  float64   `json:"current"`
	Baseline float64   `json:"baseline"`
	Stddev   float64   `json:"stddev"`
	Score    float64   `json:"score"`
	// Direction records which way the current value deviated from the learned
	// baseline: "up" for a spike, "down" for a collapse/drop. Score is a
	// direction-agnostic magnitude, so callers that care about an outage (a
	// metric falling to zero) versus a surge read it here.
	Direction      string             `json:"direction,omitempty"`
	Model          string             `json:"model"`
	TrainingWindow TrainingWindow     `json:"training_window"`
	Citations      []Citation         `json:"citations"`
	Features       map[string]float64 `json:"features"`
	Seasonal       *SeasonalEvidence  `json:"seasonal,omitempty"`
}

// Model evaluates tenant-scoped features for anomalies.
type Model interface {
	Name() string
	Evaluate(ctx context.Context, features []Feature, q Query) ([]Finding, error)
}

// NewLocalZScoreModel returns the built-in local model. It learns a per-series
// mean/stddev from the training window and scores the latest sample. It also
// carries the whole latest subject vector into each finding so callers can cite
// multi-signal context without sending data anywhere.
func NewLocalZScoreModel() Model { return LocalZScoreModel{} }

// LocalZScoreModel is probectl's air-gapped default anomaly model.
type LocalZScoreModel struct{}

// Name identifies the local model in API results and audit receipts.
func (LocalZScoreModel) Name() string { return "local-zscore-v1" }

// Evaluate scores each tenant-local series. It refuses mixed-tenant input before
// learning, so a caller cannot accidentally train tenant A's model on tenant B.
func (m LocalZScoreModel) Evaluate(ctx context.Context, features []Feature, q Query) ([]Finding, error) {
	if q.TenantID == "" {
		return nil, ErrNoTenant
	}
	if q.Sensitivity <= 0 {
		q.Sensitivity = 3
	}
	for _, f := range features {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		if f.TenantID != q.TenantID {
			return nil, fmt.Errorf("%w: got %q want %q", ErrCrossTenantFeature, f.TenantID, q.TenantID)
		}
	}

	latestVectors := latestSubjectVectors(features, q.TenantID)
	series := groupSeries(features)
	var out []Finding
	for _, pts := range series {
		sort.Slice(pts, func(i, j int) bool { return pts[i].TS.Before(pts[j].TS) })
		cur := pts[len(pts)-1]
		// One value that is not a number makes the whole baseline not a number,
		// and then nothing ever stands out from it.
		base := slices.DeleteFunc(slices.Clone(pts[:len(pts)-1]), notFinite)
		if len(base) < 3 || notFinite(cur) || cur.Value < q.MinValue {
			continue
		}
		mean, std := meanStddev(base)
		score, direction, ok := highScore(cur.Value, mean, std, q.Sensitivity)
		if !ok {
			continue
		}
		out = append(out, Finding{
			TenantID:  cur.TenantID,
			Plane:     cur.Plane,
			Source:    cur.Source,
			Subject:   cur.Subject,
			Metric:    cur.Metric,
			TS:        cur.TS,
			Current:   cur.Value,
			Baseline:  mean,
			Stddev:    std,
			Score:     score,
			Direction: direction,
			Model:     m.Name(),
			TrainingWindow: TrainingWindow{
				Start:   base[0].TS,
				End:     base[len(base)-1].TS,
				Samples: len(base),
			},
			Citations: append(currentCitation(cur), trainingCitations(base)...),
			Features:  latestVectors[subjectVectorKey(cur.TenantID, cur.Subject, cur.TS)],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		return out[i].Metric < out[j].Metric
	})
	return out, nil
}

type seriesKey struct {
	tenant, plane, source, subject, metric string
}

func groupSeries(features []Feature) map[seriesKey][]Feature {
	series := make(map[seriesKey][]Feature)
	for _, f := range features {
		if f.Metric == "" || f.Subject == "" || f.TS.IsZero() {
			continue
		}
		k := seriesKey{f.TenantID, f.Plane, f.Source, f.Subject, f.Metric}
		series[k] = append(series[k], f)
	}
	return series
}

func latestSubjectVectors(features []Feature, tenantID string) map[string]map[string]float64 {
	latest := make(map[string]time.Time)
	for _, f := range features {
		if f.TenantID != tenantID || f.Subject == "" || f.TS.IsZero() {
			continue
		}
		k := f.TenantID + "\x00" + f.Subject
		if f.TS.After(latest[k]) {
			latest[k] = f.TS
		}
	}
	out := make(map[string]map[string]float64)
	for _, f := range features {
		if f.TenantID != tenantID || f.Subject == "" || !f.TS.Equal(latest[f.TenantID+"\x00"+f.Subject]) {
			continue
		}
		k := subjectVectorKey(f.TenantID, f.Subject, f.TS)
		if out[k] == nil {
			out[k] = make(map[string]float64)
		}
		out[k][f.Plane+"."+f.Metric] = f.Value
	}
	return out
}

func subjectVectorKey(tenantID, subject string, ts time.Time) string {
	return tenantID + "\x00" + subject + "\x00" + ts.Format(time.RFC3339Nano)
}

func notFinite(f Feature) bool { return math.IsNaN(f.Value) || math.IsInf(f.Value, 0) }

func meanStddev(base []Feature) (float64, float64) {
	var sum float64
	for _, f := range base {
		sum += f.Value
	}
	mean := sum / float64(len(base))
	var sq float64
	for _, f := range base {
		d := f.Value - mean
		sq += d * d
	}
	return mean, math.Sqrt(sq / float64(len(base)))
}

// highScore measures how far the current value sits from the learned baseline
// and in which direction. It is deliberately TWO-SIDED: a metric that collapses
// from a stable non-zero baseline (a link going dark, L7 traffic stopping) has
// deviated downward just as surely as a spike has deviated upward, and an
// observability signal that only ever fired on spikes would miss the outage
// entirely. The returned score is a magnitude (always >= 0) so callers rank
// findings by severity regardless of direction; the sign lives in the returned
// direction ("up"/"down"). Detection is a signal, never an action — see
// docs/guardrails.md G9-N — so this only decides whether to surface the
// deviation.
func highScore(value, mean, std, sensitivity float64) (score float64, direction string, ok bool) {
	direction = deviationDirection(value, mean)
	if std == 0 {
		// A perfectly flat baseline has no natural scale, so fall back to a
		// proportional band around the mean. Both a jump above the band and a
		// collapse below it are anomalies; staying in-band is not. The band is
		// symmetric, so a drop from a non-zero mean toward zero now fires where
		// the old one-sided test silently dropped it.
		switch {
		case mean == 0:
			// Flat zero baseline: any departure from zero is anomalous.
			if value != 0 {
				return sensitivity + 1, direction, true
			}
		case value > mean*1.5:
			return sensitivity + (value/mean - 1), direction, true
		case value < mean*0.5:
			return sensitivity + (1 - value/mean), direction, true
		}
		return 0, direction, false
	}
	score = math.Abs(value-mean) / std
	return score, direction, score > sensitivity
}

// deviationDirection reports whether value sits above ("up") or below ("down")
// the learned baseline mean.
func deviationDirection(value, mean float64) string {
	if value < mean {
		return "down"
	}
	return "up"
}

func currentCitation(f Feature) []Citation {
	if f.Citation == "" {
		return nil
	}
	return []Citation{{Ref: f.Citation, Plane: f.Plane, Source: f.Source, Metric: f.Metric}}
}

func trainingCitations(base []Feature) []Citation {
	if len(base) == 0 {
		return nil
	}
	first := base[0]
	last := base[len(base)-1]
	out := make([]Citation, 0, 2)
	if first.Citation != "" {
		out = append(out, Citation{Ref: first.Citation, Plane: first.Plane, Source: first.Source, Metric: first.Metric})
	}
	if last.Citation != "" && last.Citation != first.Citation {
		out = append(out, Citation{Ref: last.Citation, Plane: last.Plane, Source: last.Source, Metric: last.Metric})
	}
	return out
}
