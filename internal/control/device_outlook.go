// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/promapi"
)

const outlookDefaultThreshold = 80

// interfaceOutlook is one interface and where it is going.
type interfaceOutlook struct {
	AgentID    string `json:"agent_id,omitempty"`
	Device     string `json:"device"`
	DeviceName string `json:"device_name,omitempty"`
	IfIndex    string `json:"if_index,omitempty"`
	IfName     string `json:"if_name,omitempty"`
	device.Outlook
}

// handleInterfaceOutlook says which interfaces fill up, and when: for each one the
// use of its busy hours, how much a week adds, and the day it passes the threshold.
func (s *Server) handleInterfaceOutlook(w http.ResponseWriter, r *http.Request) error {
	release, err := s.beginQuery(w, r)
	if err != nil {
		return err
	}
	defer release()
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	threshold, err := floatParam(r, "threshold", outlookDefaultThreshold)
	if err != nil {
		return err
	}
	if threshold < 1 || threshold > 100 {
		return apierror.BadRequest("threshold is a percentage of an interface's speed, from 1 to 100")
	}
	items := []interfaceOutlook{}
	history, running, err := s.dailyInterfaceUse(r.Context(), tid, time.Now())
	if err != nil {
		return err
	}
	for _, series := range history {
		days := make([]device.DailyUse, 0, len(series.Points))
		for _, p := range series.Points {
			days = append(days, device.DailyUse{At: time.UnixMilli(p.TimeMillis), Percent: p.Value})
		}
		l := series.Labels
		items = append(items, interfaceOutlook{
			AgentID: l["agent_id"], Device: l["device"], DeviceName: l["device_name"], IfIndex: l["if_index"], IfName: l["if_name"],
			Outlook: device.InterfaceOutlook(days, threshold),
		})
	}
	slices.SortStableFunc(items, func(a, b interfaceOutlook) int { return device.CompareOutlook(a.Outlook, b.Outlook) })
	answer := map[string]any{
		"items":             items,
		"metrics_running":   running,
		"threshold_percent": threshold,
		"history_days":      device.OutlookHistoryDays,
		"need_days":         device.OutlookNeedDays,
	}
	// A control plane that keeps its metrics in memory forgets them too soon to see a
	// trend, and has to say so.
	if kept, ok := s.tsdbWriter.(interface{ Retention() time.Duration }); ok {
		answer["kept_hours"] = kept.Retention().Hours()
	}
	writeJSON(w, http.StatusOK, answer)
	return nil
}

// dailyInterfaceUse reads the busy hours of each day from whichever store keeps the
// tenant's metrics: how full each interface was, by the speed of its line where somebody said one.
func (s *Server) dailyInterfaceUse(ctx context.Context, tenant string, now time.Time) ([]promapi.ResultSeries, bool, error) {
	daily := func(metric string) ([]promapi.ResultSeries, error) {
		sel := promapi.ForceTenant(promapi.Selector{Metric: metric}, tenant)
		if snap, ok := s.tsdbWriter.(promSnapshotter); ok {
			return promapi.DailyQuantile(snap.Snapshot(), sel, device.OutlookQuantile, now, device.OutlookHistoryDays, 0)
		}
		found, err := s.promUpstream.DailyQuantile(ctx, sel, device.OutlookQuantile, now, device.OutlookHistoryDays)
		if err != nil {
			s.log.Warn("interface outlook: the metrics store did not answer", "tenant_id", tenant, "days", strconv.Itoa(device.OutlookHistoryDays), "error", err.Error())
			return nil, apierror.Unavailable("the metrics store did not answer; try again in a moment")
		}
		return found, nil
	}
	if _, local := s.tsdbWriter.(promSnapshotter); !local && (s.tsdbWriter == nil || s.promUpstream == nil) {
		return nil, false, nil
	}
	found, err := daily(deviceMetricPrefix + "if_utilization")
	if err != nil {
		return nil, true, err
	}
	found, err = s.byLineSpeed(ctx, tenant, found, daily)
	return found, true, err
}
