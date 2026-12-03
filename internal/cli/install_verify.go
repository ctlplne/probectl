// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A sensor is installed when the control plane says so, not when the
// deployment tool exits zero. Evidence is read with the operator's tenant
// token, so it can only ever be this tenant's registry and this tenant's
// data, and it must be newer than the attempt that produced it.
type installEvidence struct {
	agents    map[string]Agent
	results   []installResult
	endpoints map[string]time.Time
	latest    map[string]time.Time // bus collectors: newest proven measurement per agent id
	notes     map[string]string    // why a collector has no measurement yet
}

type installResult struct {
	AgentID    string    `json:"agent_id"`
	Type       string    `json:"type"`
	Target     string    `json:"target"`
	Success    bool      `json:"success"`
	Error      string    `json:"error"`
	ObservedAt time.Time `json:"observed_at"`
}

func listInstallAgents(c *client) ([]Agent, error) {
	var all []Agent
	seen := map[string]bool{}
	after := ""
	for page := 0; page < 100; page++ {
		var response struct {
			Items      []Agent `json:"items"`
			NextCursor string  `json:"next_cursor"`
		}
		path := "/v1/agents?limit=1000"
		if after != "" {
			path += "&after=" + url.QueryEscape(after)
		}
		if err := c.do(http.MethodGet, path, nil, &response); err != nil {
			return nil, err
		}
		all = append(all, response.Items...)
		if response.NextCursor == "" {
			return all, nil
		}
		if seen[response.NextCursor] {
			return nil, errors.New("agent registry cursor repeated")
		}
		seen[response.NextCursor] = true
		after = response.NextCursor
	}
	return nil, errors.New("agent registry exceeded 100 pages")
}

func collectInstallEvidence(c *client, units []installUnit, since time.Time) (*installEvidence, error) {
	ev := &installEvidence{agents: map[string]Agent{}, endpoints: map[string]time.Time{}, latest: map[string]time.Time{}, notes: map[string]string{}}
	agents, err := listInstallAgents(c)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		ev.agents[strings.ToLower(a.ID)] = a
	}
	want := map[string]bool{}
	for _, u := range units {
		want[u.Sensor] = true
	}
	if want["synthetic"] {
		var out struct {
			Items []installResult `json:"items"`
		}
		if err := c.do(http.MethodGet, "/v1/results/latest", nil, &out); err != nil {
			return nil, err
		}
		ev.results = out.Items
	}
	if want["endpoint"] {
		var out struct {
			Items []struct {
				AgentID    string    `json:"agent_id"`
				LastSeenAt time.Time `json:"last_seen_at"`
			} `json:"items"`
		}
		if err := c.do(http.MethodGet, "/v1/endpoints", nil, &out); err != nil {
			return nil, err
		}
		for _, item := range out.Items {
			ev.endpoints[strings.ToLower(item.AgentID)] = item.LastSeenAt
		}
	}
	if want["ebpf"] {
		if err := ev.readEBPF(c, since); err != nil {
			return nil, err
		}
	}
	for _, u := range units {
		var err error
		switch u.Sensor {
		case "flow":
			err = ev.readFlow(c, u.ID)
		case "device":
			err = ev.readDevice(c, u.ID)
		}
		if err != nil {
			return nil, err
		}
	}
	return ev, nil
}

func (ev *installEvidence) keep(id string, at *time.Time) {
	id = strings.ToLower(id)
	if at != nil && at.After(ev.latest[id]) {
		ev.latest[id] = *at
	}
}

func (ev *installEvidence) readEBPF(c *client, since time.Time) error {
	var out struct {
		Items []struct {
			AgentID     string     `json:"agent_id"`
			WindowStart *time.Time `json:"window_start"`
		} `json:"items"`
	}
	path := "/v1/ebpf/service-map?limit=1000&since=" + url.QueryEscape(since.UTC().Format(time.RFC3339))
	if err := c.do(http.MethodGet, path, nil, &out); err != nil {
		return err
	}
	for _, item := range out.Items {
		ev.keep(item.AgentID, item.WindowStart)
	}
	return nil
}

func (ev *installEvidence) readFlow(c *client, id string) error {
	var out struct {
		Items []struct {
			AgentID           string     `json:"agent_id"`
			LastValidRecordAt *time.Time `json:"last_valid_record_at"`
			Reason            string     `json:"reason"`
		} `json:"items"`
	}
	if err := c.do(http.MethodGet, "/v1/flows/ingest-quality?agent_id="+url.QueryEscape(id), nil, &out); err != nil {
		return err
	}
	for _, item := range out.Items {
		ev.keep(item.AgentID, item.LastValidRecordAt)
		if item.Reason != "" {
			ev.notes[strings.ToLower(id)] = item.Reason
		}
	}
	return nil
}

func (ev *installEvidence) readDevice(c *client, id string) error {
	var out struct {
		Items []struct {
			AgentID       string     `json:"agent_id"`
			LastSuccessAt *time.Time `json:"last_success_at"`
			Reason        string     `json:"reason"`
		} `json:"items"`
	}
	if err := c.do(http.MethodGet, "/v1/device/collection-outcomes?agent_id="+url.QueryEscape(id), nil, &out); err != nil {
		return err
	}
	for _, item := range out.Items {
		ev.keep(item.AgentID, item.LastSuccessAt)
		if item.Reason != "" {
			ev.notes[strings.ToLower(id)] = item.Reason
		}
	}
	return nil
}

// proves reports whether the control plane holds fresh evidence for one
// sensor, and if not, the specific thing that is missing.
func (ev *installEvidence) proves(u installUnit, version string, since time.Time) (bool, string) {
	id := strings.ToLower(u.ID)
	agent, ok := ev.agents[id]
	if !ok {
		return false, "not in this tenant's agent registry: it never enrolled under the identity this plan gave it. A host that was enrolled before keeps its old identity; put that agent_id on the site in the plan, or remove the old identity on the host to enroll it afresh"
	}
	if agent.Status != "online" || agent.LastSeenAt == nil || agent.LastSeenAt.Before(since) {
		seen := "never"
		if agent.LastSeenAt != nil {
			seen = agent.LastSeenAt.UTC().Format(time.RFC3339)
		}
		if !u.Spec.MTLS {
			return false, "no verified batch from this collector since " + since.UTC().Format(time.RFC3339) + " (last seen " + seen + "); a collector connects when it has data to publish"
		}
		return false, "no fresh connection since " + since.UTC().Format(time.RFC3339) + " (registry status " + agent.Status + ", last seen " + seen + ")"
	}
	if got := strings.TrimPrefix(agent.AgentVersion, "v"); got != version && (u.Spec.MTLS || got != "") {
		return false, "connected, but reports version " + agent.AgentVersion + " and the plan pins " + version
	}
	switch u.Sensor {
	case "synthetic":
		return ev.provesSynthetic(u, since)
	case "endpoint":
		if at, ok := ev.endpoints[id]; !ok || at.Before(since) {
			return false, "connected, but no endpoint session has been reported since the install began"
		}
	default:
		if at := ev.latest[id]; at.Before(since) {
			note := ev.notes[id]
			if note == "" {
				note = "waiting for " + u.Spec.Evidence
			}
			return false, "connected, but no fresh measurement: " + note
		}
	}
	return true, ""
}

func (ev *installEvidence) provesSynthetic(u installUnit, since time.Time) (bool, string) {
	last := ""
	for _, r := range ev.results {
		if !strings.EqualFold(r.AgentID, u.ID) || r.ObservedAt.Before(since) {
			continue
		}
		// A site with its own target must prove that target. A cloud or RMM
		// vantage runs the tenant's centrally assigned tests, so any fresh
		// successful result from it is its measurement.
		if u.Site.Target != "" && (r.Type != "http" || r.Target != u.Site.Target) {
			continue
		}
		if r.Success {
			return true, ""
		}
		last = r.Error
	}
	if last != "" {
		return false, "connected, but the probe is failing: " + last
	}
	if u.Site.Target == "" {
		return false, "connected, but no successful measurement yet; assign this tenant's tests to the new vantage"
	}
	return false, "connected, but no successful result for " + u.Site.Target + " since the install began"
}

// verifyInstallUnits waits for evidence for every installed sensor of a wave.
// It returns the number still unproven. wait=false checks once.
func verifyInstallUnits(c *client, dir string, p installPlan, units []installUnit, wait bool, stdout io.Writer) (int, error) {
	st, err := loadInstallState(dir)
	if err != nil {
		return 0, err
	}
	var pending []installUnit
	for _, u := range units {
		if st.unit(u.Name).Status == unitInstalled {
			pending = append(pending, u)
		}
	}
	if len(pending) == 0 {
		return 0, nil
	}
	minutes := p.Rollout.VerifyMinutes
	if minutes == 0 {
		minutes = 5
	}
	window := time.Duration(minutes) * time.Minute
	if installVerifyWindow > 0 {
		window = installVerifyWindow
	}
	deadline := time.Now().Add(window)
	reasons := map[string]string{}
	lastReport := -1
	for {
		oldest := time.Now()
		for _, u := range pending {
			if s := st.unit(u.Name).Started; s.Before(oldest) {
				oldest = s
			}
		}
		ev, err := collectInstallEvidence(c, pending, oldest)
		if err != nil {
			return len(pending), err
		}
		var still []installUnit
		for _, u := range pending {
			s := st.unit(u.Name)
			ok, reason := ev.proves(u, p.Version, s.Started)
			if ok {
				s.Status, s.VerifiedAt, s.LastError = unitVerified, time.Now().UTC(), ""
				continue
			}
			reasons[u.Name] = reason
			still = append(still, u)
		}
		if err := st.save(dir); err != nil {
			return len(still), err
		}
		if proven := st.counts(units)[unitVerified]; proven != lastReport {
			fmt.Fprintf(stdout, "  verified %d of %d, waiting on %d\n", proven, len(units), len(still))
			lastReport = proven
		}
		pending = still
		if len(pending) == 0 || !wait || time.Now().After(deadline) {
			break
		}
		time.Sleep(installPollInterval)
	}
	for _, u := range pending {
		s := st.unit(u.Name)
		s.LastError = reasons[u.Name]
		if installPaths[u.Site.Environment].Executes && wait {
			s.Status = unitFailed // the installer ran the path itself and the proof never came
		}
	}
	return len(pending), st.save(dir)
}

var (
	installPollInterval = 5 * time.Second
	installVerifyWindow time.Duration // tests shorten the evidence window; zero uses the plan's
)
