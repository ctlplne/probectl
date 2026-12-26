// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package alert

import (
	"cmp"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// This file puts alerts into words. People read them in a message, on an incident and in the
// console. The name of the metric, its value and the limit stay in the webhook payload and in the
// evaluation receipt, which programs read.

// reading is what the values of one metric say about the thing that was measured.
type reading struct {
	falls, holds string               // what 0 and 1 say, for a metric that is only ever one of them
	says         string               // one value in a sentence, for a metric that counts something
	unit         func(float64) string // that value with its unit
}

var readings = map[string]reading{
	ProbeSuccessMetric:               {falls: "fails", holds: "works"},
	AgentUpMetric:                    {falls: "is offline", holds: "is online"},
	DeviceReachableMetric:            {falls: "does not answer", holds: "answers"},
	"probectl_device_if_oper_status": {falls: "is down", holds: "is up"},

	"probectl_probe_duration_seconds": {says: "took %s", unit: seconds},
	"probectl_probe_loss_ratio":       {says: "lost %s of its packets", unit: func(v float64) string { return percent(v * 100) }},
	"probectl_probe_rtt_avg_ms":       {says: "answered in %s on average", unit: millis},
	"probectl_probe_jitter_ms":        {says: "varied by %s between answers", unit: millis},
	"probectl_probe_connect_avg_ms":   {says: "connected in %s on average", unit: millis},
	"probectl_probe_dns_query_ms":     {says: "resolved in %s", unit: millis},
	"probectl_probe_dns_answers":      {says: "resolved to %s", unit: func(v float64) string { return counted(v, "answer") }},

	"probectl_probe_http_dns_ms":               {says: "looked up its name in %s", unit: millis},
	"probectl_probe_http_connect_ms":           {says: "connected in %s", unit: millis},
	"probectl_probe_http_tls_ms":               {says: "agreed on encryption in %s", unit: millis},
	"probectl_probe_http_ttfb_ms":              {says: "sent its first byte after %s", unit: millis},
	"probectl_probe_http_total_ms":             {says: "answered in full after %s", unit: millis},
	"probectl_probe_http_status":               {says: "answered with status %s", unit: number},
	"probectl_probe_http_content_bytes":        {says: "sent %s", unit: size},
	"probectl_probe_http_throughput_kbps":      {says: "sent at %s", unit: func(v float64) string { return bits(v * 1000) }},
	"probectl_probe_http_tls_cert_expiry_days": {says: "has a certificate that is good for %s", unit: func(v float64) string { return counted(v, "day") }},

	"probectl_probe_voice_mos":        {says: "sounds like %s out of 5", unit: number},
	"probectl_probe_voice_jitter_ms":  {says: "had %s of jitter", unit: millis},
	"probectl_probe_voice_one_way_ms": {says: "took %s one way", unit: millis},
	"probectl_probe_voice_loss_pct":   {says: "lost %s of its packets", unit: percent},

	RecentLossMetric: {says: "lost %s of its packets lately", unit: func(v float64) string { return percent(v * 100) }},
	RecentMOSMetric:  {says: "sounded like %s out of 5 lately", unit: number},
	AddedDelayMetric: {says: "takes %s longer than usual", unit: millis},

	DeviceIfErrorsIncreaseMetric:                 {says: "counted %s since the last poll", unit: func(v float64) string { return counted(v, "error") }},
	"probectl_device_if_utilization":             {says: "is %s full", unit: percent},
	"probectl_device_if_in_bits_per_second":      {says: "takes in %s", unit: bits},
	"probectl_device_if_out_bits_per_second":     {says: "sends out %s", unit: bits},
	"probectl_device_cpu_utilization":            {says: "uses %s of its processor", unit: percent},
	"probectl_device_sensor_temperature_celsius": {says: "is at %s", unit: func(v float64) string { return number(v) + " °C" }},
}

var limits = map[Comparison]string{
	GT: "more than", GTE: "the limit is", LT: "less than", LTE: "the limit is", EQ: "exactly", NEQ: "not",
}

// Reading says what one value means without naming what it was measured on: "took 3.01 s",
// "is offline".
func Reading(metric string, value float64) string {
	r, known := readings[metric]
	switch {
	case known && r.unit != nil:
		return fmt.Sprintf(r.says, r.unit(value))
	case known && value == 0:
		return r.falls
	case known && value == 1:
		return r.holds
	default:
		return metric + " is " + number(value)
	}
}

func amount(metric string, value float64) string {
	if r := readings[metric]; r.unit != nil {
		return r.unit(value)
	}
	return number(value)
}

func thresholdReason(rule Rule, value float64, breached bool) string {
	switch rule.Metric {
	case QueryMetric:
		if breached {
			return "the traffic is past the limit of the rule"
		}
		return "the traffic is within the limit of the rule"
	case PathHealthMetric:
		if breached {
			return "an interface on the path counts errors faster than the rule allows"
		}
		return "no interface on the path counts errors faster than the rule allows"
	}
	said := Reading(rule.Metric, value)
	if r, known := readings[rule.Metric]; !breached || known && r.unit == nil {
		return said
	}
	return said + ", " + limits[rule.Comparison] + " " + amount(rule.Metric, rule.Threshold)
}

func baselineReason(rule Rule, value, usual float64, anomalous bool) string {
	said := Reading(rule.Metric, value)
	if !anomalous {
		return said + ", within its usual range"
	}
	how := "far from"
	switch rule.Comparison {
	case GT:
		how = "clearly more than"
	case LT:
		how = "clearly less than"
	}
	return said + ", " + how + " its usual " + amount(rule.Metric, usual)
}

// recoveredReason says that the thing is well again.
func recoveredReason(rule Rule, value float64, reason string) string {
	r, known := readings[rule.Metric]
	switch {
	case rule.Type == Trap, rule.Metric == QueryMetric, rule.Metric == PathHealthMetric:
		return reason // the clear trap, the hold that ran out, or the traffic and the path themselves
	case rule.Metric == SeasonalFlowMetric:
		return "the traffic is back to its usual level"
	case known && r.unit == nil:
		return Reading(rule.Metric, value) + " again"
	default:
		return Reading(rule.Metric, value) + ", back to normal"
	}
}

// About is what an alert is about, by the names that people gave. It is looked up when the alert
// is sent, inside the alert's own tenant.
type About struct {
	Name   string // the test, the device or the agent
	Target string // the address that a test checks
	Agent  string // who measured it, when that is not the subject itself
	Detail string // what the test answered when it failed
	Link   string // where the console shows it
}

// Sentence says what was measured and what the value means: "checkout took 3.01 s, more than 2 s".
// It is empty for an alert whose reason is a sentence of its own, or that names no subject.
func Sentence(a Alert) string {
	subject := cmp.Or(a.About.Name, alertTarget(a))
	if _, known := readings[a.Metric]; !known || subject == "" || a.Reason == "" {
		return ""
	}
	return subject + " " + a.Reason
}

// headline says in one line what happened to what.
func headline(a Alert) string {
	if a.Incident != nil {
		return incidentHeadline(a)
	}
	if line := Sentence(a); line != "" {
		if a.Places != nil {
			if strings.Contains(line, ",") {
				line += ","
			}
			line += " " + a.Places.at(a.State)
		}
		if a.About.Detail != "" && a.State == StateFiring {
			line += ": " + a.About.Detail
		}
		return line
	}
	subject := cmp.Or(a.About.Name, alertTarget(a))
	line := a.RuleName
	if subject != "" && !strings.Contains(line, subject) {
		line += " on " + subject
	}
	if a.State == StateResolved {
		line += " is over"
	}
	if a.Reason != "" {
		line += ": " + a.Reason
	}
	return line
}

// incidentHeadline is the title of an incident, and what its cause or its worst signal says beyond that.
func incidentHeadline(a Alert) string {
	line := a.RuleName
	switch {
	case a.State == StateResolved:
		line = "Over: " + line
	case a.Incident.Again:
		line = "Again: " + line
	}
	if a.Reason != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(strings.TrimSuffix(a.Reason, "."))) {
		line += ": " + a.Reason
	}
	return line
}

// clock is a time as a message writes it.
func clock(at time.Time) string { return at.UTC().Format("2 January 2006, 15:04:05 MST") }

// howLong is a duration in the two units that matter.
func howLong(d time.Duration) string {
	d = d.Round(time.Second)
	hours, minutes, seconds := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	switch {
	case hours >= 48:
		return fmt.Sprintf("%d days and %d hours", hours/24, hours%24)
	case hours > 0:
		return counted(float64(hours), "hour") + " and " + counted(float64(minutes), "minute")
	case minutes >= 5:
		return counted(float64(minutes), "minute")
	case minutes > 0:
		return counted(float64(minutes), "minute") + " and " + counted(float64(seconds), "second")
	default:
		return counted(float64(seconds), "second")
	}
}

// facts are the lines under a headline.
func facts(a Alert) []MessageLine {
	var out []MessageLine
	add := func(name, value string) {
		if value != "" {
			out = append(out, MessageLine{Text: name, Value: value})
		}
	}
	if news := a.Incident; news != nil {
		add("Severity", string(a.Severity))
		add("Began", clock(news.Began))
		if news.BeganAs != a.RuleName {
			add("Began as", news.BeganAs)
		}
		if !news.Over.IsZero() {
			add("Over since", clock(news.Over))
			add("Lasted", howLong(news.Over.Sub(news.Began)))
		}
		return out
	}
	add("Address", a.About.Target)
	switch {
	case a.Places == nil:
		add("Measured by", a.About.Agent)
	case a.State == StateFiring:
		add("Seen at", a.Places.names())
	}
	if Sentence(a) != "" { // otherwise the headline starts with the rule's name
		add("Rule", a.RuleName)
	}
	add("Severity", string(a.Severity))
	if !a.At.IsZero() {
		add("When", clock(a.At))
	}
	return out
}

// number writes a value with three digits that count, and never as a power of ten.
func number(v float64) string {
	if v == math.Trunc(v) || math.Abs(v) >= 1000 {
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
	short, err := strconv.ParseFloat(strconv.FormatFloat(v, 'g', 3, 64), 64)
	if err != nil {
		short = v
	}
	return strconv.FormatFloat(short, 'f', -1, 64)
}

func seconds(v float64) string {
	if math.Abs(v) < 1 && v != 0 {
		return number(v*1000) + " ms"
	}
	return number(v) + " s"
}

func millis(v float64) string { return number(v) + " ms" }

func percent(v float64) string { return number(v) + "%" }

func counted(v float64, what string) string {
	if v == 1 {
		return "1 " + what
	}
	return number(v) + " " + what + "s"
}

func bits(v float64) string { return scaled(v, "bps", "Kbps", "Mbps", "Gbps", "Tbps") }

func size(v float64) string { return scaled(v, "B", "KB", "MB", "GB", "TB") }

func scaled(v float64, units ...string) string {
	unit := 0
	for math.Abs(v) >= 1000 && unit < len(units)-1 {
		v, unit = v/1000, unit+1
	}
	return number(v) + " " + units[unit]
}

// truncate shortens a text to at most n bytes without cutting a letter in two.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const more = "…"
	cut := max(n-len(more), 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + more
}
