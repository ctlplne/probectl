// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package govern

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestIPsAsPII is the headline: an IP address classifies as PII by default and
// redacts to its network prefix (host identity dropped), for both v4 and v6.
func TestIPsAsPII(t *testing.T) {
	if defaultClassOf(CatIPAddress) != ClassPII {
		t.Fatalf("ip_address must default to PII, got %s", defaultClassOf(CatIPAddress))
	}
	for in, want := range map[string]string{
		"203.0.113.42":          "203.0.113.0/24",
		"10.1.2.3":              "10.1.2.0/24",
		"2001:db8:1234:5678::1": "2001:db8:1234::/48",
		"not-an-ip":             "no******", // generic fallback (2 kept + 6 masked)
	} {
		got := Redact(CatIPAddress, in, StrategyPartial)
		if got != want {
			t.Errorf("RedactIP(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRedactionStrategies: each strategy behaves correctly and is idempotent
// where meaningful; non-PII categories are untouched below RedactFrom.
func TestRedactionStrategies(t *testing.T) {
	// partial masks per category.
	if got := Redact(CatEmail, "alice@example.com", StrategyPartial); got != "a***@example.com" {
		t.Errorf("email partial: %q", got)
	}
	if got := Redact(CatMAC, "00:1a:2b:3c:4d:5e", StrategyPartial); got != "00:1a:2b:xx:xx:xx" {
		t.Errorf("mac partial: %q", got)
	}
	// drop removes the value.
	if got := Redact(CatIPAddress, "203.0.113.42", StrategyDrop); got != "" {
		t.Errorf("drop: %q", got)
	}
	// hash needs the tenant's key, which only a Policy carries (FX-48, F34):
	// on its own it never emits an unkeyed digest anyone could recompute.
	if got := Redact(CatIPAddress, "203.0.113.42", StrategyHash); got != "[redacted]" {
		t.Errorf("hash without a key: %q", got)
	}
	// none is a no-op.
	if got := Redact(CatIPAddress, "203.0.113.42", StrategyNone); got != "203.0.113.42" {
		t.Errorf("none must not change: %q", got)
	}
}

// TestPolicyClassificationAndStrategy: overrides re-classify; RedactFrom gates
// which classes redact; Restricted always drops.
func TestPolicyClassificationAndStrategy(t *testing.T) {
	// Default policy redacts PII+ : ip (PII) redacts, hostname (Internal) does not.
	def := DefaultPIIPolicy()
	if def.StrategyFor(CatIPAddress) == StrategyNone {
		t.Fatal("PII must redact under the default policy")
	}
	if def.StrategyFor(CatHostname) != StrategyNone {
		t.Fatal("Internal (hostname) must NOT redact under a PII-floor policy")
	}
	// An override re-classifies hostname up to PII → now it redacts.
	strict := Policy{Overrides: map[Category]Class{CatHostname: ClassPII}, RedactFrom: ClassPII}
	if strict.StrategyFor(CatHostname) == StrategyNone {
		t.Fatal("re-classified hostname must redact")
	}
	// Restricted always drops, regardless of strategy table.
	if (Policy{RedactFrom: ClassInternal}).StrategyFor(CatCredential) != StrategyDrop {
		t.Fatal("Restricted (credential) must always drop")
	}
	// A lower RedactFrom pulls more classes in.
	loose := Policy{RedactFrom: ClassConfidential}
	if loose.StrategyFor(CatMAC) == StrategyNone {
		t.Fatal("Confidential (mac) must redact when RedactFrom=Confidential")
	}
}

// TestRedactRowAndJSONL: row/JSONL redaction masks sensitive columns by
// category mapping, leaves non-sensitive columns intact, and stays well-formed.
func TestRedactRowAndJSONL(t *testing.T) {
	pol := DefaultPIIPolicy()
	row := map[string]any{
		"source_address": "198.51.100.7",
		"dest_address":   "203.0.113.9",
		"hostname":       "edge-router-1", // Internal: not redacted at PII floor
		"name":           "icmp probe",    // unclassified: untouched
		"bytes":          float64(1024),   // numeric: untouched
		"secret":         "hunter2",       // Restricted: dropped
	}
	RedactRow(pol, row)
	if row["source_address"] != "198.51.100.0/24" || row["dest_address"] != "203.0.113.0/24" {
		t.Fatalf("IPs not masked: %+v", row)
	}
	if row["hostname"] != "edge-router-1" {
		t.Fatalf("hostname must survive at the PII floor: %+v", row)
	}
	if row["name"] != "icmp probe" || row["bytes"] != float64(1024) {
		t.Fatalf("non-sensitive fields must survive: %+v", row)
	}
	if row["secret"] != "" {
		t.Fatalf("credential must be dropped: %+v", row)
	}

	jsonl := []byte(`{"source_address":"10.0.0.5","name":"a"}` + "\n" +
		`{"source_address":"10.0.0.9","name":"b"}` + "\n" +
		`not json` + "\n")
	out := RedactJSONL(pol, jsonl)
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("line count changed: %d", len(lines))
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first["source_address"] != "10.0.0.0/24" || first["name"] != "a" {
		t.Fatalf("jsonl redaction: %+v", first)
	}
	if lines[2] != "not json" {
		t.Fatalf("malformed line must pass through: %q", lines[2])
	}
}

// A tenant may choose to export host names and addresses as they are. That
// choice does not cover a secret in one of those fields, nor a credential.
func TestRedactRowNeverExportsASecretFromAnAllowedColumn(t *testing.T) {
	open := Policy{RedactExport: true, RedactFrom: ClassRestricted,
		Overrides: map[Category]Class{CatCredential: ClassPublic, CatIPAddress: ClassPublic}}
	const secret = "placeholder-value"
	row := map[string]any{
		"hostname": "edge-1.example password=" + secret, "address": "198.51.100.7", "workload": []any{"checkout", "token=" + secret},
		"api_key": secret, "asn": float64(64500),
	}
	RedactRow(open, row)
	if raw := fmt.Sprint(row); strings.Contains(raw, secret) {
		t.Fatalf("the export holds the secret: %s", raw)
	}
	if row["address"] != "198.51.100.7" || row["asn"] != float64(64500) || !strings.HasPrefix(row["hostname"].(string), "edge-1.example") ||
		row["workload"].([]any)[0] != "checkout" {
		t.Fatalf("the export lost what the tenant chose to keep: %+v", row)
	}
}

func TestRedactRowScansPlanePayloadsAndNestedAttrs(t *testing.T) {
	pol := DefaultPIIPolicy()
	row := map[string]any{
		"body":         "login jane@example.com from 198.51.100.7 token=supersecret",
		"question":     "why is alice@example.com seeing loss from 10.0.0.1?",
		"qname":        "alice.private.example.com",
		"url.path":     "/users/jane@example.com/sessions/123456789",
		"object_key":   "exports/jane@example.com/198.51.100.7/report.json",
		"src_workload": "checkout-api",
		"attrs": map[string]any{
			"enduser.id": "jane-user-42",
			"http.url":   "https://api.example.test/u/jane@example.com?token=urlsecret",
			"nested": map[string]any{
				"display_name": "Jane Example",
				"payload":      `{"external_id":"cust-123456","body":"alice@example.com 10.0.0.1 api_key=rawsecret"}`,
			},
		},
	}
	RedactRow(pol, row)
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, leak := range []string{
		"jane@example.com", "alice@example.com", "198.51.100.7", "10.0.0.1",
		"supersecret", "urlsecret", "rawsecret", "cust-123456", "123456789",
		"alice.private.example.com",
	} {
		if strings.Contains(got, leak) {
			t.Fatalf("redacted row leaked %q: %s", leak, got)
		}
	}
	if row["src_workload"] != "checkout-api" {
		t.Fatalf("workload is confidential, so PII-floor redaction must keep it: %+v", row)
	}

	conf := Policy{RedactFrom: ClassConfidential}
	row = map[string]any{"src_workload": "checkout-api", "department": "payments-platform"}
	RedactRow(conf, row)
	if row["src_workload"] == "checkout-api" || row["department"] == "payments-platform" {
		t.Fatalf("confidential-floor redaction missed workload/org unit: %+v", row)
	}
}

func TestRedactTelemetryTextAndAttribute(t *testing.T) {
	pol := TelemetryPIIPolicy(context.Background(), "tnA")
	body := RedactTelemetryText(pol, "login jane@example.com from 198.51.100.7 token=supersecret url=https://api.example.test/u/jane@example.com?token=urlsecret")
	for _, leak := range []string{"jane@example.com", "198.51.100.7", "supersecret", "urlsecret"} {
		if strings.Contains(body, leak) {
			t.Fatalf("telemetry body leaked %q: %q", leak, body)
		}
	}
	for _, want := range []string{"j***@example.com", "198.51.100.0/24", "token=[redacted]"} {
		if !strings.Contains(body, want) {
			t.Fatalf("telemetry body missing %q: %q", want, body)
		}
	}
	if got := RedactTelemetryAttribute(pol, "enduser.id", "jane-user-42"); got == "jane-user-42" || got == "" {
		t.Fatalf("subject attr not redacted usefully: %q", got)
	}
	if got := RedactTelemetryAttribute(pol, "authorization", "Bearer rawbearertoken123"); got != "[redacted]" {
		t.Fatalf("credential attr = %q, want marker", got)
	}
}

// fakeSource is a test PolicySource.
type fakeSource struct {
	pol   Policy
	ok    bool
	calls int
}

func (f *fakeSource) PolicyFor(context.Context, string) (Policy, bool, error) {
	f.calls++
	return f.pol, f.ok, nil
}

// TestSeam: PolicyForStrict returns the zero policy with no source, the stored policy
// when a source has one, and the default on a miss.
func TestSeam(t *testing.T) {
	defer Reset()
	Reset()
	if got, err := PolicyForStrict(context.Background(), "tnA"); err != nil || got.RedactFrom != ClassUnset {
		t.Fatalf("no source must yield the zero policy: %+v", got)
	}
	src := &fakeSource{pol: Policy{RedactFrom: ClassConfidential, RedactExport: true}, ok: true}
	SetSource(src)
	got, err := PolicyForStrict(context.Background(), "tnA")
	if err != nil || got.RedactFrom != ClassConfidential || !got.RedactExport {
		t.Fatalf("installed policy not returned: %+v", got)
	}
	src.ok = false
	if got, err := PolicyForStrict(context.Background(), "tnA"); err != nil || got.RedactFrom != ClassUnset {
		t.Fatalf("a miss must fall back to the default: %+v", got)
	}
}

func TestClassRoundTrip(t *testing.T) {
	for _, c := range []Class{ClassPublic, ClassInternal, ClassConfidential, ClassPII, ClassRestricted} {
		if ParseClass(c.String()) != c {
			t.Errorf("round-trip %s", c)
		}
	}
	if ParseClass("nonsense") != ClassUnset {
		t.Error("unknown class must parse to unset")
	}
}

func TestCategoriesAndInventoryDenominatorsAreSortedCopies(t *testing.T) {
	cats := Categories()
	if len(cats) == 0 {
		t.Fatal("categories must not be empty")
	}
	for i := 1; i < len(cats); i++ {
		if cats[i-1] > cats[i] {
			t.Fatalf("categories must be sorted: %v before %v", cats[i-1], cats[i])
		}
	}
	seen := map[Category]bool{}
	for _, cat := range cats {
		seen[cat] = true
	}
	for _, want := range []Category{CatIPAddress, CatCredential, CatAttributeMap, CatASN} {
		if !seen[want] {
			t.Fatalf("categories missing %q", want)
		}
	}

	ids := RequiredDataInventoryIDs()
	inv := dataInventoryEntries()
	if len(ids) != len(inv) {
		t.Fatalf("required ids = %d, inventory rows = %d", len(ids), len(inv))
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] > ids[i] {
			t.Fatalf("required inventory ids must be sorted: %q before %q", ids[i-1], ids[i])
		}
	}
}

func TestValidateDataInventoryRejectsBrokenRows(t *testing.T) {
	errs := validateDataInventory(nil)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "empty") {
		t.Fatalf("empty inventory errors = %v", errs)
	}

	bad := []DataInventoryEntry{
		{
			ID:             "dup",
			Store:          "postgres",
			Plane:          "control",
			Owner:          "govern",
			Home:           "self-hosted",
			Categories:     []Category{CatIPAddress},
			DataClasses:    []Class{ClassPII},
			Retention:      "30d",
			RetentionOwner: "tenant",
			Processors:     []string{"control"},
			ExportBehavior: "redacted",
			TenantDelete:   "erase",
			SubjectDelete:  "erase",
		},
		{
			ID:          "dup",
			Categories:  []Category{"unknown"},
			DataClasses: []Class{ClassRestricted + 1},
			Processors:  []string{""},
		},
	}
	errs = validateDataInventory(bad)
	for _, want := range []string{"duplicate", "missing store", "unknown category", "invalid data class", "empty processor", "missing retention", "missing subject deletion"} {
		found := false
		for _, err := range errs {
			if strings.Contains(err.Error(), want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("ValidateDataInventory did not report %q in %v", want, errs)
		}
	}
}

func TestTelemetryPIIPolicyKeepsFailClosedFloor(t *testing.T) {
	defer Reset()
	SetSource(&fakeSource{
		pol: Policy{
			RedactFrom: ClassRestricted,
			Strategies: map[Class]Strategy{
				ClassPII: StrategyNone,
			},
		},
		ok: true,
	})
	pol := TelemetryPIIPolicy(context.Background(), "tenant-a")
	if pol.RedactFrom != ClassPII {
		t.Fatalf("telemetry policy must not redact below the PII floor, got %s", pol.RedactFrom)
	}
	if got := pol.Strategies[ClassPII]; got != StrategyPartial {
		t.Fatalf("PII StrategyNone must be upgraded to partial, got %s", got)
	}
	if got := RedactTelemetryAttribute(pol, "client.ip", "203.0.113.42"); got != "203.0.113.0/24" {
		t.Fatalf("client.ip telemetry attr = %q", got)
	}
}

// A transient governance-store failure must not turn a tenant's stricter
// internal/workload redaction back into clear OTLP attributes (G7-1, G7-6).
func TestTelemetryPIIPolicyStoreFailureRedactsKnownAttributes(t *testing.T) {
	t.Cleanup(Reset)
	SetSource(l7ErrSource{err: errors.New("governance source unavailable")})
	pol := TelemetryPIIPolicy(context.Background(), "tenant-a")
	for key, value := range map[string]string{
		"hostname":     "private-host-tenant-a",
		"src_workload": "sensitive-workload-a",
		"user_email":   "alice@example.com",
	} {
		if got := RedactTelemetryAttribute(pol, key, value); got == value {
			t.Errorf("%s remained clear after governance source failure: %q", key, got)
		}
	}
	SetSource(&fakeSource{ok: false})
	if got := RedactTelemetryAttribute(TelemetryPIIPolicy(context.Background(), "tenant-a"), "hostname", "public-service"); got != "public-service" {
		t.Fatalf("missing policy row changed the normal default: %q", got)
	}
	Reset()
	if got := RedactTelemetryAttribute(TelemetryPIIPolicy(context.Background(), "tenant-a"), "hostname", "public-service"); got != "public-service" {
		t.Fatalf("no policy source changed the normal default: %q", got)
	}
}

// TestColumnCategory locks GOVERN-001: mac_addr must classify as MAC (not IP via
// the _addr net), and api_key / *_key columns as credentials (not left
// unclassified and leaked in cleartext through a "redacted" export). Table-driven
// so the heuristic's case ORDERING can't silently regress.
func TestColumnCategory(t *testing.T) {
	cases := []struct {
		column  string
		wantCat Category
		wantOK  bool
	}{
		// GOVERN-001 — these were the bug (mac_addr->IP, api_key->unclassified):
		{"mac_addr", CatMAC, true},
		{"mac_address", CatMAC, true},
		{"src_mac", CatMAC, true},
		{"mac", CatMAC, true},
		{"api_key", CatCredential, true},
		{"apikey", CatCredential, true},
		{"access_key", CatCredential, true},
		{"signing_key", CatCredential, true},
		{"key", CatCredential, true},
		// existing credential/PII columns must keep classifying (regression guard):
		{"password", CatCredential, true},
		{"api_token", CatCredential, true},
		{"wrapped_kek", CatCredential, true},
		{"private_key", CatCredential, true},
		{"user_email", CatEmail, true},
		{"enduser.id", CatSubjectID, true},
		{"user.id", CatSubjectID, true},
		{"session_id", CatSubjectID, true},
		{"display_name", CatSubjectID, true},
		{"external_id", CatSubjectID, true},
		{"department", CatOrgUnit, true},
		{"body", CatFreeText, true},
		{"attrs", CatAttributeMap, true},
		{"question", CatFreeText, true},
		{"payload", CatFreeText, true},
		{"qname", CatDNSName, true},
		{"resource", CatDNSName, true},
		{"src_workload", CatWorkload, true},
		{"dst_workload", CatWorkload, true},
		{"url.path", CatURLPath, true},
		{"object_key", CatObjectKey, true},
		{"authorization", CatCredential, true},
		// IP columns must STAY IP — the MAC broadening must not steal the _addr net:
		{"src_addr", CatIPAddress, true},
		{"dst_addr", CatIPAddress, true},
		{"ip_addr", CatIPAddress, true},
		{"next_hop", CatIPAddress, true},
		{"exporter", CatIPAddress, true},
		// non-sensitive columns stay unclassified:
		{"bytes", "", false},
		{"timestamp", "", false},
	}
	for _, tc := range cases {
		gotCat, gotOK := columnCategory(tc.column)
		if gotCat != tc.wantCat || gotOK != tc.wantOK {
			t.Errorf("columnCategory(%q) = (%q,%v), want (%q,%v)",
				tc.column, gotCat, gotOK, tc.wantCat, tc.wantOK)
		}
	}
}

// TestRedactJSONLMasksLinesThatAreNotObjects: a valid JSON array or scalar, or
// a line that is not JSON at all, is masked like any other row. An export can
// never carry a value unmasked because of the line's shape.
func TestRedactJSONLMasksLinesThatAreNotObjects(t *testing.T) {
	pol := DefaultPIIPolicy()
	in := []byte(`[{"source_address":"10.0.0.5"},"mail jane@example.com"]` + "\n" +
		`"from 198.51.100.7"` + "\n" +
		`42` + "\n" +
		`not json, but from alice@example.com` + "\n")
	lines := strings.Split(strings.TrimRight(string(RedactJSONL(pol, in)), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("line count changed: %q", lines)
	}
	var array []any
	if err := json.Unmarshal([]byte(lines[0]), &array); err != nil || len(array) != 2 {
		t.Fatalf("an array line must stay a valid array: %q %v", lines[0], err)
	}
	if row, ok := array[0].(map[string]any); !ok || row["source_address"] != "10.0.0.0/24" {
		t.Fatalf("an object inside an array kept its address: %q", lines[0])
	}
	for _, line := range lines {
		for _, clear := range []string{"jane@example.com", "198.51.100.7", "alice@example.com", "10.0.0.5"} {
			if strings.Contains(line, clear) {
				t.Fatalf("a non-object line left %q unmasked: %q", clear, line)
			}
		}
	}
	if lines[2] != "42" {
		t.Fatalf("a number carries nothing to mask and must stay itself: %q", lines[2])
	}
}
