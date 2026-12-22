// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package govern

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/ctlplne/probectl/internal/redactpat"
)

// Strategy is how a classified value is masked.
type Strategy string

const (
	// StrategyNone leaves the value as-is (not redacted).
	StrategyNone Strategy = "none"
	// StrategyPartial keeps a useful, non-identifying prefix (IP → network,
	// email → first char + domain, MAC → OUI) — the default.
	StrategyPartial Strategy = "partial"
	// StrategyHash replaces the value with a keyed pseudonym: HMAC-SHA256
	// under the tenant's own key (FX-48, F34). The same value in one tenant
	// always gets the same token, so rows stay correlatable; another tenant's
	// token for it is unrelated, and without the key nobody can test a guess.
	// With no key available the value is written as [redacted].
	StrategyHash Strategy = "hash"
	// StrategyDrop removes the value entirely.
	StrategyDrop Strategy = "drop"
)

const telemetryRedacted = "[redacted]"

var (
	telemetryKeyNormalizer = strings.NewReplacer(".", "_", "-", "_")

	// Shapes come from internal/redactpat, which is the ONE definition of what
	// a secret/identifier LOOKS LIKE, shared with the AI egress path
	// (S-e5e1b903). This package still owns the STRATEGY: none/partial/hash/
	// drop per category, prefix preserved so an operator reading a support
	// bundle can still tell an Authorization header from an api_key.
	telemetryCredentialKVRE = redactpat.CredentialKV
	telemetryEmailRE        = redactpat.Email
	telemetryMACRE          = redactpat.MAC
	telemetryURLRE          = redactpat.URL
	// AI-03: SSNs and payment card numbers are PII that must never appear
	// verbatim in a persisted/exported support bundle, regardless of tenant
	// policy — the same always-mask floor the credential shapes get.
	telemetrySSNRE    = redactpat.SSN
	telemetryPathIDRE = regexp.MustCompile(`(?i)^(?:[0-9a-f]{16,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9]{6,})$`)
)

// Redact masks one value of a category under a strategy. It is idempotent for
// already-masked inputs where it can tell, and never panics on malformed input
// (it falls back to a generic mask). The hash strategy needs the tenant's key,
// which only a Policy carries, so here it writes [redacted]; masking through a
// Policy (RedactRow, RedactJSONL, RedactTelemetryText) gives the keyed
// pseudonym.
func Redact(cat Category, value string, strategy Strategy) string {
	if strategy == StrategyNone || value == "" {
		return value
	}
	if strategy == StrategyDrop {
		return ""
	}
	if strategy == StrategyHash {
		return telemetryRedacted
	}
	// StrategyPartial: category-aware masking.
	switch cat {
	case CatIPAddress:
		return redactIP(value)
	case CatEmail:
		return redactEmail(value)
	case CatMAC:
		return redactMAC(value)
	case CatFreeText, CatAttributeMap:
		return RedactTelemetryText(DefaultPIIPolicy(), value)
	case CatURLPath, CatObjectKey:
		return redactPathLike(DefaultPIIPolicy(), value)
	default:
		return redactGeneric(value)
	}
}

// redactIP truncates an IP to its network: IPv4 → /24 (last octet zeroed),
// IPv6 → /48. The network prefix keeps coarse locality for analytics while
// dropping the host identity (IPs-as-PII).
func redactIP(value string) string {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return redactGeneric(value)
	}
	if v4 := ip.To4(); v4 != nil {
		masked := v4.Mask(net.CIDRMask(24, 32))
		return masked.String() + "/24"
	}
	masked := ip.Mask(net.CIDRMask(48, 128))
	return masked.String() + "/48"
}

// redactEmail keeps the first character of the local part + the domain.
func redactEmail(value string) string {
	at := strings.LastIndexByte(value, '@')
	if at <= 0 {
		return redactGeneric(value)
	}
	local, domain := value[:at], value[at+1:]
	first := local[:1]
	return first + "***@" + domain
}

// redactMAC keeps the OUI (first 3 octets, the vendor) and masks the device.
func redactMAC(value string) string {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return redactGeneric(value)
	}
	return strings.Join(parts[:3], ":") + ":xx:xx:xx"
}

// redactGeneric keeps the first two characters and masks the rest — enough to
// disambiguate in a UI without revealing the value.
func redactGeneric(value string) string {
	if len(value) <= 2 {
		return "**"
	}
	return value[:2] + strings.Repeat("*", min(len(value)-2, 6))
}

// TelemetryPIIPolicy resolves the tenant policy used for untrusted telemetry
// ingest. It honors tenant strategies/stricter classification, but never falls
// below the built-in PII floor: OTLP logs/traces are receipts for correlation,
// not a raw personal-data warehouse.
func TelemetryPIIPolicy(ctx context.Context, tenantID string) Policy {
	pol, err := PolicyForStrict(ctx, tenantID)
	if err != nil {
		// The tenant may have required stronger masking than the built-in PII
		// floor. A source outage cannot silently expose internal/workload
		// attributes in OTLP persistence or export (G7-1, G7-6).
		return Policy{RedactFrom: ClassPublic, Strategies: map[Class]Strategy{
			ClassPublic:       StrategyDrop,
			ClassInternal:     StrategyDrop,
			ClassConfidential: StrategyDrop,
			ClassPII:          StrategyDrop,
		}}
	}
	if pol.RedactFrom == ClassUnset || pol.RedactFrom > ClassPII {
		pol.RedactFrom = ClassPII
	}
	if pol.Strategies != nil && pol.Strategies[ClassPII] == StrategyNone {
		cp := make(map[Class]Strategy, len(pol.Strategies))
		for cls, strategy := range pol.Strategies {
			cp[cls] = strategy
		}
		cp[ClassPII] = StrategyPartial
		pol.Strategies = cp
	}
	return pol
}

// RedactTelemetryText masks common PII/secret shapes in unstructured telemetry
// text, such as log bodies and span names. It is intentionally pattern-based:
// the receiver treats inbound OTLP as untrusted and redacts before persistence.
// RedactSecretsOnlyText scrubs the always-mask shapes — API keys, bearer and
// other credential patterns, DSN/URL passwords, PANs and SSNs — but LEAVES
// identities (emails, IPs, MACs, hostnames) intact. It is for a TRUSTED sink
// that must stay attributable yet never export a secret: the operator's own
// SIEM audit copy in clear-identity mode (AUD-06). The SOC needs the real actor
// to attribute an action; a secret or a PAN/SSN must never be exported in clear
// regardless of identity mode.
func RedactSecretsOnlyText(value string) string {
	if value == "" {
		return value
	}
	out := redactpat.MaskSecrets(value, func(redactpat.SecretShape, string) string {
		return telemetryRedacted
	})
	out = redactpat.MaskURLCredentials(out, func(string) string { return telemetryRedacted })
	out = redactpat.MaskPAN(out, func(string) string { return telemetryRedacted })
	out = telemetrySSNRE.ReplaceAllString(out, telemetryRedacted)
	return out
}

func RedactTelemetryText(pol Policy, value string) string {
	if value == "" {
		return value
	}
	// Always-masked shapes (secrets, DSN/URL passwords, PAN, SSN) come first and
	// are policy-independent (the fail-closed secret floor, AI-03).
	out := RedactSecretsOnlyText(value)
	out = telemetryURLRE.ReplaceAllStringFunc(out, func(raw string) string {
		return redactTelemetryURL(pol, raw)
	})
	out = telemetryEmailRE.ReplaceAllStringFunc(out, func(match string) string {
		return redactTelemetryInline(pol, CatEmail, match)
	})
	out = telemetryMACRE.ReplaceAllStringFunc(out, func(match string) string {
		return redactTelemetryInline(pol, CatMAC, match)
	})
	out = redactpat.MaskIPv4(out, func(match string) string {
		return redactTelemetryInline(pol, CatIPAddress, match)
	})
	out = redactpat.MaskIPv6(out, func(match string) string {
		return redactTelemetryInline(pol, CatIPAddress, match)
	})
	return out
}

// RedactTelemetryAttribute masks an OTLP resource/span/log attribute value
// using its key first, then scans the result as free text. Key-based redaction
// catches values like enduser.id that are identifying even when the value has no
// obvious pattern.
func RedactTelemetryAttribute(pol Policy, key, value string) string {
	if value == "" {
		return value
	}
	if cat, ok := CategoryForKey(key); ok {
		if redacted := redactTelemetryInline(pol, cat, value); redacted != value {
			return redacted
		}
	}
	return RedactTelemetryText(pol, value)
}

// CategoryForKey classifies storage columns and telemetry attribute keys. It is
// conservative: known identity, address, and credential names are sensitive by
// default, while unrecognized keys are left to free-text scanning.
func CategoryForKey(key string) (Category, bool) {
	return columnCategory(key)
}

func redactTelemetryInline(pol Policy, cat Category, value string) string {
	strategy := telemetryStrategyFor(pol, cat)
	if strategy == StrategyNone {
		return value
	}
	if strategy == StrategyDrop {
		return telemetryRedacted
	}
	return pol.maskValue(cat, value, strategy)
}

func telemetryStrategyFor(pol Policy, cat Category) Strategy {
	if strategy := pol.StrategyFor(cat); strategy != StrategyNone {
		return strategy
	}
	// Built-in PII/restricted categories stay redacted even if a tenant override
	// accidentally weakens the category. That is the fail-closed ingest floor.
	if cls, ok := defaultClass[cat]; ok && cls >= ClassPII {
		if cls == ClassRestricted {
			return StrategyDrop
		}
		return StrategyPartial
	}
	return StrategyNone
}

func redactTelemetryURL(pol Policy, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	if host := u.Hostname(); host != "" {
		if ip := net.ParseIP(host); ip != nil {
			// A CIDR string is not a legal URL host, so use an explicit marker in
			// URLs. Standalone IP attributes/text retain /24 or /48 precision.
			if port := u.Port(); port != "" {
				u.Host = "redacted-ip.invalid:" + port
			} else {
				u.Host = "redacted-ip.invalid"
			}
		}
	}
	if u.Path != "" {
		parts := strings.Split(u.Path, "/")
		for i, part := range parts {
			if part == "" {
				continue
			}
			switch {
			case telemetryPathIDRE.MatchString(part):
				parts[i] = telemetryRedacted
			case telemetryEmailRE.MatchString(part):
				parts[i] = telemetryEmailRE.ReplaceAllStringFunc(part, func(match string) string {
					return redactTelemetryInline(pol, CatEmail, match)
				})
			case net.ParseIP(part) != nil || telemetryMACRE.MatchString(part):
				parts[i] = telemetryRedacted
			default:
				parts[i] = telemetryCredentialKVRE.ReplaceAllString(part, "${1}"+telemetryRedacted)
			}
		}
		u.Path = strings.Join(parts, "/")
	}
	return u.String()
}

func redactPathLike(pol Policy, value string) string {
	if value == "" {
		return value
	}
	parts := strings.Split(value, "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		switch {
		case telemetryPathIDRE.MatchString(part):
			parts[i] = telemetryRedacted
		case telemetryEmailRE.MatchString(part):
			parts[i] = telemetryEmailRE.ReplaceAllStringFunc(part, func(match string) string {
				return redactTelemetryInline(pol, CatEmail, match)
			})
		case net.ParseIP(part) != nil || telemetryMACRE.MatchString(part):
			parts[i] = telemetryRedacted
		default:
			parts[i] = telemetryCredentialKVRE.ReplaceAllString(part, "${1}"+telemetryRedacted)
			parts[i] = RedactTelemetryText(pol, parts[i])
		}
	}
	return strings.Join(parts, "/")
}

// columnCategory maps a Postgres column name to a category, so the redacted
// export knows which values are sensitive. The mapping is heuristic by design
// (substring match on well-known network field names) and documented as such;
// per-tenant overrides re-classify the resulting CATEGORY, not the column.
// Returns ("", false) for columns with no sensitive category.
func columnCategory(column string) (Category, bool) {
	c := telemetryKeyNormalizer.Replace(strings.ToLower(column))
	switch {
	case c == "object_key" || c == "object_path" || c == "object_name" ||
		strings.Contains(c, "object_key") || strings.HasSuffix(c, "_object_path"):
		return CatObjectKey, true
	case c == "secret" || c == "wrapped_kek" || c == "byok_ref" ||
		strings.Contains(c, "password") || strings.Contains(c, "token") ||
		strings.HasSuffix(c, "_secret") || strings.Contains(c, "private_key") ||
		// GOVERN-001: API/secret-key columns were unclassified and leaked in
		// cleartext through "redacted" exports. Treat key columns as credentials
		// by default (fail closed); a tenant may re-classify via Policy.Overrides.
		strings.Contains(c, "api_key") || strings.Contains(c, "apikey") ||
		strings.HasSuffix(c, "_key") || c == "key" || c == "authorization" ||
		strings.HasSuffix(c, "_authorization"):
		return CatCredential, true
	case c == "email" || strings.HasSuffix(c, "_email"):
		return CatEmail, true
	case c == "user_id" || c == "enduser_id" || c == "username" ||
		c == "user_name" || c == "account_id" || c == "session_id" ||
		c == "sid" || c == "display_name" || c == "external_id" ||
		strings.HasSuffix(c, "_user_name") || strings.HasSuffix(c, "_display_name") ||
		strings.HasSuffix(c, "_external_id") || strings.HasSuffix(c, "_user_id") ||
		strings.HasSuffix(c, "_account_id") || strings.HasSuffix(c, "_session_id"):
		return CatSubjectID, true
	case c == "department" || c == "team" || c == "org_unit" || c == "organization" ||
		strings.HasSuffix(c, "_department") || strings.HasSuffix(c, "_team"):
		return CatOrgUnit, true
	case c == "body" || c == "message" || c == "question" || c == "answer" ||
		c == "root_cause" || c == "payload" || strings.HasSuffix(c, "_body") ||
		strings.HasSuffix(c, "_message") || strings.HasSuffix(c, "_payload"):
		return CatFreeText, true
	case c == "attrs" || c == "attributes" || c == "resource_attributes" ||
		c == "span_attributes" || c == "log_attributes" || strings.HasSuffix(c, "_attrs") ||
		strings.HasSuffix(c, "_attributes"):
		return CatAttributeMap, true
	case c == "qname" || c == "dns_name" || c == "dns_question_name" || c == "resource" ||
		strings.HasSuffix(c, "_qname") || strings.HasSuffix(c, "_dns_name"):
		return CatDNSName, true
	case c == "url_path" || c == "url_pathname" || c == "http_target" ||
		c == "http_route" || c == "path" || strings.HasSuffix(c, "_url_path"):
		return CatURLPath, true
	case c == "src_workload" || c == "dst_workload" || c == "workload" ||
		c == "workload_name" || c == "service_name" || strings.HasSuffix(c, "_workload"):
		return CatWorkload, true
	// GOVERN-001: MAC columns (mac_addr, mac_address, *_mac) must be caught here,
	// BEFORE the IP "_addr" net below — otherwise "mac_addr" ends with "_addr"
	// and is misclassified as an IP (wrong category + wrong redaction strategy).
	case strings.Contains(c, "mac_addr") || c == "mac" || strings.HasSuffix(c, "_mac"):
		return CatMAC, true
	case strings.Contains(c, "user_agent"):
		return CatUserAgent, true
	case c == "asn" || strings.HasSuffix(c, "_asn"):
		return CatASN, true
	case c == "city" || c == "region" || c == "country" || c == "latitude" || c == "longitude" || strings.Contains(c, "geo"):
		return CatGeo, true
	case c == "hostname" || strings.HasSuffix(c, "_hostname") || c == "host":
		return CatHostname, true
	// IP addresses: the broadest net — *address, *_addr, *_ip, source/dest,
	// exporter, next_hop, target (probe targets are frequently IPs).
	case strings.Contains(c, "address") || strings.HasSuffix(c, "_addr") ||
		strings.HasSuffix(c, "_ip") || c == "ip" || c == "exporter" ||
		c == "next_hop" || c == "target":
		return CatIPAddress, true
	default:
		return "", false
	}
}

// RedactRow masks the sensitive columns of a decoded row in place under the
// policy. Only string values are masked (numbers/bools are not categorized);
// a column classified below the policy's RedactFrom is left untouched.
func RedactRow(pol Policy, row map[string]any) {
	for col, v := range row {
		row[col] = redactExportValue(pol, col, v)
	}
}

func redactExportValue(pol Policy, key string, v any) any {
	// Retained-flow erasure indexes duplicate heterogeneous identity columns.
	// A redacted export must not retain an unclassified second copy of them.
	if strings.EqualFold(key, "subject_keys") {
		return nil
	}

	if cat, ok := columnCategory(key); ok {
		strategy := pol.StrategyFor(cat)
		if defaultClass[cat] == ClassRestricted {
			strategy = StrategyDrop // no policy exports a credential
		}
		if strategy == StrategyNone {
			return maskSecretShapes(v)
		}
		return redactCategoryValue(pol, cat, strategy, v)
	}
	return redactUnclassifiedValue(pol, v)
}

// maskSecretShapes returns v as the policy leaves it, except that a secret
// somebody put in the wrong field (a token in a host name) is still masked.
func maskSecretShapes(v any) any {
	switch x := v.(type) {
	case string:
		return RedactSecretsOnlyText(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for key, value := range x {
			out[key] = maskSecretShapes(value)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, value := range x {
			out[i] = maskSecretShapes(value)
		}
		return out
	default:
		return v
	}
}

func redactCategoryValue(pol Policy, cat Category, strategy Strategy, v any) any {
	if strategy == StrategyDrop {
		if _, ok := v.(string); ok {
			return ""
		}
		return nil
	}
	switch x := v.(type) {
	case string:
		switch cat {
		case CatFreeText, CatAttributeMap:
			return redactStructuredText(pol, x)
		case CatURLPath, CatObjectKey:
			return redactPathLike(pol, x)
		default:
			return pol.maskValue(cat, x, strategy)
		}
	case map[string]any:
		return redactMapCopy(pol, x)
	case []any:
		out := make([]any, len(x))
		for i, v := range x {
			out[i] = redactCategoryValue(pol, cat, strategy, v)
		}
		return out
	default:
		return v
	}
}

func redactUnclassifiedValue(pol Policy, v any) any {
	switch x := v.(type) {
	case string:
		return RedactTelemetryText(pol, x)
	case map[string]any:
		return redactMapCopy(pol, x)
	case []any:
		out := make([]any, len(x))
		for i, v := range x {
			out[i] = redactUnclassifiedValue(pol, v)
		}
		return out
	default:
		return v
	}
}

func redactStructuredText(pol Policy, value string) string {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var decoded any
		if err := json.Unmarshal([]byte(value), &decoded); err == nil {
			redacted := redactUnclassifiedValue(pol, decoded)
			if out, err := json.Marshal(redacted); err == nil {
				return string(out)
			}
		}
	}
	return RedactTelemetryText(pol, value)
}

// redactNonObjectLine masks an export line that is not a JSON object. A JSON
// array or scalar is masked value by value and stays valid JSON; anything else
// is scanned as free text.
func redactNonObjectLine(pol Policy, line string) string {
	var value any
	if json.Unmarshal([]byte(line), &value) == nil {
		if out, err := json.Marshal(redactUnclassifiedValue(pol, value)); err == nil {
			return string(out)
		}
	}
	return RedactTelemetryText(pol, line)
}

func redactMapCopy(pol Policy, in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = redactExportValue(pol, k, v)
	}
	return out
}

// RedactJSONL redacts a buffer of newline-delimited JSON objects (one row per
// line) under the policy, returning the redacted buffer. A line that is not a
// JSON object is masked too (redactNonObjectLine): no value leaves unmasked
// because of its shape.
func RedactJSONL(pol Policy, in []byte) []byte {
	if len(in) == 0 {
		return in
	}
	lines := strings.Split(strings.TrimRight(string(in), "\n"), "\n")
	var b strings.Builder
	b.Grow(len(in))
	for _, line := range lines {
		if line == "" {
			b.WriteByte('\n')
			continue
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			b.WriteString(redactNonObjectLine(pol, line))
			b.WriteByte('\n')
			continue
		}
		RedactRow(pol, row)
		out, err := json.Marshal(row)
		if err != nil {
			b.WriteString(RedactTelemetryText(pol, line))
		} else {
			b.Write(out)
		}
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
