// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package govern

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// Keyed pseudonyms for the hash strategy (FX-48, F34).
//
// The hash strategy used to be a bare SHA-256 prefix: anyone could compute the
// token for a guessed value, so an IPv4 address (2^32 candidates) or a known
// email came straight back, and one value got the same token in every tenant.
// It is now HMAC-SHA256 under a random key that belongs to one tenant,
// generated when its policy first selects hash and sealed through
// internal/tenantcrypto like every other tenant secret. The key never leaves
// the control plane, so a token reveals only that two masked values were equal
// in that tenant's export. When the tenant's row goes, or its BYOK key is
// destroyed, nobody can link a token to a value again.

const (
	pseudonymKeyBytes = 32
	pseudonymPrefix   = "hmac:"
	// 32 hex digits are 128 bits: collisions are out of reach for any one
	// tenant's export.
	pseudonymHexDigits = 32
)

// PseudonymKeyAAD binds a sealed pseudonym key to its column, so a value
// sealed for another column of the same tenant cannot be swapped in. The
// envelope rewrap re-seals the key under the same binding.
var PseudonymKeyAAD = []byte("tenant_governance.pseudonym_key")

// pseudonymContext separates this use of the key from any other.
var pseudonymContext = []byte("probectl/govern/pseudonym/v1\x00")

// UsesHash reports whether the policy masks any class with the hash strategy.
func (p Policy) UsesHash() bool {
	for _, strategy := range p.Strategies {
		if strategy == StrategyHash {
			return true
		}
	}
	return false
}

// maskValue masks one classified value: the keyed pseudonym for the hash
// strategy, Redact for every other.
func (p Policy) maskValue(cat Category, value string, strategy Strategy) string {
	if strategy == StrategyHash {
		return p.pseudonym(cat, value)
	}
	return Redact(cat, value, strategy)
}

// pseudonym returns the keyed token for one value, as "hmac:" and 32 hex
// digits. Without the tenant's key it writes [redacted].
func (p Policy) pseudonym(cat Category, value string) string {
	if value == "" {
		return value
	}
	if len(p.pseudonymKey) != pseudonymKeyBytes {
		return telemetryRedacted
	}
	message := append(append([]byte{}, pseudonymContext...), pseudonymInput(cat, value)...)
	mac := crypto.Sign(p.pseudonymKey, message)
	return pseudonymPrefix + hex.EncodeToString(mac)[:pseudonymHexDigits]
}

// pseudonymInput writes a value in one canonical form, so the same address or
// mailbox gets one token however it was spelled.
func pseudonymInput(cat Category, value string) []byte {
	value = strings.TrimSpace(value)
	switch cat {
	case CatIPAddress:
		if addr, err := netip.ParseAddr(value); err == nil {
			return []byte(addr.Unmap().String())
		}
	case CatMAC:
		if hw, err := net.ParseMAC(value); err == nil {
			return []byte(hw.String())
		}
	case CatEmail:
		return []byte(strings.ToLower(value))
	}
	return []byte(value)
}

// ParseStrategies validates the per-class strategies an API body sets.
// public, internal, confidential and pii take partial, hash or drop;
// restricted is always dropped, and none is refused (to leave a class
// unmasked, raise redact_from above it). An empty map keeps the defaults.
func ParseStrategies(in map[string]string) (map[Class]Strategy, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[Class]Strategy, len(in))
	for rawClass, rawStrategy := range in {
		class := ParseClass(rawClass)
		if class == ClassUnset || class == ClassRestricted {
			return nil, fmt.Errorf("strategies: %q is not a class that takes a strategy (public, internal, confidential or pii; restricted is always dropped)", rawClass)
		}
		strategy := Strategy(strings.ToLower(strings.TrimSpace(rawStrategy)))
		switch strategy {
		case StrategyPartial, StrategyHash, StrategyDrop:
		default:
			return nil, fmt.Errorf("strategies: %q for %s must be partial, hash or drop", rawStrategy, class)
		}
		out[class] = strategy
	}
	return out, nil
}

// StrategyStrings renders the stored strategies for an API view or an audit
// record, class name to strategy.
func (p Policy) StrategyStrings() map[string]string {
	out := make(map[string]string, len(p.Strategies))
	for class, strategy := range p.Strategies {
		out[class.String()] = string(strategy)
	}
	return out
}

// strategiesJSON is the stored form of the strategies, with sorted keys.
func strategiesJSON(p Policy) (string, error) {
	keys := make([]string, 0, len(p.Strategies))
	values := p.StrategyStrings()
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	ordered := make(map[string]string, len(keys))
	for _, key := range keys {
		ordered[key] = values[key]
	}
	raw, err := json.Marshal(ordered)
	return string(raw), err
}

// scanStrategies reads the stored strategies leniently: an unknown class or
// strategy is skipped (the class then gets the default), never trusted.
func scanStrategies(raw []byte) map[Class]Strategy {
	if len(raw) == 0 {
		return nil
	}
	stored := map[string]string{}
	if err := json.Unmarshal(raw, &stored); err != nil || len(stored) == 0 {
		return nil
	}
	out := map[Class]Strategy{}
	for rawClass, rawStrategy := range stored {
		if parsed, err := ParseStrategies(map[string]string{rawClass: rawStrategy}); err == nil {
			for class, strategy := range parsed {
				out[class] = strategy
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// newSealedPseudonymKey makes a tenant's random pseudonym key and seals it
// through tenantcrypto. The key is stored as base64 text so the keyless dev
// passthrough still writes valid text.
func newSealedPseudonymKey(ctx context.Context, tenantID string) (string, error) {
	key, err := crypto.Random(pseudonymKeyBytes)
	if err != nil {
		return "", err
	}
	return tenantcrypto.Seal(ctx, tenantID, []byte(base64.StdEncoding.EncodeToString(key)), PseudonymKeyAAD)
}

// OpenPseudonymKey opens a stored pseudonym key. ok is false for no key; an
// error means the stored value could not be opened.
func OpenPseudonymKey(ctx context.Context, tenantID, sealed string) ([]byte, bool, error) {
	if sealed == "" {
		return nil, false, nil
	}
	text, err := tenantcrypto.Open(ctx, tenantID, sealed, PseudonymKeyAAD)
	if err != nil {
		return nil, false, err
	}
	key, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(key) != pseudonymKeyBytes {
		return nil, false, errors.New("govern: the stored pseudonym key is not a 32-byte key")
	}
	return key, true, nil
}

// AttachPseudonymKeyTx loads the tenant's pseudonym key through q when the
// policy uses the hash strategy, and returns the policy carrying it. q must
// already be scoped to tenantID. A key that is missing or cannot be opened
// (a tenant key destroyed at offboarding, say) attaches nothing, so hashed
// values become [redacted]: masking only ever gets stricter. A query error is
// returned, and the caller fails closed as for any policy-read error.
func AttachPseudonymKeyTx(ctx context.Context, q tenancy.Querier, tenantID string, pol Policy) (Policy, error) {
	if !pol.UsesHash() {
		return pol, nil
	}
	var sealed string
	err := q.QueryRow(ctx, `SELECT pseudonym_key FROM tenant_governance WHERE tenant_id = $1`, tenantID).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return pol, nil
	}
	if err != nil {
		return pol, err
	}
	key, ok, err := OpenPseudonymKey(ctx, tenantID, sealed)
	if err != nil {
		slog.WarnContext(ctx, "govern: the tenant's pseudonym key cannot be opened; hashed values are written as [redacted]",
			"tenant_id", tenantID, "error", err)
		return pol, nil
	}
	if ok {
		pol.pseudonymKey = key
	}
	return pol, nil
}
