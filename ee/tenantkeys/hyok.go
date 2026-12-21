// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package tenantkeys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// Hold your own key (FX-48, F34).
//
// A hyok key version names a key inside the CUSTOMER's KMS (a Vault-
// compatible transit key, OpenBao or HashiCorp Vault) and the secret
// reference of a token allowed to encrypt and decrypt with it. That key never
// leaves the KMS: every sealed value gets a fresh 256-bit data key, the value
// is encrypted with it here, and the KMS wraps the data key. Every read asks
// the KMS to unwrap it again, and nothing unwrapped is cached, so disabling
// the key or revoking the token stops reads at once. The KMS endpoint is
// tenant input: it must sit inside the deployment's approved CIDRs, and the
// pinned client never follows redirects or proxies.

// HYOKClient wraps and unwraps data keys with a customer-held key.
type HYOKClient interface {
	Wrap(ctx context.Context, keyURL, tokenRef string, dek []byte) (string, error)
	Unwrap(ctx context.Context, keyURL, tokenRef, wrapped string) ([]byte, error)
}

// ErrHYOKUnavailable hides the KMS's answer, origin and token from callers.
var ErrHYOKUnavailable = errors.New("tenantkeys: the customer KMS did not complete the request")

const (
	hyokMaxResponse = 64 << 10
	hyokMaxWrapped  = 4096
)

// transitKeyPath is /v1/<mount>/keys/<name>; a mount may be nested.
var transitKeyPath = regexp.MustCompile(`^/v1/([a-z0-9][a-z0-9_-]*(?:/[a-z0-9][a-z0-9_-]*)*)/keys/([A-Za-z0-9][A-Za-z0-9._-]{0,127})$`)

// TransitKMS calls a Vault-compatible transit API.
type TransitKMS struct {
	approved []netip.Prefix
	caFile   string
	timeout  time.Duration
	resolve  RefResolver
}

// NewTransitKMS builds the hyok client. approved names the CIDRs a customer
// KMS may resolve to; with none, hyok is off (fail closed).
func NewTransitKMS(approved []netip.Prefix, caFile string, timeout time.Duration, resolve RefResolver) (*TransitKMS, error) {
	if len(approved) == 0 || resolve == nil || timeout <= 0 {
		return nil, errors.New("tenantkeys: hyok needs approved KMS CIDRs, a secret resolver and a timeout")
	}
	return &TransitKMS{approved: approved, caFile: caFile, timeout: timeout, resolve: resolve}, nil
}

// parseTransitKeyURL accepts https://host[:port]/v1/<mount>/keys/<name> and
// returns the origin and the encrypt and decrypt endpoints.
func parseTransitKeyURL(raw string) (origin, encrypt, decrypt string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.Opaque != "" || len(raw) > 512 {
		return "", "", "", errors.New("tenantkeys: kms key url must be https://host/v1/<mount>/keys/<name>")
	}
	m := transitKeyPath.FindStringSubmatch(u.EscapedPath())
	if m == nil {
		return "", "", "", errors.New("tenantkeys: kms key url must be https://host/v1/<mount>/keys/<name>")
	}
	origin = "https://" + u.Host
	return origin, origin + "/v1/" + m[1] + "/encrypt/" + m[2], origin + "/v1/" + m[1] + "/decrypt/" + m[2], nil
}

// Wrap asks the KMS to encrypt dek; it returns the KMS ciphertext.
func (t *TransitKMS) Wrap(ctx context.Context, keyURL, tokenRef string, dek []byte) (string, error) {
	origin, encrypt, _, err := parseTransitKeyURL(keyURL)
	if err != nil {
		return "", err
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := t.call(ctx, origin, encrypt, tokenRef,
		map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dek)}, &out); err != nil {
		return "", err
	}
	if out.Data.Ciphertext == "" || len(out.Data.Ciphertext) > hyokMaxWrapped ||
		strings.ContainsAny(out.Data.Ciphertext, " \r\n") {
		return "", ErrHYOKUnavailable
	}
	return out.Data.Ciphertext, nil
}

// Unwrap asks the KMS to decrypt a wrapped data key.
func (t *TransitKMS) Unwrap(ctx context.Context, keyURL, tokenRef, wrapped string) ([]byte, error) {
	origin, _, decrypt, err := parseTransitKeyURL(keyURL)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := t.call(ctx, origin, decrypt, tokenRef, map[string]string{"ciphertext": wrapped}, &out); err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.Data.Plaintext)
	if err != nil || len(dek) != 32 {
		crypto.Zeroize(dek)
		return nil, ErrHYOKUnavailable
	}
	return dek, nil
}

// call POSTs one JSON body with the resolved token as X-Vault-Token. The
// token is resolved for this request only and wiped after it.
func (t *TransitKMS) call(ctx context.Context, origin, endpoint, tokenRef string, body any, out any) error {
	client, err := crypto.PinnedHTTPSClient(origin, t.approved, t.caFile, t.timeout)
	if err != nil {
		return ErrHYOKUnavailable
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	token, cleanup, err := t.resolve(ctx, tokenRef)
	if err != nil {
		return ErrHYOKUnavailable
	}
	if cleanup != nil {
		defer cleanup()
	}
	trimmed := bytes.TrimSpace(token)
	if len(trimmed) == 0 || len(trimmed) > 4096 || bytes.ContainsAny(trimmed, " \r\n\t") {
		return ErrHYOKUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return ErrHYOKUnavailable
	}
	request.Header.Set("X-Vault-Token", string(trimmed))
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	request.Header.Del("X-Vault-Token")
	if err != nil {
		return ErrHYOKUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ErrHYOKUnavailable
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, hyokMaxResponse)).Decode(out); err != nil {
		return ErrHYOKUnavailable
	}
	return nil
}

// hyokPayload frames the KMS-wrapped data key and the value's ciphertext.
func hyokPayload(wrapped string, ct []byte) ([]byte, error) {
	if len(wrapped) == 0 || len(wrapped) > hyokMaxWrapped {
		return nil, fmt.Errorf("%w: wrapped data key length", ErrKeyUnavailable)
	}
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(wrapped)+len(ct)), uint16(len(wrapped)))
	out = append(out, wrapped...)
	return append(out, ct...), nil
}

func splitHYOKPayload(payload []byte) (string, []byte, error) {
	if len(payload) < 2 {
		return "", nil, errors.New("tenantkeys: malformed hyok value")
	}
	n := int(binary.BigEndian.Uint16(payload))
	if n == 0 || n > hyokMaxWrapped || len(payload) < 2+n+1 {
		return "", nil, errors.New("tenantkeys: malformed hyok value")
	}
	return string(payload[2 : 2+n]), payload[2+n:], nil
}
