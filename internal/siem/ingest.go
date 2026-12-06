// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package siem

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/ingesthealth"
)

const (
	SourceSyslog                   = "syslog"
	DefaultMaxSyslogLineBytes      = 64 * 1024
	defaultMaxSyslogRowsTenant     = 1000
	defaultSyslogRateLimitWindow   = time.Minute
	defaultSyslogReadBufferInitial = 4096
	signedSyslogMaxSkew            = 5 * time.Minute
	syslogSignatureV2Prefix        = "v2="
	// v2= + canonical Unix seconds + two separators + 32 nonce hex + 64 MAC
	// hex + the separating space. Leave a small reserve for future framing.
	signedSyslogFrameOverhead = 128
	maxSyslogConnections      = 128
	syslogHandshakeTimeout    = 10 * time.Second
	syslogReadTimeout         = 5 * time.Minute
)

var (
	ErrSyslogUnauthenticated = errors.New("siem syslog ingest: unauthenticated source")
	ErrSyslogRateLimited     = errors.New("siem syslog ingest: rate limited")
	ErrSyslogParse           = errors.New("siem syslog ingest: parse")
	ErrSyslogPersistence     = errors.New("siem syslog ingest: persistence")
	ErrSyslogReplay          = errors.New("siem syslog ingest: signed frame replay")
	syslogFaultBindingName   = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
)

// SyslogSource is one authenticated sender allowed to emit syslog records.
// Tenant identity is stamped from this config, never from the syslog payload: a
// non-empty TenantID binds the source to its own tenant (so one authenticated
// TLS listener can serve many tenants, like the OTLP receiver's token→tenant
// map); when empty the record falls back to the receiver's default tenant.
type SyslogSource struct {
	Name             string
	TenantID         string
	Address          string
	HMACSecret       string
	TLSClientSubject string
	RateLimit        int
	RateLimitWindow  time.Duration
	PatternFamily    string
	FaultDevice      string
	FaultInstance    string
}

// SyslogReceiverConfig configures one tenant-bound inbound syslog receiver.
type SyslogReceiverConfig struct {
	TenantID     string
	Sources      []SyslogSource
	MaxLineBytes int
	Now          func() time.Time
	Log          *slog.Logger
}

// SyslogEnvelope is one untrusted syslog delivery. Tests and non-network
// adapters use it directly; the TLS listener builds it from each received line.
type SyslogEnvelope struct {
	Line             []byte
	SourceAddress    string
	Signature        string
	TLSClientSubject string
	ReceivedAt       time.Time
}

// SyslogEvent is the tenant-owned normalized row produced by accepted syslog.
type SyslogEvent struct {
	ID              string            `json:"id"`
	TenantID        string            `json:"tenant_id"`
	Source          string            `json:"source"`
	SourceName      string            `json:"source_name"`
	SourceAddress   string            `json:"source_address"`
	AuthPrincipal   string            `json:"auth_principal"`
	AuthMethod      string            `json:"auth_method"`
	Format          string            `json:"format"`
	Facility        int               `json:"facility"`
	Severity        int               `json:"severity"`
	Timestamp       time.Time         `json:"timestamp"`
	ReceivedAt      time.Time         `json:"received_at"`
	Hostname        string            `json:"hostname"`
	AppName         string            `json:"app_name"`
	ProcID          string            `json:"proc_id"`
	MsgID           string            `json:"msg_id"`
	StructuredData  string            `json:"structured_data,omitempty"`
	Message         string            `json:"message"`
	Fingerprint     string            `json:"fingerprint"`
	Provenance      map[string]string `json:"provenance,omitempty"`
	OriginalLength  int               `json:"original_length"`
	ParserHardening []string          `json:"parser_hardening,omitempty"`
	PatternFamily   string            `json:"-"`
	FaultDevice     string            `json:"-"`
	FaultInstance   string            `json:"-"`
}

// SyslogStore persists normalized syslog events.
type SyslogStore interface {
	RecordSyslog(ctx context.Context, event SyslogEvent) (SyslogEvent, error)
}

// SignedSyslogStore consumes the nonce and records the event in one durable
// tenant-scoped transaction. HMAC sources refuse startup without this boundary.
type SignedSyslogStore interface {
	RecordSignedSyslog(ctx context.Context, event SyslogEvent, nonce string, signedAt time.Time) (SyslogEvent, error)
	PruneSyslogReplays(ctx context.Context, tenant string) error
}

// SyslogReceiver authenticates, rate-limits, parses, and records inbound syslog
// for one tenant. A receiver never trusts tenant data in the syslog body.
type SyslogReceiver struct {
	cfg              SyslogReceiverConfig
	store            SyslogStore
	signed           SignedSyslogStore
	sources          []SyslogSource
	health           *ingesthealth.Monitor
	slots            chan struct{}
	handshakeTimeout time.Duration
	readTimeout      time.Duration

	mu        sync.Mutex
	hits      map[string][]time.Time
	rateLocks map[string]*sync.Mutex
}

// NewSyslogReceiver validates cfg and builds a tenant-scoped receiver. cfg.TenantID
// is the default tenant stamped on records from sources that carry no TenantID of
// their own; it may be empty only when every source names its own tenant (fail
// closed: a record must always resolve to a non-empty tenant).
func NewSyslogReceiver(cfg SyslogReceiverConfig, store SyslogStore) (*SyslogReceiver, error) {
	if store == nil {
		return nil, errors.New("siem syslog ingest: store is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = DefaultMaxSyslogLineBytes
	}
	if cfg.MaxLineBytes > int(^uint(0)>>1)-signedSyslogFrameOverhead {
		return nil, errors.New("siem syslog ingest: max line bytes exceeds scanner limit")
	}
	sources := append([]SyslogSource(nil), cfg.Sources...)
	if len(sources) == 0 {
		return nil, errors.New("siem syslog ingest: at least one authenticated source is required")
	}
	for i := range sources {
		if !syslogFaultBindingName.MatchString(sources[i].Name) {
			return nil, errors.New("siem syslog ingest: source name must be 1-128 safe characters")
		}
		if sources[i].HMACSecret == "" && sources[i].TLSClientSubject == "" {
			return nil, fmt.Errorf("siem syslog ingest: source %q requires hmac_secret or tls_client_subject", sources[i].Name)
		}
		if sources[i].HMACSecret != "" {
			if _, ok := store.(SignedSyslogStore); !ok {
				return nil, fmt.Errorf("siem syslog ingest: source %q requires an atomic signed-frame store", sources[i].Name)
			}
		}
		if cfg.TenantID == "" && sources[i].TenantID == "" {
			return nil, fmt.Errorf("siem syslog ingest: source %q needs a tenant_id (no default receiver tenant is set)", sources[i].Name)
		}
		switch sources[i].PatternFamily {
		case "", "cisco_ios", "cisco_nxos", "frr":
		default:
			return nil, fmt.Errorf("siem syslog ingest: source %q has an unsupported pattern_family", sources[i].Name)
		}
		if !validSyslogFaultBinding(sources[i]) {
			return nil, fmt.Errorf("siem syslog ingest: source %q has an invalid device fault binding", sources[i].Name)
		}
	}
	signed, _ := store.(SignedSyslogStore)
	return &SyslogReceiver{
		cfg:              cfg,
		store:            store,
		signed:           signed,
		sources:          sources,
		health:           ingesthealth.New(cfg.TenantID, SourceSyslog, cfg.Log, cfg.Now),
		slots:            make(chan struct{}, maxSyslogConnections),
		handshakeTimeout: syslogHandshakeTimeout,
		readTimeout:      syslogReadTimeout,
		hits:             map[string][]time.Time{},
		rateLocks:        map[string]*sync.Mutex{},
	}, nil
}

func validSyslogFaultBinding(source SyslogSource) bool {
	if source.FaultDevice == "" {
		return source.FaultInstance == ""
	}
	return source.PatternFamily != "" && syslogFaultBindingName.MatchString(source.Name) &&
		syslogFaultBindingName.MatchString(source.FaultDevice) &&
		(source.FaultInstance == "" || len(source.FaultInstance) <= 64 && syslogFaultBindingName.MatchString(source.FaultInstance))
}

// syslogSignature returns the versioned HMAC token for the exact line. The
// sender must supply a fresh 16-byte random nonce through its crypto provider.
func syslogSignature(secret, tenantID, sourceName string, line []byte, at time.Time, nonce string) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	mac := crypto.Sign([]byte(secret), signedSyslogPayload(ts, nonce, tenantID, sourceName, line))
	return syslogSignatureV2Prefix + ts + ":" + nonce + ":" + hex.EncodeToString(mac)
}

func signedSyslogPayload(timestamp, nonce, tenantID, sourceName string, line []byte) []byte {
	prefix := []byte("probectl-syslog-v2\n" + timestamp + "\n" + nonce + "\n" + tenantID + "\n" + sourceName + "\n")
	return append(prefix, line...)
}

// Record authenticates and records one syslog envelope.
func (r *SyslogReceiver) Record(ctx context.Context, env SyslogEnvelope) (SyslogEvent, error) {
	if len(env.Line) == 0 {
		return SyslogEvent{}, fmt.Errorf("%w: empty line", ErrSyslogParse)
	}
	if len(env.Line) > r.cfg.MaxLineBytes {
		return SyslogEvent{}, fmt.Errorf("%w: line exceeds %d bytes", ErrSyslogParse, r.cfg.MaxLineBytes)
	}
	receivedAt := env.ReceivedAt
	if receivedAt.IsZero() {
		receivedAt = r.cfg.Now().UTC()
	} else {
		receivedAt = receivedAt.UTC()
	}
	source, authMethod, signed, err := r.authenticate(env)
	if err != nil {
		return SyslogEvent{}, err
	}
	parsed, err := parseSyslog(env.Line, receivedAt)
	if err != nil {
		return SyslogEvent{}, err
	}
	tenantID := source.TenantID
	if tenantID == "" {
		tenantID = r.cfg.TenantID
	}
	// Serialize the quota reservation and durable replay insert for this source.
	// A replay refunds its reservation before another frame from that source
	// can claim it, so repeated captured frames cannot starve fresh frames.
	key := tenantID + "\x00" + source.Name
	unlock := r.lockRateSource(key, source.RateLimit)
	defer unlock()
	if err := r.allow(key, source, receivedAt); err != nil {
		return SyslogEvent{}, err
	}
	event := SyslogEvent{
		TenantID:        tenantID,
		Source:          SourceSyslog,
		SourceName:      source.Name,
		SourceAddress:   hostOnly(env.SourceAddress),
		AuthPrincipal:   source.Name,
		AuthMethod:      authMethod,
		Format:          parsed.format,
		Facility:        parsed.facility,
		Severity:        parsed.severity,
		Timestamp:       parsed.timestamp.UTC(),
		ReceivedAt:      receivedAt,
		Hostname:        parsed.hostname,
		AppName:         parsed.appName,
		ProcID:          parsed.procID,
		MsgID:           parsed.msgID,
		StructuredData:  parsed.structuredData,
		Message:         parsed.message,
		OriginalLength:  len(env.Line),
		ParserHardening: []string{"max_line_bytes", "pri_bounds", "nul_reject"},
		PatternFamily:   source.PatternFamily,
		FaultDevice:     source.FaultDevice,
		FaultInstance:   source.FaultInstance,
		Provenance: map[string]string{
			"source.name":    source.Name,
			"source.address": hostOnly(env.SourceAddress),
			"auth.method":    authMethod,
			"format":         parsed.format,
		},
	}
	if env.TLSClientSubject != "" {
		event.Provenance["tls.client_subject"] = env.TLSClientSubject
		event.AuthPrincipal = env.TLSClientSubject
	}
	event.Fingerprint = syslogFingerprint(event)
	var stored SyslogEvent
	if signed != nil {
		stored, err = r.signed.RecordSignedSyslog(ctx, event, signed.nonce, signed.at)
	} else {
		stored, err = r.store.RecordSyslog(ctx, event)
	}
	if err != nil {
		r.refund(key, source, receivedAt)
		if errors.Is(err, ErrSyslogReplay) {
			return SyslogEvent{}, ErrSyslogReplay
		}
		return SyslogEvent{}, fmt.Errorf("%w: %w", ErrSyslogPersistence, err)
	}
	return stored, nil
}

// healthSnapshot exposes monotonic live-listener counters without record data.
func (r *SyslogReceiver) healthSnapshot() ingesthealth.Snapshot {
	return r.health.Snapshot()
}

// ListenTLS serves newline-delimited syslog over a TLS listener bound to addr
// until ctx is canceled. A nil TLS config fails closed: inbound listeners must
// be TLS-only. The control plane builds tlsCfg from internal/crypto (server
// cert + client-cert CA), so per-source credentials and the TLS floor stay in
// the FIPS-swappable seam (docs/guardrails.md G7-4, G7-12).
func (r *SyslogReceiver) ListenTLS(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	if addr == "" {
		return errors.New("siem syslog ingest: listen address is required")
	}
	if tlsCfg == nil {
		return errors.New("siem syslog ingest: TLS config required")
	}
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("siem syslog ingest: listen %q: %w", addr, err)
	}
	defer ln.Close()
	return r.Serve(ctx, ln)
}

// Serve accepts newline-delimited syslog connections on ln until ctx is
// canceled. ln must already enforce the transport policy (TLS, client-cert
// verification): Serve authenticates each line per source and fails closed.
func (r *SyslogReceiver) Serve(ctx context.Context, ln net.Listener) error {
	errc := make(chan error, 1)
	if r.signed != nil {
		go r.pruneReplayLoop(ctx)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				errc <- err
				return
			}
			select {
			case r.slots <- struct{}{}:
				go func() {
					defer func() { <-r.slots }()
					r.handleConn(ctx, conn)
				}()
			default:
				r.health.ObserveFailure(ingesthealth.ClassRateLimited)
				closeSyslogConn(conn)
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

func (r *SyslogReceiver) pruneReplayLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			seen := map[string]bool{}
			for _, source := range r.sources {
				if source.HMACSecret == "" {
					continue
				}
				tenant := source.TenantID
				if tenant == "" {
					tenant = r.cfg.TenantID
				}
				if seen[tenant] {
					continue
				}
				seen[tenant] = true
				if err := r.signed.PruneSyslogReplays(ctx, tenant); err != nil {
					r.health.ObserveFailure(ingesthealth.ClassPersistenceFailed)
					if r.cfg.Log != nil {
						r.cfg.Log.Warn("syslog replay retention failed", "tenant_id", tenant, "error_class", "persistence_failed")
					}
				}
			}
		}
	}
}

func (r *SyslogReceiver) handleConn(ctx context.Context, conn net.Conn) {
	defer closeSyslogConn(conn)
	stopClose := context.AfterFunc(ctx, func() { closeSyslogConn(conn) })
	defer stopClose()
	subject, err := tlsClientSubject(conn, r.handshakeTimeout)
	if err != nil {
		r.health.ObserveFailure(ingesthealth.ClassRejected)
		return
	}
	r.consumeConn(ctx, conn, subject)
}

// A peer that stops reading can block tls.Conn.Close on close_notify. Release
// the underlying socket directly so an idle peer cannot retain its slot.
func closeSyslogConn(conn net.Conn) {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		_ = tlsConn.NetConn().Close()
		return
	}
	_ = conn.Close()
}

func (r *SyslogReceiver) consumeConn(ctx context.Context, conn net.Conn, subject string) {
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, defaultSyslogReadBufferInitial), r.cfg.MaxLineBytes+signedSyslogFrameOverhead)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(r.readTimeout)); err != nil {
			return
		}
		if !scanner.Scan() {
			break
		}
		// An HMAC source frames each line as "v2=<unix>:<nonce>:<mac> <line>"; peel
		// that authentication token off so the HMAC (computed over the exact
		// line) can be verified. Without this the live listener never populated
		// Signature, so an hmac_secret source could never authenticate over the
		// stream (a client-cert source authenticates by TLS subject instead).
		sig, line := splitSyslogSignature(scanner.Bytes())
		r.handleLiveEnvelope(ctx, SyslogEnvelope{
			Line:             line,
			Signature:        sig,
			SourceAddress:    conn.RemoteAddr().String(),
			TLSClientSubject: subject,
			ReceivedAt:       r.cfg.Now().UTC(),
		})
	}
	if err := scanner.Err(); err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			r.health.ObserveFailure(ingesthealth.ClassRejected)
		} else {
			r.health.ObserveFailure(ingesthealth.ClassParseFailed)
		}
	}
}

// splitSyslogSignature peels the versioned authentication token. The old
// sha256= prefix is also peeled so legacy senders fail authentication cleanly.
func splitSyslogSignature(raw []byte) (string, []byte) {
	sp := bytes.IndexByte(raw, ' ')
	if sp <= 0 || (!bytes.HasPrefix(raw[:sp], []byte(syslogSignatureV2Prefix)) && !bytes.HasPrefix(raw[:sp], []byte("sha256="))) {
		return "", append([]byte(nil), raw...)
	}
	return string(raw[:sp]), append([]byte(nil), raw[sp+1:]...)
}

func (r *SyslogReceiver) handleLiveEnvelope(ctx context.Context, env SyslogEnvelope) {
	if _, err := r.Record(ctx, env); err != nil {
		class := ingesthealth.ClassPersistenceFailed
		switch {
		case errors.Is(err, ErrSyslogUnauthenticated), errors.Is(err, ErrSyslogReplay):
			class = ingesthealth.ClassRejected
		case errors.Is(err, ErrSyslogParse):
			class = ingesthealth.ClassParseFailed
		case errors.Is(err, ErrSyslogRateLimited):
			class = ingesthealth.ClassRateLimited
		}
		r.health.ObserveFailure(class)
		return
	}
	r.health.ObserveAccepted()
}

func tlsClientSubject(conn net.Conn, timeout time.Duration) (string, error) {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return "", errors.New("syslog listener requires TLS")
	}
	if err := tlsConn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if err := tlsConn.Handshake(); err != nil {
		return "", err
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return "", err
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", nil
	}
	return state.PeerCertificates[0].Subject.String(), nil
}

type signedSyslogFrame struct {
	nonce string
	at    time.Time
}

func (r *SyslogReceiver) authenticate(env SyslogEnvelope) (SyslogSource, string, *signedSyslogFrame, error) {
	for _, source := range r.sources {
		if !syslogAddressMatches(source.Address, env.SourceAddress) {
			continue
		}
		if source.HMACSecret != "" {
			tenantID := source.TenantID
			if tenantID == "" {
				tenantID = r.cfg.TenantID
			}
			if signed, ok := verifySyslogSignature(source.HMACSecret, tenantID, source.Name, env.Line, env.Signature, r.cfg.Now().UTC()); ok {
				return source, "hmac-sha256-v2", signed, nil
			}
		}
		// A supplied signature is an explicit HMAC attempt. Never downgrade a
		// stale, replayed, malformed or forged signed frame to certificate auth.
		if env.Signature == "" && source.TLSClientSubject != "" && source.TLSClientSubject == env.TLSClientSubject {
			return source, "tls-client-cert", nil, nil
		}
	}
	return SyslogSource{}, "", nil, ErrSyslogUnauthenticated
}

func verifySyslogSignature(secret, tenantID, sourceName string, line []byte, token string, now time.Time) (*signedSyslogFrame, bool) {
	if secret == "" || !strings.HasPrefix(token, syslogSignatureV2Prefix) {
		return nil, false
	}
	parts := strings.Split(strings.TrimPrefix(token, syslogSignatureV2Prefix), ":")
	if len(parts) != 3 {
		return nil, false
	}
	seconds, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != parts[0] {
		return nil, false
	}
	at := time.Unix(seconds, 0).UTC()
	if now.Sub(at) > signedSyslogMaxSkew || at.Sub(now) > signedSyslogMaxSkew {
		return nil, false
	}
	nonce, err := hex.DecodeString(parts[1])
	if err != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != parts[1] {
		return nil, false
	}
	mac, err := hex.DecodeString(parts[2])
	if err != nil || len(mac) != 32 || hex.EncodeToString(mac) != parts[2] {
		return nil, false
	}
	if !crypto.Verify([]byte(secret), signedSyslogPayload(parts[0], parts[1], tenantID, sourceName, line), mac) {
		return nil, false
	}
	return &signedSyslogFrame{nonce: parts[1], at: at}, true
}

func (r *SyslogReceiver) lockRateSource(key string, limit int) func() {
	if limit <= 0 {
		return func() {}
	}
	r.mu.Lock()
	lock := r.rateLocks[key]
	if lock == nil {
		lock = &sync.Mutex{}
		r.rateLocks[key] = lock
	}
	r.mu.Unlock()
	lock.Lock()
	return lock.Unlock
}

func (r *SyslogReceiver) allow(key string, source SyslogSource, now time.Time) error {
	if source.RateLimit <= 0 {
		return nil
	}
	window := source.RateLimitWindow
	if window <= 0 {
		window = defaultSyslogRateLimitWindow
	}
	cutoff := now.Add(-window)
	r.mu.Lock()
	defer r.mu.Unlock()
	hits := r.hits[key]
	kept := hits[:0]
	for _, hit := range hits {
		if hit.After(cutoff) {
			kept = append(kept, hit)
		}
	}
	if len(kept) >= source.RateLimit {
		r.hits[key] = kept
		return ErrSyslogRateLimited
	}
	kept = append(kept, now)
	r.hits[key] = kept
	return nil
}

func (r *SyslogReceiver) refund(key string, source SyslogSource, at time.Time) {
	if source.RateLimit <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	hits := r.hits[key]
	for i := len(hits) - 1; i >= 0; i-- {
		if hits[i].Equal(at) {
			r.hits[key] = append(hits[:i], hits[i+1:]...)
			return
		}
	}
}

type parsedSyslog struct {
	format         string
	facility       int
	severity       int
	timestamp      time.Time
	hostname       string
	appName        string
	procID         string
	msgID          string
	structuredData string
	message        string
}

func parseSyslog(line []byte, receivedAt time.Time) (parsedSyslog, error) {
	body := strings.TrimRight(string(line), "\r\n")
	if body == "" {
		return parsedSyslog{}, fmt.Errorf("%w: empty line", ErrSyslogParse)
	}
	if strings.ContainsRune(body, '\x00') {
		return parsedSyslog{}, fmt.Errorf("%w: nul byte", ErrSyslogParse)
	}
	pri, rest, err := parseSyslogPRI(body)
	if err != nil {
		return parsedSyslog{}, err
	}
	out := parsedSyslog{facility: pri / 8, severity: pri % 8}
	if strings.HasPrefix(rest, "1 ") {
		return parseRFC5424(out, rest, receivedAt)
	}
	return parseRFC3164(out, rest, receivedAt)
}

func parseSyslogPRI(body string) (int, string, error) {
	if !strings.HasPrefix(body, "<") {
		return 0, "", fmt.Errorf("%w: missing pri", ErrSyslogParse)
	}
	end := strings.IndexByte(body, '>')
	if end < 2 || end > 4 {
		return 0, "", fmt.Errorf("%w: malformed pri", ErrSyslogParse)
	}
	pri, err := strconv.Atoi(body[1:end])
	if err != nil || pri < 0 || pri > 191 {
		return 0, "", fmt.Errorf("%w: pri out of range", ErrSyslogParse)
	}
	if end+1 >= len(body) {
		return 0, "", fmt.Errorf("%w: missing syslog body", ErrSyslogParse)
	}
	return pri, body[end+1:], nil
}

func parseRFC5424(out parsedSyslog, rest string, receivedAt time.Time) (parsedSyslog, error) {
	fields, rem, ok := takeFields(rest, 6)
	if !ok || fields[0] != "1" {
		return parsedSyslog{}, fmt.Errorf("%w: malformed rfc5424 header", ErrSyslogParse)
	}
	ts, err := parseRFC5424Time(fields[1], receivedAt)
	if err != nil {
		return parsedSyslog{}, err
	}
	sd, msg, err := parseStructuredData(rem)
	if err != nil {
		return parsedSyslog{}, err
	}
	out.format = "rfc5424"
	out.timestamp = ts
	out.hostname = nilValue(fields[2])
	out.appName = nilValue(fields[3])
	out.procID = nilValue(fields[4])
	out.msgID = nilValue(fields[5])
	out.structuredData = nilValue(sd)
	out.message = msg
	return out, nil
}

func parseRFC5424Time(s string, receivedAt time.Time) (time.Time, error) {
	if s == "-" {
		return receivedAt, nil
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: invalid rfc5424 timestamp", ErrSyslogParse)
	}
	return ts, nil
}

func parseStructuredData(s string) (string, string, error) {
	if s == "" {
		return "", "", fmt.Errorf("%w: missing structured data", ErrSyslogParse)
	}
	if s[0] == '-' {
		return "-", strings.TrimPrefix(s[1:], " "), nil
	}
	if s[0] != '[' {
		return "", "", fmt.Errorf("%w: malformed structured data", ErrSyslogParse)
	}
	i := 0
	escaped := false
	for i < len(s) {
		c := s[i]
		switch {
		case escaped:
			escaped = false
		case c == '\\':
			escaped = true
		case c == ']':
			i++
			if i == len(s) || s[i] == ' ' {
				return s[:i], strings.TrimPrefix(s[i:], " "), nil
			}
			if s[i] != '[' {
				return "", "", fmt.Errorf("%w: malformed structured data suffix", ErrSyslogParse)
			}
			continue
		}
		i++
	}
	return "", "", fmt.Errorf("%w: unterminated structured data", ErrSyslogParse)
}

func parseRFC3164(out parsedSyslog, rest string, receivedAt time.Time) (parsedSyslog, error) {
	if len(rest) < len("Jan  2 15:04:05 ") {
		return parsedSyslog{}, fmt.Errorf("%w: short rfc3164 header", ErrSyslogParse)
	}
	stamp := rest[:15]
	ts, err := time.ParseInLocation("Jan _2 15:04:05", stamp, time.UTC)
	if err != nil {
		return parsedSyslog{}, fmt.Errorf("%w: invalid rfc3164 timestamp", ErrSyslogParse)
	}
	ts = time.Date(receivedAt.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, time.UTC)
	rem := strings.TrimSpace(rest[15:])
	host, rem, ok := cutField(rem)
	if !ok || host == "" {
		return parsedSyslog{}, fmt.Errorf("%w: missing rfc3164 host", ErrSyslogParse)
	}
	app, proc, msg := parseRFC3164Message(rem)
	out.format = "rfc3164"
	out.timestamp = ts
	out.hostname = host
	out.appName = app
	out.procID = proc
	out.message = msg
	return out, nil
}

func parseRFC3164Message(s string) (app, proc, msg string) {
	prefix, body, ok := strings.Cut(s, ":")
	if !ok {
		return "", "", strings.TrimSpace(s)
	}
	app = strings.TrimSpace(prefix)
	msg = strings.TrimSpace(body)
	if start := strings.LastIndexByte(app, '['); start >= 0 && strings.HasSuffix(app, "]") {
		proc = app[start+1 : len(app)-1]
		app = app[:start]
	}
	return app, proc, msg
}

func takeFields(s string, n int) ([]string, string, bool) {
	fields := make([]string, 0, n)
	rem := s
	for len(fields) < n {
		f, rest, ok := cutField(rem)
		if !ok {
			return nil, "", false
		}
		fields = append(fields, f)
		rem = rest
	}
	return fields, rem, true
}

func cutField(s string) (string, string, bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", "", false
	}
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", true
}

func nilValue(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func syslogAddressMatches(want string, got string) bool {
	if want == "" {
		return true
	}
	return hostOnly(want) == hostOnly(got)
}

func hostOnly(addr string) string {
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func syslogFingerprint(e SyslogEvent) string {
	h := fnv.New64a()
	writeHash := func(s string) { _, _ = h.Write([]byte(s)); _, _ = h.Write([]byte{0}) }
	writeHash(e.TenantID)
	writeHash(e.SourceName)
	writeHash(e.SourceAddress)
	writeHash(e.Format)
	writeHash(e.Timestamp.Format(time.RFC3339Nano))
	writeHash(e.Hostname)
	writeHash(e.AppName)
	writeHash(e.ProcID)
	writeHash(e.MsgID)
	writeHash(e.Message)
	return fmt.Sprintf("%016x", h.Sum64())
}

// MemorySyslogStore keeps accepted syslog rows partitioned by tenant.
type MemorySyslogStore struct {
	mu     sync.Mutex
	max    int
	seq    uint64
	events map[string][]SyslogEvent
}

// newMemorySyslogStore returns a bounded tenant-partitioned syslog store.
func newMemorySyslogStore(maxPerTenant int) *MemorySyslogStore {
	if maxPerTenant <= 0 {
		maxPerTenant = defaultMaxSyslogRowsTenant
	}
	return &MemorySyslogStore{max: maxPerTenant, events: map[string][]SyslogEvent{}}
}

// RecordSyslog stores a syslog row inside its tenant partition.
func (s *MemorySyslogStore) RecordSyslog(_ context.Context, event SyslogEvent) (SyslogEvent, error) {
	if event.TenantID == "" {
		return SyslogEvent{}, errors.New("siem syslog ingest: tenant_id is required")
	}
	if event.Fingerprint == "" {
		return SyslogEvent{}, errors.New("siem syslog ingest: fingerprint is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordSyslogLocked(event)
}

func (s *MemorySyslogStore) recordSyslogLocked(event SyslogEvent) (SyslogEvent, error) {
	s.seq++
	event.ID = fmt.Sprintf("syslog-%d", s.seq)
	s.events[event.TenantID] = append([]SyslogEvent{event}, s.events[event.TenantID]...)
	if len(s.events[event.TenantID]) > s.max {
		s.events[event.TenantID] = s.events[event.TenantID][:s.max]
	}
	return event, nil
}

// listSyslogEvents returns a copy of one tenant's syslog event partition.
func (s *MemorySyslogStore) listSyslogEvents(tenantID string) []SyslogEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]SyslogEvent(nil), s.events[tenantID]...)
	for i := range out {
		out[i].Provenance = copyStringMap(out[i].Provenance)
		out[i].ParserHardening = append([]string(nil), out[i].ParserHardening...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ReceivedAt.After(out[j].ReceivedAt) })
	return out
}

func copyStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
