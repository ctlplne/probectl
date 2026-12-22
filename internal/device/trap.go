// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/ctlplne/probectl/internal/ingesthealth"
)

const (
	SourceSNMPTrap = "snmp_trap"

	oidSNMPTrapOID0          = ".1.3.6.1.6.3.1.1.4.1.0"
	oidSNMPColdStart         = ".1.3.6.1.6.3.1.1.5.1"
	oidSNMPWarmStart         = ".1.3.6.1.6.3.1.1.5.2"
	oidSNMPLinkDown          = ".1.3.6.1.6.3.1.1.5.3"
	oidSNMPLinkUp            = ".1.3.6.1.6.3.1.1.5.4"
	oidSNMPAuthFailure       = ".1.3.6.1.6.3.1.1.5.5"
	oidIfIndex               = ".1.3.6.1.2.1.2.2.1.1"
	defaultMaxTrapRowsTenant = 1000
)

var (
	ErrTrapRejected    = errors.New("device trap: rejected")
	ErrTrapParse       = errors.New("device trap: parse")
	ErrTrapPersistence = errors.New("device trap: persistence")
)

// TrapSource is one authenticated sender allowed to emit traps for the runtime's
// tenant. The Credential field is resolved from the existing CredentialSource
// seam before construction; events store Name/username, never secret material.
type TrapSource struct {
	Name       string
	Address    string
	Transport  string // snmpv2c | snmpv3
	Credential Credential
}

// TrapReceiverConfig configures one tenant-bound SNMP trap receiver.
type TrapReceiverConfig struct {
	TenantID string
	AgentID  string
	Sources  []TrapSource
	// Emitter publishes each newly accepted (non-duplicate) trap as a
	// tenant-scoped bus event (RTP-10). When nil the receiver only records to
	// the store (older callers / tests); production wires the bus emitter.
	Emitter TrapEventEmitter
	Now     func() time.Time
	Log     *slog.Logger
}

// TrapVarBind is one normalized SNMP varbind.
type TrapVarBind struct {
	OID   string `json:"oid"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// TrapEvent is the normalized event row produced by an accepted trap.
type TrapEvent struct {
	ID            string        `json:"id"`
	TenantID      string        `json:"tenant_id"`
	AgentID       string        `json:"agent_id"`
	SourceAddress string        `json:"source_address"`
	DeviceAddress string        `json:"device_address"`
	Source        string        `json:"source"`
	AuthPrincipal string        `json:"auth_principal"`
	Version       string        `json:"version"`
	Kind          string        `json:"kind"`
	Severity      string        `json:"severity"`
	TrapOID       string        `json:"trap_oid"`
	RequestID     int           `json:"request_id"`
	UptimeTicks   uint32        `json:"uptime_ticks,omitempty"`
	IfIndex       uint32        `json:"if_index,omitempty"`
	VarBinds      []TrapVarBind `json:"varbinds,omitempty"`
	Fingerprint   string        `json:"fingerprint"`
	ObservedAt    time.Time     `json:"observed_at"`
}

// TrapAlert is the operator-triage row paired with each accepted trap event.
type TrapAlert struct {
	ID          string    `json:"id"`
	EventID     string    `json:"event_id"`
	TenantID    string    `json:"tenant_id"`
	Device      string    `json:"device"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Summary     string    `json:"summary"`
	Fingerprint string    `json:"fingerprint"`
	ObservedAt  time.Time `json:"observed_at"`
}

// TrapStore persists normalized trap events and their alert rows.
type TrapStore interface {
	RecordTrap(ctx context.Context, event TrapEvent, alert TrapAlert) (TrapEvent, TrapAlert, bool, error)
}

// TrapReceiver authenticates, deduplicates, and normalizes SNMP traps for one
// tenant. A single receiver never accepts or emits cross-tenant rows.
type TrapReceiver struct {
	cfg     TrapReceiverConfig
	store   TrapStore
	emitter TrapEventEmitter
	sources []TrapSource
	params  *gosnmp.GoSNMP
	health  *ingesthealth.Monitor
}

// NewTrapReceiver validates cfg and builds a tenant-bound trap receiver.
func NewTrapReceiver(cfg TrapReceiverConfig, store TrapStore) (*TrapReceiver, error) {
	if cfg.TenantID == "" {
		return nil, errors.New("device trap: tenant_id is required")
	}
	if store == nil {
		return nil, errors.New("device trap: store is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	sources := append([]TrapSource(nil), cfg.Sources...)
	if len(sources) == 0 {
		return nil, errors.New("device trap: at least one authenticated source is required")
	}
	if cfg.Log != nil {
		for i := range sources {
			if sources[i].Transport == TransportSNMPv2c {
				cfg.Log.Warn("device trap: this source uses SNMPv2c, whose community crosses the network readable; use snmpv3 with authentication and privacy where the device supports it",
					"source", sources[i].Name)
			}
		}
	}
	health := ingesthealth.New(cfg.TenantID, SourceSNMPTrap, cfg.Log, cfg.Now)
	params, err := trapSNMPParams(sources, health)
	if err != nil {
		return nil, err
	}
	return &TrapReceiver{cfg: cfg, store: store, emitter: cfg.Emitter, sources: sources, params: params, health: health}, nil
}

// Listen runs a gosnmp-backed UDP trap listener until ctx is canceled.
func (r *TrapReceiver) Listen(ctx context.Context, addr string) error {
	if addr == "" {
		return errors.New("device trap: listen address is required")
	}
	tl := gosnmp.NewTrapListener()
	tl.Params = r.params
	tl.OnNewTrap = func(pkt *gosnmp.SnmpPacket, remote *net.UDPAddr) {
		r.handleLivePacket(ctx, pkt, remote)
	}
	go func() {
		<-ctx.Done()
		tl.Close()
	}()
	// ING-05 defense in depth: a panic inside gosnmp's read loop (e.g. a nil
	// dereference on a malformed or unexpected v3 datagram) runs on this
	// goroutine and would otherwise take down the whole device agent. Recover
	// it into an error so only the listener stops, loudly, and device polling
	// survives. The primary fix prevents the known panic; this bounds any other.
	return listenWithRecover(func() error { return tl.Listen(addr) })
}

// listenWithRecover runs the trap listener and converts a panic into an error
// instead of letting it unwind past the device-agent goroutine (ING-05).
func listenWithRecover(listen func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("device trap: listener panicked (recovered): %v", r)
		}
	}()
	return listen()
}

// decodeAndRecord decodes a raw SNMP trap datagram, authenticates it against the
// configured sources, and records exactly one event+alert row unless it is a
// duplicate replay.
func (r *TrapReceiver) decodeAndRecord(ctx context.Context, data []byte, remote *net.UDPAddr) (TrapEvent, TrapAlert, bool, error) {
	if len(data) == 0 {
		return TrapEvent{}, TrapAlert{}, false, fmt.Errorf("%w: empty datagram", ErrTrapParse)
	}
	cp := append([]byte(nil), data...)
	pkt, err := r.params.UnmarshalTrap(cp, true)
	if err != nil {
		return TrapEvent{}, TrapAlert{}, false, fmt.Errorf("%w: decode/authenticate: %w", ErrTrapParse, err)
	}
	return r.RecordPacket(ctx, pkt, remote)
}

// RecordPacket records a packet already decoded by gosnmp's listener.
func (r *TrapReceiver) RecordPacket(ctx context.Context, pkt *gosnmp.SnmpPacket, remote *net.UDPAddr) (TrapEvent, TrapAlert, bool, error) {
	if pkt == nil {
		return TrapEvent{}, TrapAlert{}, false, fmt.Errorf("%w: nil packet", ErrTrapRejected)
	}
	source, principal, err := r.authenticate(pkt, remote)
	if err != nil {
		return TrapEvent{}, TrapAlert{}, false, fmt.Errorf("%w: %w", ErrTrapRejected, err)
	}
	event := normalizeTrap(r.cfg, pkt, remote, source, principal)
	alert := alertFromTrap(event)
	storedEvent, storedAlert, inserted, err := r.store.RecordTrap(ctx, event, alert)
	if err != nil {
		return TrapEvent{}, TrapAlert{}, false, fmt.Errorf("%w: %w", ErrTrapPersistence, err)
	}
	if inserted && r.emitter != nil {
		// RTP-10: an accepted trap must leave the agent as a tenant-scoped event,
		// not die in the in-process store. Publish only on insert — the store's
		// fingerprint dedup already suppressed replays, so a retransmitted trap
		// is never re-published. A publish failure is surfaced (fail loud) so the
		// listener's health counts it rather than silently dropping the signal.
		if perr := r.emitter.EmitTrapEvent(ctx, storedEvent); perr != nil {
			return storedEvent, storedAlert, inserted, fmt.Errorf("%w: publish: %w", ErrTrapPersistence, perr)
		}
	}
	return storedEvent, storedAlert, inserted, nil
}

// healthSnapshot exposes monotonic live-listener counters without record data.
func (r *TrapReceiver) healthSnapshot() ingesthealth.Snapshot {
	return r.health.Snapshot()
}

func (r *TrapReceiver) handleLivePacket(ctx context.Context, pkt *gosnmp.SnmpPacket, remote *net.UDPAddr) {
	if _, _, _, err := r.RecordPacket(ctx, pkt, remote); err != nil {
		class := ingesthealth.ClassPersistenceFailed
		if errors.Is(err, ErrTrapRejected) {
			class = ingesthealth.ClassRejected
		}
		r.health.ObserveFailure(class)
		return
	}
	r.health.ObserveAccepted()
}

func (r *TrapReceiver) authenticate(pkt *gosnmp.SnmpPacket, remote *net.UDPAddr) (TrapSource, string, error) {
	switch pkt.Version {
	case gosnmp.Version2c:
		for _, src := range r.sources {
			if src.Transport != TransportSNMPv2c {
				continue
			}
			if !sourceAddressMatches(src.Address, remote) {
				continue
			}
			if src.Credential.Community != "" && pkt.Community == src.Credential.Community {
				return src, src.Name, nil
			}
		}
		return TrapSource{}, "", errors.New("device trap: unauthenticated snmpv2c community/source")
	case gosnmp.Version3:
		// ING-04: refuse any v3 trap whose HMAC gosnmp did not verify. gosnmp
		// verifies only when the packet carries the auth flag AND escapes its
		// "engine discovery" skip, which fires on an empty USM username + empty
		// authoritative engine id (RFC3414 §4; at that point the variable list is
		// always empty too, so only the username/engine-id clauses bind). A real
		// router trap is the authoritative engine and always carries a non-empty
		// username and engine id, so we require all three: the auth flag, a
		// non-empty username matching a configured source, and a non-empty engine
		// id. The previous empty-username single-source fallback laundered exactly
		// the forged datagrams gosnmp skips into the lone configured source — it
		// is removed. (docs/guardrails.md G7-12: authenticated ingest, fail closed.)
		// ING-04: gosnmp gates its HMAC verification on SecurityModel ==
		// UserSecurityModel (unmarshalTrapBase). A datagram with any other
		// msgSecurityModel is decoded WITHOUT verification yet still carries a
		// parsed USM username/engine id, so the receiver — which does no crypto
		// of its own — must refuse it rather than trust the username.
		if pkt.SecurityModel != gosnmp.UserSecurityModel {
			return TrapSource{}, "", errors.New("device trap: snmpv3 trap with non-USM security model refused (gosnmp leaves it unverified)")
		}
		if pkt.MsgFlags&gosnmp.AuthNoPriv == 0 {
			return TrapSource{}, "", errors.New("device trap: snmpv3 trap without authentication (noAuthNoPriv) refused")
		}
		user := trapUsername(pkt)
		if user == "" || trapEngineID(pkt) == "" {
			return TrapSource{}, "", errors.New("device trap: snmpv3 trap with empty USM username or engine id refused (unauthenticated)")
		}
		for _, src := range r.sources {
			if src.Transport != TransportSNMPv3 {
				continue
			}
			if !sourceAddressMatches(src.Address, remote) {
				continue
			}
			if src.Credential.Username == user {
				if src.Credential.PrivPass != "" && pkt.MsgFlags&gosnmp.AuthPriv != gosnmp.AuthPriv {
					return TrapSource{}, "", errors.New("device trap: snmpv3 authPriv source refused plaintext trap")
				}
				return src, user, nil
			}
		}
		return TrapSource{}, "", errors.New("device trap: unauthenticated snmpv3 user/source")
	default:
		return TrapSource{}, "", fmt.Errorf("device trap: unsupported SNMP version %v", pkt.Version)
	}
}

func trapSNMPParams(sources []TrapSource, health *ingesthealth.Monitor) (*gosnmp.GoSNMP, error) {
	logger := gosnmp.NewLogger(trapListenerLogger{health: health})
	table := gosnmp.NewSnmpV3SecurityParametersTable(logger)
	var v3Params []*gosnmp.UsmSecurityParameters
	for i := range sources {
		src := &sources[i]
		if src.Name == "" {
			return nil, errors.New("device trap: source name is required")
		}
		switch src.Transport {
		case TransportSNMPv2c:
			if src.Credential.Community == "" {
				return nil, fmt.Errorf("device trap: source %q missing snmpv2c community credential", src.Name)
			}
		case TransportSNMPv3:
			sp, err := trapUSM(src.Credential)
			if err != nil {
				return nil, fmt.Errorf("device trap: source %q: %w", src.Name, err)
			}
			if err := table.Add(sp.UserName, sp); err != nil {
				return nil, fmt.Errorf("register snmpv3 trap source: %w", err)
			}
			v3Params = append(v3Params, sp)
		default:
			return nil, fmt.Errorf("device trap: source %q transport %q is not snmpv2c|snmpv3", src.Name, src.Transport)
		}
	}
	params := &gosnmp.GoSNMP{Logger: logger}
	if len(v3Params) >= 1 {
		params.Version = gosnmp.Version3
		params.SecurityModel = gosnmp.UserSecurityModel
		// ING-04: gosnmp's live listener decodes with UnmarshalTrap(msg,false).
		// Its non-table path keys authentication on the LISTENER's MsgFlags,
		// which were never set (noAuthNoPriv=0), so the single-source listener
		// never verified the HMAC and accepted forged and wrong-key traps.
		// Requiring AuthNoPriv forces that path to run isAuthentic.
		params.MsgFlags = gosnmp.AuthNoPriv
		// ING-05: gosnmp's listenUDP dereferences Params.SecurityParameters for
		// the listener's authoritative engine ID on every v3 packet. With more
		// than one source it was left nil (only the table was set) and the first
		// v3 trap panicked the whole device agent. Always keep a non-nil template
		// (the first source's USM); the table drives per-credential verification
		// when there is more than one source.
		params.SecurityParameters = v3Params[0]
		if len(v3Params) > 1 {
			params.TrapSecurityParametersTable = table
		}
	}
	return params, nil
}

// trapListenerLogger deliberately ignores every library log argument. The
// fixed outer UnmarshalTrap format is the only signal retained, preventing
// gosnmp debug output from exposing packet fields or authentication material.
type trapListenerLogger struct {
	health *ingesthealth.Monitor
}

func (l trapListenerLogger) Print(...any) {}

func (l trapListenerLogger) Printf(format string, _ ...any) {
	if strings.HasPrefix(format, "TrapListener: error in UnmarshalTrap ") {
		l.health.ObserveFailure(ingesthealth.ClassParseFailed)
	}
}

func trapUSM(cred Credential) (*gosnmp.UsmSecurityParameters, error) {
	if cred.Username == "" || cred.AuthPass == "" {
		return nil, errors.New("snmpv3 trap source requires username and auth_pass")
	}
	usm := &gosnmp.UsmSecurityParameters{
		UserName:                 cred.Username,
		AuthenticationPassphrase: cred.AuthPass,
	}
	switch strings.ToLower(cred.AuthProto) {
	case "", "sha":
		usm.AuthenticationProtocol = gosnmp.SHA
	case "sha256":
		usm.AuthenticationProtocol = gosnmp.SHA256
	case "sha512":
		usm.AuthenticationProtocol = gosnmp.SHA512
	case "md5":
		usm.AuthenticationProtocol = gosnmp.MD5
	default:
		return nil, fmt.Errorf("unknown auth proto %q", cred.AuthProto)
	}
	if cred.PrivPass != "" {
		usm.PrivacyPassphrase = cred.PrivPass
		switch strings.ToLower(cred.PrivProto) {
		case "", "aes":
			usm.PrivacyProtocol = gosnmp.AES
		case "aes256":
			usm.PrivacyProtocol = gosnmp.AES256
		case "des":
			usm.PrivacyProtocol = gosnmp.DES
		default:
			return nil, fmt.Errorf("unknown priv proto %q", cred.PrivProto)
		}
	}
	return usm, nil
}

func normalizeTrap(cfg TrapReceiverConfig, pkt *gosnmp.SnmpPacket, remote *net.UDPAddr, source TrapSource, principal string) TrapEvent {
	remoteIP := ""
	if remote != nil && remote.IP != nil {
		remoteIP = remote.IP.String()
	}
	trapOID := ""
	var uptime uint32
	var ifIndex uint32
	var binds []TrapVarBind
	for _, p := range pkt.Variables {
		val := pduValueString(p.Value)
		binds = append(binds, TrapVarBind{OID: p.Name, Type: p.Type.String(), Value: val})
		switch p.Name {
		case oidSNMPTrapOID0:
			trapOID = val
		case oidSysUpTime:
			uptime = uint32(pduFloat(p))
		}
		if p.Name == oidIfIndex || strings.HasPrefix(p.Name, oidIfIndex+".") {
			if n := uint32(pduFloat(p)); n > 0 {
				ifIndex = n
			}
		}
	}
	if trapOID == "" && pkt.Enterprise != "" {
		trapOID = pkt.Enterprise
	}
	kind, severity := classifyTrap(trapOID)
	e := TrapEvent{
		TenantID:      cfg.TenantID,
		AgentID:       cfg.AgentID,
		SourceAddress: remoteIP,
		DeviceAddress: deviceAddressForTrap(pkt, remoteIP),
		Source:        SourceSNMPTrap,
		AuthPrincipal: principal,
		Version:       trapVersion(pkt.Version),
		Kind:          kind,
		Severity:      severity,
		TrapOID:       trapOID,
		RequestID:     int(pkt.RequestID),
		UptimeTicks:   uptime,
		IfIndex:       ifIndex,
		VarBinds:      binds,
		ObservedAt:    cfg.Now(),
	}
	if source.Address != "" {
		e.DeviceAddress = source.Address
	}
	e.Fingerprint = trapFingerprint(e)
	return e
}

func alertFromTrap(e TrapEvent) TrapAlert {
	title := trapTitle(e.Kind)
	summary := fmt.Sprintf("%s trap %s from %s", e.Version, e.TrapOID, e.DeviceAddress)
	if e.IfIndex > 0 {
		summary += fmt.Sprintf(" ifIndex=%d", e.IfIndex)
	}
	return TrapAlert{
		EventID:     e.ID,
		TenantID:    e.TenantID,
		Device:      e.DeviceAddress,
		Severity:    e.Severity,
		Title:       title,
		Summary:     summary,
		Fingerprint: e.Fingerprint,
		ObservedAt:  e.ObservedAt,
	}
}

func classifyTrap(trapOID string) (kind, severity string) {
	switch trapOID {
	case oidSNMPLinkDown:
		return "snmp.trap.link_down", "warning"
	case oidSNMPLinkUp:
		return "snmp.trap.link_up", "info"
	case oidSNMPColdStart:
		return "snmp.trap.cold_start", "warning"
	case oidSNMPWarmStart:
		return "snmp.trap.warm_start", "info"
	case oidSNMPAuthFailure:
		return "snmp.trap.authentication_failure", "warning"
	default:
		return "snmp.trap", "info"
	}
}

func trapTitle(kind string) string {
	switch kind {
	case "snmp.trap.link_down":
		return "SNMP link down"
	case "snmp.trap.link_up":
		return "SNMP link up"
	case "snmp.trap.cold_start":
		return "SNMP cold start"
	case "snmp.trap.warm_start":
		return "SNMP warm start"
	case "snmp.trap.authentication_failure":
		return "SNMP authentication failure"
	default:
		return "SNMP trap"
	}
}

func trapFingerprint(e TrapEvent) string {
	h := fnv.New64a()
	writeHash := func(s string) { _, _ = h.Write([]byte(s)); _, _ = h.Write([]byte{0}) }
	writeHash(e.TenantID)
	writeHash(e.DeviceAddress)
	writeHash(e.Version)
	writeHash(e.TrapOID)
	writeHash(strconv.Itoa(e.RequestID))
	writeHash(strconv.FormatUint(uint64(e.UptimeTicks), 10))
	for _, vb := range e.VarBinds {
		writeHash(vb.OID)
		writeHash(vb.Value)
	}
	return fmt.Sprintf("%016x", h.Sum64())
}

func deviceAddressForTrap(pkt *gosnmp.SnmpPacket, remoteIP string) string {
	if pkt.AgentAddress != "" {
		return pkt.AgentAddress
	}
	return remoteIP
}

func trapVersion(v gosnmp.SnmpVersion) string {
	switch v {
	case gosnmp.Version1:
		return "snmpv1"
	case gosnmp.Version2c:
		return "snmpv2c"
	case gosnmp.Version3:
		return "snmpv3"
	default:
		return fmt.Sprintf("snmpv%d", int(v))
	}
}

func trapUsername(pkt *gosnmp.SnmpPacket) string {
	if pkt.SecurityParameters == nil {
		return ""
	}
	if usm, ok := pkt.SecurityParameters.(*gosnmp.UsmSecurityParameters); ok {
		return usm.UserName
	}
	return ""
}

// trapEngineID returns the packet's authoritative engine id (empty for a nil or
// non-USM security block). A genuinely authenticated v3 trap always carries one;
// an empty engine id is one half of gosnmp's HMAC-skipping discovery case
// (ING-04), so the receiver treats it as unauthenticated.
func trapEngineID(pkt *gosnmp.SnmpPacket) string {
	if pkt.SecurityParameters == nil {
		return ""
	}
	if usm, ok := pkt.SecurityParameters.(*gosnmp.UsmSecurityParameters); ok {
		return usm.AuthoritativeEngineID
	}
	return ""
}

func sourceAddressMatches(want string, remote *net.UDPAddr) bool {
	if want == "" {
		return true
	}
	if remote == nil || remote.IP == nil {
		return false
	}
	return remote.IP.String() == want
}

func pduValueString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []byte:
		return string(x)
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

// MemoryTrapStore keeps accepted trap event/alert rows partitioned by tenant and
// deduplicated by event fingerprint.
type MemoryTrapStore struct {
	mu      sync.Mutex
	max     int
	seq     uint64
	events  map[string][]TrapEvent
	alerts  map[string][]TrapAlert
	seen    map[string]map[string]TrapEvent
	alertBy map[string]TrapAlert
}

// NewMemoryTrapStore returns a bounded tenant-partitioned trap store.
func NewMemoryTrapStore(maxPerTenant int) *MemoryTrapStore {
	if maxPerTenant <= 0 {
		maxPerTenant = defaultMaxTrapRowsTenant
	}
	return &MemoryTrapStore{
		max:     maxPerTenant,
		events:  map[string][]TrapEvent{},
		alerts:  map[string][]TrapAlert{},
		seen:    map[string]map[string]TrapEvent{},
		alertBy: map[string]TrapAlert{},
	}
}

// RecordTrap stores an event and alert unless the fingerprint already exists
// inside the same tenant partition.
func (s *MemoryTrapStore) RecordTrap(_ context.Context, event TrapEvent, alert TrapAlert) (TrapEvent, TrapAlert, bool, error) {
	if event.TenantID == "" {
		return TrapEvent{}, TrapAlert{}, false, errors.New("device trap: tenant_id is required")
	}
	if event.Fingerprint == "" {
		return TrapEvent{}, TrapAlert{}, false, errors.New("device trap: fingerprint is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[event.TenantID] == nil {
		s.seen[event.TenantID] = map[string]TrapEvent{}
	}
	if existing, ok := s.seen[event.TenantID][event.Fingerprint]; ok {
		return existing, s.alertBy[existing.ID], false, nil
	}
	s.seq++
	event.ID = fmt.Sprintf("trap-%d", s.seq)
	alert.ID = fmt.Sprintf("trap-alert-%d", s.seq)
	alert.EventID = event.ID
	alert.TenantID = event.TenantID
	s.seen[event.TenantID][event.Fingerprint] = event
	s.alertBy[event.ID] = alert
	s.events[event.TenantID] = append([]TrapEvent{event}, s.events[event.TenantID]...)
	s.alerts[event.TenantID] = append([]TrapAlert{alert}, s.alerts[event.TenantID]...)
	if len(s.events[event.TenantID]) > s.max {
		s.events[event.TenantID] = s.events[event.TenantID][:s.max]
	}
	if len(s.alerts[event.TenantID]) > s.max {
		s.alerts[event.TenantID] = s.alerts[event.TenantID][:s.max]
	}
	return event, alert, true, nil
}

// listTrapEvents returns a copy of one tenant's trap event partition.
func (s *MemoryTrapStore) listTrapEvents(tenantID string) []TrapEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]TrapEvent(nil), s.events[tenantID]...)
	for i := range out {
		out[i].VarBinds = append([]TrapVarBind(nil), out[i].VarBinds...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ObservedAt.After(out[j].ObservedAt) })
	return out
}

// listTrapAlerts returns a copy of one tenant's trap alert partition.
func (s *MemoryTrapStore) listTrapAlerts(tenantID string) []TrapAlert {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]TrapAlert(nil), s.alerts[tenantID]...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ObservedAt.After(out[j].ObservedAt) })
	return out
}
