// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux && ebpf

package ebpf

// sslsniff uses uprobes (BPF_UPROBE → PT_REGS_PARM*). BPF_UPROBE is a libbpf
// ≥1.2 macro, so the libbpf BPF headers are vendored under bpf/headers and the
// compile no longer depends on the build host's libbpf-dev (bookworm's 1.1
// lacked BPF_UPROBE; see bpf/headers/VENDOR.md).
//
// Every bpf2go invocation (here, the Makefile, ci.yml, Dockerfile.ebpf) goes
// through gen_bpf.sh — one source of truth for the -I flags, the per-arch
// target, and the arch_compat opt-out. The arm64 register file (struct
// user_pt_regs) is absent from an x86-dumped vmlinux.h (supplied then by
// bpf/arch_compat.h) but PRESENT in an arm64-dumped one; gen_bpf.sh inspects
// vmlinux.h and sets -DPROBECTL_VMLINUX_HAS_USER_PT_REGS when the real struct
// is there, so native-arm64 builds and the x86→arm64 cross-build both compile.
// l4flow is arch-neutral (-target bpfel) and needs no per-arch build.
//go:generate bash gen_bpf.sh sslsniff

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	l7DropRingBufferFull     = uint32(0)
	l7DropActiveReadFailures = uint32(1)
)

// liveL7Source captures TLS plaintext via uprobes on supported TLS library
// read/write functions. OpenSSL and BoringSSL share the SSL_* API; GnuTLS uses
// gnutls_record_send/recv. Read functions are captured at the uretprobe because
// the buffer is filled on return. Built only under -tags ebpf.
//
// A captured chunk is keyed to a connection by the SSL* pointer. Resolving the
// full 5-tuple (and thus the precise service edge) requires correlating the
// SSL/fd to its socket via a kprobe — the documented productionization step
// (docs/ebpf-agent.md). Go's crypto/tls does NOT use libssl and needs the
// separate ret-offset + goroutine-tracking strategy (docs/adr/ebpf-design.md §7).
type liveL7Source struct {
	objs  sslsniffObjects
	links []link.Link
	// closers holds probes attached through the in-repo tracefs path, which
	// are not link.Link — they own a perf fd and a kernel-global tracefs event
	// that must be removed on close, or it accumulates across agent restarts.
	closers []io.Closer
	// attachMechanism records which path actually attached, so an operator can
	// tell from /metrics and the logs whether this node needed the fallback.
	attachMechanism string
	rd              *ringbuf.Reader
	cfg             *Config
	// streams remembers where each HTTP/1 stream's headers ended, so a
	// body-only chunk is zeroed whole (DPR-340).
	streams *streamRedactor
	scope   []ScopeEntry
	exePIDs map[uint32]struct{} // tgids we programmed for exe: entries (refresher diff)
	// scopedLibs contains only successfully attached (device:inode) keys.
	// Failed attempts stay retryable with bounded backoff.
	scopedLibs           map[string]struct{}
	scopedRetry          map[string]scopedAttachRetry
	scopedAttachFailures atomic.Uint64
	// last* make the scope log a CHANGE log rather than a per-tick repeat.
	lastScopeTgids   int
	lastScopeCgroups int
	scopeLogged      bool
	log              *slog.Logger
	drops            atomic.Uint64

	scopeRefresh *l7ScopeSyncMonitor
}

// scopeRefreshInterval is how often exe: entries are re-resolved against
// /proc while capture runs (new workers of an opted-in binary join scope;
// exited PIDs leave it). Test-tunable.
var scopeRefreshInterval = 10 * time.Second

const (
	scopedAttachRetryBase = 10 * time.Second
	scopedAttachRetryMax  = 5 * time.Minute
)

type scopedAttachRetry struct {
	failures uint8
	next     time.Time
}

// l7ObjectName is the manifest key of the TLS uprobe object this architecture
// links: the object is per-arch (see the bpf2go directive), and so is its key.
func l7ObjectName() string {
	if runtime.GOARCH == "arm64" {
		return "sslsniff_arm64"
	}
	return "sslsniff_x86"
}

func newLiveL7Source(cfg *Config, log *slog.Logger) (L7Source, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("ebpf: remove memlock: %w", err)
	}
	// EBPF-001: the scope allowlist is the third consent gate — refuse to
	// attach at all without it (the maps would match nothing anyway; this
	// makes the refusal loud instead of silent).
	scope, err := ParseScopeEntries(cfg.L7CaptureScope)
	if err != nil {
		return nil, err
	}
	if len(scope) == 0 {
		return nil, fmt.Errorf("ebpf: l7_capture_scope is empty — TLS capture requires an explicit workload allowlist")
	}
	if err := checkScopePrivilege(scope, effectiveCaps().has(capSysPtrace)); err != nil {
		return nil, err
	}
	if err := checkScopeNumbers(scope, kernelProcessNumbers(cfg.ProcRoot)); err != nil {
		return nil, err
	}
	s := &liveL7Source{
		cfg: cfg, scope: scope, log: log,
		exePIDs:    map[uint32]struct{}{},
		scopedLibs: map[string]struct{}{},
		streams:    newStreamRedactor(),
	}
	if s.hasExeEntries() {
		s.scopeRefresh = newL7ScopeSyncMonitor(cfg, log, scopeExe)
	}
	// U-014: the embedded object must match its same-build digest manifest
	// before the kernel ever sees it (self-consistency + generator freshness;
	// artifact tampering is the cosign release signature's domain). The
	// object (and so its manifest key) is per-arch — see the bpf2go directive.
	objName := l7ObjectName()
	if err := verifyObjectDigest(objName, _SslsniffBytes, bpfObjectDigests[objName]); err != nil {
		return nil, err
	}
	// EBPF-002: size the L7 TLS chunk ring from its own config knob before
	// handing the collection to the kernel. L7 bursts are independent from L4
	// flow bursts, so ring_buffer_bytes must not silently be the only knob.
	spec, err := loadSslsniff()
	if err != nil {
		return nil, fmt.Errorf("ebpf: load sslsniff collection spec: %w", err)
	}
	applyL7RingBufferSpec(spec, cfg)
	if err := spec.LoadAndAssign(&s.objs, nil); err != nil {
		return nil, fmt.Errorf("ebpf: load sslsniff objects (need a BTF kernel + CAP_BPF): %w", err)
	}
	logLoadedObject(log, objName, _SslsniffBytes)

	// Program the kernel-side policy BEFORE attaching: the capture window
	// (EBPF-002 — the map's zero default is length-only, fail-closed) and
	// the process scope (EBPF-001 — empty maps match nothing). Order means
	// no probe ever fires against an unprogrammed policy.
	window := kernelWindowFor(cfg.L7CaptureRedaction, cfg.L7CaptureKernelWindow)
	if err := s.objs.CaptureCfg.Put(uint32(0), window); err != nil {
		_ = s.objs.Close()
		return nil, fmt.Errorf("ebpf: program capture window: %w", err)
	}
	if err := s.syncScope(); err != nil {
		_ = s.objs.Close()
		return nil, err
	}

	libs, err := tlsProbeLibraries(cfg.L7CaptureHostRoot)
	if err != nil {
		_ = s.objs.Close()
		return nil, fmt.Errorf("ebpf: %w", err)
	}
	for _, lib := range libs {
		if err := s.attachTLSLibrary(lib); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("ebpf: %w", err)
		}
	}

	rd, err := ringbuf.NewReader(s.objs.TlsChunks)
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("ebpf: open ring buffer: %w", err)
	}
	s.rd = rd
	return s, nil
}

func (s *liveL7Source) attachTLSLibrary(lib tlsProbeLibrary) (retErr error) {
	linksBefore, closersBefore, mechanismBefore := len(s.links), len(s.closers), s.attachMechanism
	defer func() {
		if retErr == nil {
			return
		}
		// A later probe failure must not leave earlier uprobes installed while
		// the library remains retryable. Attempt every cleanup, including tracefs.
		for i := len(s.links) - 1; i >= linksBefore; i-- {
			retErr = errors.Join(retErr, s.links[i].Close())
		}
		for i := len(s.closers) - 1; i >= closersBefore; i-- {
			retErr = errors.Join(retErr, s.closers[i].Close())
		}
		s.links, s.closers = s.links[:linksBefore], s.closers[:closersBefore]
		s.attachMechanism = mechanismBefore
	}()
	// cilium/ebpf first, because it is the well-trodden path and reports the
	// richest errors. It has two limits this agent runs into on ordinary
	// deployments, and the in-repo tracefs path below exists for both (D-03):
	//
	//   * OpenExecutable refuses a target with no execute bit, and Debian and
	//     Ubuntu package shared libraries 0644 (DPR-125);
	//   * its attach uses the perf uprobe PMU and falls back to tracefs only
	//     when the PMU is MISSING, never when creating it is refused — and the
	//     PMU refuses CAP_BPF+CAP_PERFMON, demanding CAP_SYS_ADMIN (DPR-126).
	//
	// Measured on a 0644 Debian libssl: the tracefs path attaches under CAP_PERFMON alone, so the capability
	// needs no privilege the agent does not already document.
	ex, exErr := link.OpenExecutable(lib.path)
	attach := func(sym string, prog *cebpf.Program, ret bool) error {
		if exErr == nil {
			var (
				l   link.Link
				err error
			)
			if ret {
				l, err = ex.Uretprobe(sym, prog, nil)
			} else {
				l, err = ex.Uprobe(sym, prog, nil)
			}
			if err == nil {
				s.links = append(s.links, l)
				s.attachMechanism = attachViaLibrary
				return nil
			}
			exErr = err
		}
		att, tErr := attachUprobeViaTracefs(lib.path, sym, prog, ret)
		if tErr != nil {
			// Both errors, because either alone misleads: the library's error
			// explains why the usual path was skipped, and the tracefs error is
			// why the fallback could not save it.
			return fmt.Errorf("attach %s %s in %q: cilium/ebpf: %v; tracefs: %w", lib.name, sym, lib.path, exErr, tErr)
		}
		s.closers = append(s.closers, att)
		s.attachMechanism = attachViaTracefs
		return nil
	}
	if err := attach(lib.writeSymbol, s.objs.ProbeSslWrite, false); err != nil {
		return err
	}
	if err := attach(lib.readSymbol, s.objs.ProbeSslReadEnter, false); err != nil {
		return err
	}
	if err := attach(lib.readSymbol, s.objs.ProbeSslReadExit, true); err != nil {
		return err
	}
	return nil
}

// attachScopedLibraries probes the TLS library of every scoped process that the
// agent is not already attached to, keyed by (device, inode) so one image
// shared by forty replicas is one probe.
func (s *liveL7Source) attachScopedLibraries(procRoot string, tgids map[uint32]struct{}) {
	if len(tgids) == 0 {
		return
	}
	s.attachScopedLibrariesFound(mappedTLSLibrariesForPIDs(procRoot, tgids, tlsLibraryNames()), time.Now(), s.attachTLSLibrary)
}

// attachScopedLibrariesFound keeps discovery separate from the attach seam so
// transient kernel attach failures can be tested without loading BPF programs.
func (s *liveL7Source) attachScopedLibrariesFound(libs []mappedTLSLibrary, now time.Time, attach func(tlsProbeLibrary) error) {
	if s.scopedLibs == nil {
		s.scopedLibs = make(map[string]struct{})
	}
	if s.scopedRetry == nil {
		s.scopedRetry = make(map[string]scopedAttachRetry)
	}
	seen := make(map[string]struct{}, len(libs))
	for _, lib := range libs {
		key := lib.Dev + ":" + strconv.FormatUint(lib.Ino, 10)
		seen[key] = struct{}{}
		if _, done := s.scopedLibs[key]; done {
			continue
		}
		if retry := s.scopedRetry[key]; now.Before(retry.next) {
			continue
		}
		probe := tlsProbeLibrary{
			name:        "scoped " + filepath.Base(lib.InContainer),
			path:        lib.Path,
			writeSymbol: "SSL_write",
			readSymbol:  "SSL_read",
		}
		if strings.Contains(filepath.Base(lib.InContainer), "gnutls") {
			probe.writeSymbol, probe.readSymbol = "gnutls_record_send", "gnutls_record_recv"
		}
		if err := attach(probe); err != nil {
			retry := s.scopedRetry[key]
			if retry.failures < 6 {
				retry.failures++
			}
			delay := scopedAttachRetryBase << (retry.failures - 1)
			if delay > scopedAttachRetryMax {
				delay = scopedAttachRetryMax
			}
			retry.next = now.Add(delay)
			s.scopedRetry[key] = retry
			s.scopedAttachFailures.Add(1)
			s.log.Warn("ebpf: could not attach to a scoped workload's TLS library",
				"library", lib.InContainer, "inode", lib.Ino, "retry_at", retry.next, "error", err)
			continue
		}
		s.scopedLibs[key] = struct{}{}
		delete(s.scopedRetry, key)
		s.log.Info("ebpf: attached to a scoped workload's own TLS library",
			"library", lib.InContainer, "inode", lib.Ino, "mechanism", s.attachMechanism)
	}
	// A vanished mapping can return later as a fresh attach attempt; stale
	// failure state must not grow without bound as scoped processes churn.
	for key := range s.scopedRetry {
		if _, present := seen[key]; !present {
			delete(s.scopedRetry, key)
		}
	}
}

func (s *liveL7Source) ScopedAttachFailures() uint64 { return s.scopedAttachFailures.Load() }

// syncScope materializes the allowlist into the kernel maps. pid: and
// cgroup: entries are stable; exe: entries are re-resolved against /proc —
// newly started processes of an opted-in binary are added and exited ones
// removed (only tgids owned by exe: entries are ever removed, so explicit
// pid: opt-ins persist).
func (s *liveL7Source) syncScope() error {
	procRoot := s.cfg.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	tgids, cgroups, err := resolveScope(s.scope, procRoot)
	if err != nil {
		return err
	}
	for id := range cgroups {
		if err := s.objs.ScopeCgroups.Put(id, uint8(1)); err != nil {
			return fmt.Errorf("ebpf: program scope cgroup %d: %w", id, err)
		}
	}
	// Static pid: entries (always present in tgids) plus current exe: matches.
	static := map[uint32]struct{}{}
	for _, e := range s.scope {
		if e.Kind == scopePID {
			static[e.PID] = struct{}{}
		}
	}
	next := map[uint32]struct{}{}
	for tgid := range tgids {
		if err := s.objs.ScopeTgids.Put(tgid, uint8(1)); err != nil {
			return fmt.Errorf("ebpf: program scope tgid %d: %w", tgid, err)
		}
		if _, isStatic := static[tgid]; !isStatic {
			next[tgid] = struct{}{}
		}
	}
	// DPR-127: attach to the library each SCOPED process actually mapped, not
	// only the one the node ships. A uprobe attaches to an inode and a container
	// brings its own libssl from its image, so probing the node's copy can never
	// fire for a containerized workload — which is exactly how a correctly
	// scoped capture stayed silent with zero attach failures.
	//
	// Done here rather than at startup because scope is re-resolved every 10s: a
	// workload that starts later joins scope, and its library gets probed then.
	// Failures are logged and counted, never fatal — one unreadable process must
	// not take down capture for the rest.
	// Cgroup-scoped workloads have no tgid in the map — the kernel matches them
	// by cgroup id — so their processes are enumerated here purely to find which
	// TLS libraries to probe.
	s.attachScopedLibraries(procRoot, pidsForScope(s.scope, tgids))

	// DPR-163: say what the scope MATCHED, not only when it failed. A capture
	// that is on, consented, correctly scoped and matching nothing looked
	// exactly like a capture that was working: l7_attach_failures 0,
	// l7_scope_sync_failures 0, l7_calls 0, and no way from outside to tell
	// which. The counts are logged when they change, so a scope that resolves
	// to zero processes is visible the moment it happens rather than inferred
	// from an absence.
	// !scopeLogged, or the FIRST sync would be silent whenever it resolved zero
	// — which is precisely the case an operator needs to see.
	if n := len(tgids); !s.scopeLogged || n != s.lastScopeTgids || len(cgroups) != s.lastScopeCgroups {
		s.log.Info("ebpf L7 scope resolved",
			"processes", n, "cgroups", len(cgroups),
			"libraries_attached", len(s.scopedLibs), "proc_root", procRoot)
		s.lastScopeTgids, s.lastScopeCgroups, s.scopeLogged = n, len(cgroups), true
	}

	// Exited exe-resolved processes leave scope (delete is idempotent).
	for tgid := range s.exePIDs {
		if _, still := next[tgid]; !still {
			if _, isStatic := static[tgid]; !isStatic {
				_ = s.objs.ScopeTgids.Delete(tgid)
			}
		}
	}
	s.exePIDs = next
	return nil
}

// hasExeEntries reports whether the allowlist needs periodic re-resolution.
func (s *liveL7Source) hasExeEntries() bool {
	for _, e := range s.scope {
		if e.Kind == scopeExe {
			return true
		}
	}
	return false
}

func (s *liveL7Source) L7Events(ctx context.Context) (<-chan L7Event, error) {
	ch := make(chan L7Event)
	if s.hasExeEntries() {
		// exe: allowlist entries track the BINARY, not a PID — re-resolve
		// while capture runs so restarts/new workers stay opted in.
		go func() {
			t := time.NewTicker(scopeRefreshInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					s.scopeRefresh.Refresh(s.syncScope) // transient /proc races retry next tick
				}
			}
		}()
	}
	go func() {
		defer close(ch)
		go func() {
			<-ctx.Done()
			_ = s.rd.Close()
		}()
		for {
			rec, err := s.rd.Read()
			if err != nil {
				return
			}
			// U-003/EBPF-002 boundary: decodeChunk redacts the ONLY copy of
			// the plaintext before anything downstream (parsers, buffers)
			// can retain it. rec.RawSample is kernel-owned and reused on
			// the next ring read; no other reference survives. The kernel
			// already withheld everything past the capture window.
			// FUZZ-006: recover per-record so a corrupt sample can never panic
			// the L7 decode loop and silently stop capture.
			ev, ok := s.decodeChunkSafely(rec.RawSample)
			if !ok {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case ch <- ev:
			}
		}
	}()
	return ch, nil
}

// decodeChunkSafely decodes one ring-buffer L7 sample, recovering from any
// panic (FUZZ-006). On a decode error or panic it counts a drop and returns
// ok=false so the read loop continues. The redaction boundary is unchanged:
// decodeChunk still redacts the only plaintext copy before this returns.
func (s *liveL7Source) decodeChunkSafely(sample []byte) (ev L7Event, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			s.drops.Add(1)
			ev, ok = L7Event{}, false
		}
	}()
	e, err := decodeChunkWithPolicy(sample, s.cfg.TenantID, s.cfg.L7CaptureRedaction, captureHeaderPolicy(s.cfg), s.streams)
	if err != nil {
		s.drops.Add(1)
		return L7Event{}, false
	}
	return e, true
}

func (s *liveL7Source) DropStats() DropStats {
	return DropStats{
		DecodeFailures:       s.drops.Load(),
		L7RingBufferFull:     percpuCounter(s.objs.DropCounters, l7DropRingBufferFull),
		L7ActiveReadFailures: percpuCounter(s.objs.DropCounters, l7DropActiveReadFailures),
		L7ScopeSyncFailures:  s.L7ScopeSyncFailures(),
	}
}

func (s *liveL7Source) Drops() uint64 { return s.DropStats().Total() }

func (s *liveL7Source) L7ScopeSyncFailures() uint64 {
	if s.scopeRefresh == nil {
		return 0
	}
	return s.scopeRefresh.Failures()
}

func (s *liveL7Source) L7ScopeSyncDegraded() bool {
	return s.scopeRefresh != nil && s.scopeRefresh.Degraded()
}

func (s *liveL7Source) L7ScopeSyncLastError() string {
	if s.scopeRefresh == nil {
		return ""
	}
	return s.scopeRefresh.LastError()
}

func (s *liveL7Source) Close() error {
	var err error
	if s.rd != nil {
		if closeErr := s.rd.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close TLS ring: %w", closeErr))
		}
	}
	for i, l := range s.links {
		if closeErr := l.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close TLS link %d: %w", i, closeErr))
		}
	}
	// A tracefs event outlives the process that created it, so a missed close
	// leaks a kernel-global name until the box reboots.
	for i, c := range s.closers {
		if closeErr := c.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("remove tracefs probe %d: %w", i, closeErr))
		}
	}
	return errors.Join(err, s.objs.Close())
}

// tlsProbeLibraries are the shared TLS objects to attach to: the
// PROBECTL_EBPF_LIBSSL override for OpenSSL-compatible stacks, then multi-arch
// discovery (ldconfig cache + per-arch candidates — U-015/EBPF-001; see
// libssl.go) for OpenSSL-compatible libssl and GnuTLS. hostRoot resolves
// discovery inside a mounted node filesystem for a containerized agent
// (l7_capture_host_root, DPR-124).
func tlsProbeLibraries(hostRoot string) ([]tlsProbeLibrary, error) {
	return discoverTLSProbeLibrariesDefault(os.Getenv("PROBECTL_EBPF_LIBSSL"), hostRoot)
}
