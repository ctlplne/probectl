# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Per-prefix AS-path monitoring and origin/hijack/leak detection.

Detections are *signals*, not verdicts (docs/guardrails.md G7-9): each carries a
confidence in [0, 1] and a severity, and the rules are deliberately simple and
tunable. The monitor is fed normalized :class:`BGPRoute` observations from either
the MRT parser or RIS Live, so the source is irrelevant to detection.
"""

from __future__ import annotations

import ipaddress
import time

from .config import AnalyzerConfig, MonitoredPrefix
from .events import BGPEvent, EventType, RPKIStatus, Severity
from .log import get_logger
from .mrt import BGPRoute
from .rpki import VRPSet

# Upper bound on remembered (prefix, kind, detail) keys for repeat suppression.
_MAX_SUPPRESSION_KEYS = 100_000
# A forged future timestamp must not freeze a prefix's baseline indefinitely.
_MAX_FUTURE_SKEW_NS = 5 * 60 * 1_000_000_000

_Net = ipaddress.IPv4Network | ipaddress.IPv6Network


class PrefixMonitor:
    """Tracks the origin/path baseline per observed prefix and emits events when a
    monitored prefix (or a more-specific of one) deviates."""

    def __init__(self, config: AnalyzerConfig, vrp: VRPSet | None = None):
        self._config = config
        self._log = get_logger("probectl.analyzer.monitor")
        self._vrp = vrp
        self._monitored: list[tuple[_Net, MonitoredPrefix]] = [
            (mp.network, mp) for mp in config.monitored_prefixes
        ]
        self._origin: dict[str, int] = {}
        self._path: dict[str, list[int]] = {}
        self._latest_timestamp_ns: dict[str, int] = {}
        self.discarded_stale = 0
        self.discarded_future = 0
        # DPR-056: repeat suppression. Keyed by (prefix, kind, detail); the
        # value is the data time (ns) of the last emitted event for that key.
        self._suppress_ns = int(config.event_suppression_seconds * 1_000_000_000)
        self._last_emitted: dict[tuple[str, str, object], int] = {}
        self.suppressed = 0

    def _match(self, prefix: str) -> MonitoredPrefix | None:
        """Return the most-specific monitored prefix that covers ``prefix``."""
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return None
        best: MonitoredPrefix | None = None
        best_len = -1
        for mon_net, mp in self._monitored:
            if mon_net.version != net.version:
                continue
            if net.prefixlen >= mon_net.prefixlen and net.subnet_of(mon_net):  # type: ignore[arg-type]
                if mon_net.prefixlen > best_len:
                    best, best_len = mp, mon_net.prefixlen
        return best

    def _suppress(self, key: tuple[str, str, object], now_ns: int) -> bool:
        """True when an equal anomaly was emitted less than the window ago.

        The window is measured in data time (the route's timestamp), so MRT
        replays and live streams behave the same. A first sighting, a sighting
        after the window is emitted. Older observations are discarded before
        this suppression gate so they cannot reset the window or baseline.
        """
        if self._suppress_ns <= 0:
            return False
        last = self._last_emitted.get(key)
        if last is not None and 0 <= now_ns - last < self._suppress_ns:
            self.suppressed += 1
            return True
        if len(self._last_emitted) >= _MAX_SUPPRESSION_KEYS:
            # Bounded memory on a hostile or enormous feed: drop expired keys,
            # and if nothing expired, start over (worst case: one extra event).
            self._last_emitted = {
                k: t for k, t in self._last_emitted.items() if now_ns - t < self._suppress_ns
            }
            if len(self._last_emitted) >= _MAX_SUPPRESSION_KEYS:
                self._last_emitted.clear()
        self._last_emitted[key] = now_ns
        return False

    def observe(self, route: BGPRoute) -> list[BGPEvent]:
        emitted = self._observe(route)
        if not emitted:
            return []
        now_ns = route.event_time_unix_nano or time.time_ns()
        kept: list[BGPEvent] = []
        for event in emitted:
            detail: object = event.new_origin_asn
            if event.event_type == EventType.POSSIBLE_LEAK:
                detail = tuple(a for a in route.transit_asns if a in self._match_no_transit(event))
            if not self._suppress((event.prefix, event.event_type.value, detail), now_ns):
                kept.append(event)
        return kept

    def _match_no_transit(self, event: BGPEvent) -> set[int]:
        mp = self._match(event.prefix)
        return set(mp.no_transit) if mp else set()

    def _observe(self, route: BGPRoute) -> list[BGPEvent]:
        mp = self._match(route.prefix)
        if mp is None:
            return []

        # No unique origin is proved by an empty/set/confed-only path or an
        # unreconstructed AS_TRANS. Preserve the observation in its adapter,
        # but never poison the baseline or claim an origin/RPKI verdict.
        if not route.origin_known:
            return []

        stamp = route.event_time_unix_nano
        latest = self._latest_timestamp_ns.get(route.prefix)
        # A missing timestamp is usable until this prefix has a dated baseline;
        # after that it cannot prove that it is newer. Equal timestamps retain
        # the existing arrival-order behavior for simultaneous peer reports.
        if stamp < 0 or (latest is not None and (stamp == 0 or stamp < latest)):
            self.discarded_stale += 1
            self._log_discard("stale", route.prefix, self.discarded_stale)
            return []
        if stamp > time.time_ns() + _MAX_FUTURE_SKEW_NS:
            self.discarded_future += 1
            self._log_discard("future", route.prefix, self.discarded_future)
            return []

        origin = route.origin_asn
        path = list(route.as_path)
        rpki = self._vrp.validate(route.prefix, origin) if self._vrp else RPKIStatus.UNKNOWN
        exact = ipaddress.ip_network(route.prefix, strict=False) == mp.network
        expected = set(mp.expected_origins)

        events: list[BGPEvent] = []
        prior = self._origin.get(route.prefix)
        prior_path = self._path.get(route.prefix, [])

        # Origin change: the origin AS for this prefix differs from the last sighting.
        if prior is not None and prior != origin:
            events.append(
                self._event(
                    mp,
                    route,
                    EventType.ORIGIN_CHANGE,
                    Severity.WARNING,
                    0.7,
                    rpki,
                    new_origin=origin,
                    old_origin=prior,
                    new_path=path,
                    old_path=prior_path,
                    message=f"origin for {route.prefix} changed AS{prior} -> AS{origin}",
                )
            )

        # Possible hijack: an origin outside the configured allow-list announced
        # this prefix (a more-specific is higher-confidence sub-prefix hijack).
        if expected and origin not in expected:
            events.append(
                self._event(
                    mp,
                    route,
                    EventType.POSSIBLE_HIJACK,
                    Severity.CRITICAL,
                    0.9 if not exact else 0.85,
                    rpki,
                    new_origin=origin,
                    new_path=path,
                    message=(
                        f"{'sub-prefix ' if not exact else ''}{route.prefix} announced by "
                        f"unexpected AS{origin} (expected {sorted(expected)})"
                    ),
                )
            )

        # Possible leak: an AS that must not transit this prefix appears mid-path.
        transit = set(route.transit_asns)
        leaked = sorted(transit.intersection(mp.no_transit))
        if leaked:
            events.append(
                self._event(
                    mp,
                    route,
                    EventType.POSSIBLE_LEAK,
                    Severity.WARNING,
                    0.6,
                    rpki,
                    new_origin=origin,
                    new_path=path,
                    message=f"{route.prefix} path transits no-transit AS {leaked}",
                )
            )

        # RPKI-invalid announcement (RFC 6811).
        if rpki == RPKIStatus.INVALID:
            events.append(
                self._event(
                    mp,
                    route,
                    EventType.RPKI_INVALID,
                    Severity.WARNING,
                    0.8,
                    rpki,
                    new_origin=origin,
                    new_path=path,
                    message=f"{route.prefix} from AS{origin} is RPKI-invalid",
                )
            )

        self._origin[route.prefix] = origin
        self._path[route.prefix] = path
        if stamp > 0:
            self._latest_timestamp_ns[route.prefix] = stamp
        return events

    def _log_discard(self, reason: str, prefix: str, count: int) -> None:
        # Hostile feeds must not turn a refusal into unbounded log volume.
        if count & (count - 1) == 0:
            self._log.warning(
                "discarded BGP route with untrusted timestamp",
                tenant_id=self._config.tenant_id,
                prefix=prefix,
                reason=reason,
                discarded=count,
            )

    def _event(
        self,
        mp: MonitoredPrefix,
        route: BGPRoute,
        etype: EventType,
        severity: Severity,
        confidence: float,
        rpki: RPKIStatus,
        *,
        new_origin: int = 0,
        old_origin: int = 0,
        new_path: list[int] | None = None,
        old_path: list[int] | None = None,
        message: str = "",
    ) -> BGPEvent:
        return BGPEvent(
            tenant_id=self._config.tenant_id,
            event_type=etype,
            prefix=route.prefix,
            new_origin_asn=new_origin,
            old_origin_asn=old_origin,
            new_as_path=new_path or [],
            old_as_path=old_path or [],
            expected_origins=list(mp.expected_origins),
            rpki_status=rpki,
            severity=severity,
            confidence=confidence,
            # DPR-294: the collector the source named (RIS Live) wins over the
            # configured label, which for RIS Live is only a subscription filter.
            collector=route.collector or self._config.collector,
            peer_asn=route.peer_asn,
            peer_address=route.peer_address,
            message=message,
            detected_at_unix_nano=route.event_time_unix_nano,
        )
