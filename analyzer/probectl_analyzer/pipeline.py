# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""Wires ingestion (MRT / RIS Live) → per-prefix monitoring → event emission."""

from __future__ import annotations

import ssl
import time
import urllib.parse
import urllib.request
from collections.abc import Iterable
from typing import BinaryIO

from .config import AnalyzerConfig
from .emit import EventSink
from .log import get_logger
from .monitor import PrefixMonitor
from .mrt import BGPRoute, stream_mrt
from .rislive import iter_updates
from .rpki import VRPSet, overlapping

_log = get_logger("probectl.analyzer.pipeline")


class _NoVRPRedirect(urllib.request.HTTPRedirectHandler):
    """An RPKI export is pinned to its configured endpoint, even on 30x."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_vrp(req: urllib.request.Request, timeout: float, context: ssl.SSLContext):
    # A private opener avoids mutating urllib's process-global opener. Supplying
    # our own HTTPSHandler preserves certificate verification through context.
    opener = urllib.request.build_opener(
        _NoVRPRedirect(), urllib.request.HTTPSHandler(context=context)
    )
    return opener.open(req, timeout=timeout)


def load_vrp(config: AnalyzerConfig) -> VRPSet | None:
    """Load the RPKI VRP set from a file or (optionally) a validator URL.

    A missing/unreachable source degrades to ``None`` (→ RPKI ``unknown``) rather
    than breaking analysis (docs/guardrails.md G7-10). The URL fetch validates
    TLS certificates (guardrail 12) and treats the response as untrusted. The
    export is streamed and reduced to the ROAs that overlap the monitored
    prefixes as it arrives (DPR-055): a full validator export (~100 MB, 600k
    ROAs) used to be materialized whole and OOM-killed the sidecar.
    """
    source = config.rpki_vrp_file or config.rpki_vrp_url
    if not source:
        return None
    keep = overlapping(p.prefix for p in config.monitored_prefixes)
    started = time.monotonic()
    _log.info(
        "loading RPKI VRP export",
        source=source,
        monitored_prefixes=len(config.monitored_prefixes),
    )
    try:
        if config.rpki_vrp_file:
            vrp = VRPSet.from_file(config.rpki_vrp_file, keep=keep)
        else:
            # ING-26 (G7-12): the VRP URL must be https. http:// is plaintext and
            # file:// turns the "URL" into a local-file read; refuse both unless
            # the operator explicitly opted in for local development.
            scheme = urllib.parse.urlparse(source).scheme.lower()
            if scheme != "https" and not config.rpki_vrp_allow_insecure:
                _log.warning(
                    "refusing insecure RPKI VRP source; only https is allowed "
                    "(set rpki_vrp_allow_insecure for local dev) — degrading to unknown",
                    source=source,
                    scheme=scheme,
                )
                return None
            ctx = ssl.create_default_context()
            req = urllib.request.Request(source, headers={"Accept": "application/json"})
            with _open_vrp(req, timeout=30, context=ctx) as resp:
                final_url = resp.geturl()
                if final_url is not None and final_url != req.full_url:
                    raise ValueError("RPKI VRP endpoint redirected; refusing untrusted destination")
                vrp = VRPSet.from_stream(resp, keep=keep)
    except Exception as err:  # degrade gracefully on any fetch/parse failure
        _log.warning("RPKI VRP load failed; degrading to unknown", source=source, error=str(err))
        return None
    _log.info(
        "RPKI VRP export loaded",
        source=source,
        roas_scanned=vrp.scanned,
        roas_kept=len(vrp),
        seconds=round(time.monotonic() - started, 1),
    )
    return vrp


class Analyzer:
    """Feeds observed routes through the monitor and emits the resulting events."""

    def __init__(self, config: AnalyzerConfig, sink: EventSink, vrp: VRPSet | None = None):
        self._config = config
        self._sink = sink
        self._monitor = PrefixMonitor(config, vrp)
        self._log = get_logger("probectl.analyzer")

    @property
    def suppressed(self) -> int:
        """Repeat anomalies dropped by the suppression window (DPR-056)."""
        return self._monitor.suppressed

    def process_routes(self, routes: Iterable[BGPRoute]) -> int:
        count = 0
        for route in routes:
            for event in self._monitor.observe(route):
                self._sink.emit(event)
                count += 1
                self._log.info(
                    "bgp event",
                    event_type=event.event_type.value,
                    prefix=event.prefix,
                    severity=event.severity.value,
                    rpki=event.rpki_status.value,
                )
        return count

    def process_mrt(self, fp: BinaryIO) -> int:
        return self.process_routes(stream_mrt(fp))

    def process_ris_replay(self, lines: Iterable[str]) -> int:
        return self.process_routes(
            iter_updates(lines, memory_bytes=self._config.ris_message_memory_bytes)
        )
