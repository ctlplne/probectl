# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

"""U-094: coverage for the core paths the original suite skipped — the CLI
entry point end-to-end, the RPKI VRP URL fetch (success + graceful degrade),
the JSONL sink contract, and the RIS Live client's subscribe/reconnect logic.
"""

from __future__ import annotations

import io
import json
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from probectl_analyzer.__main__ import main
from probectl_analyzer.config import AnalyzerConfig
from probectl_analyzer.emit import JsonlSink
from probectl_analyzer.events import BGPEvent, EventType, RPKIStatus, Severity
from probectl_analyzer.pipeline import load_vrp
from probectl_analyzer.rislive import RISLiveClient

HIJACK_MESSAGE = {
    "type": "ris_message",
    "data": {
        "type": "UPDATE",
        "timestamp": 1700000000.0,
        "peer": "192.0.2.1",
        "peer_asn": "64511",
        "host": "rrc00",
        "path": [64511, 64500, 65551],  # origin 65551 != expected 64496
        "announcements": [{"next_hop": "192.0.2.1", "prefixes": ["192.0.2.0/24"]}],
        "withdrawals": [],
    },
}


def write_config(tmp_path, **overrides):
    cfg = {
        "tenant_id": "t-test",
        "monitored_prefixes": [{"prefix": "192.0.2.0/24", "expected_origins": [64496]}],
    }
    cfg.update(overrides)
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return str(p)


# ── CLI end-to-end (replay source → JSONL out) ──────────────────────────────


def test_cli_replay_writes_events(tmp_path):
    replay = tmp_path / "capture.jsonl"
    replay.write_text(json.dumps(HIJACK_MESSAGE) + "\n", encoding="utf-8")
    out = tmp_path / "events.jsonl"

    rc = main(["--config", write_config(tmp_path), "--replay", str(replay), "--out", str(out)])

    assert rc == 0
    lines = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert lines, "an unexpected-origin announcement must emit at least one event"
    assert any(ev["prefix"] == "192.0.2.0/24" for ev in lines)
    assert all(ev["tenant_id"] == "t-test" for ev in lines), "every event is tenant-stamped"


def test_live_subscription_keeps_tenant_prefixes_local(tmp_path, monkeypatch):
    """Same public feed, identical outbound subscriptions, tenant-local events."""
    blue = json.loads(json.dumps(HIJACK_MESSAGE))
    blue["data"]["announcements"][0]["prefixes"] = ["198.51.100.0/24"]
    subscriptions = []

    def messages(client):
        subscriptions.append([json.loads(m) for m in client._subscribe_messages()])
        yield json.dumps(HIJACK_MESSAGE)
        yield json.dumps(blue)

    monkeypatch.setattr(RISLiveClient, "messages", messages)
    for tenant, prefix in [("red", "192.0.2.0/24"), ("blue", "198.51.100.0/24")]:
        out = tmp_path / f"{tenant}.jsonl"
        cfg = write_config(
            tmp_path,
            tenant_id=tenant,
            collector="rrc00.ripe.net",
            monitored_prefixes=[{"prefix": prefix, "expected_origins": [64496]}],
        )
        assert main(["--config", cfg, "--ris-live", "--out", str(out)]) == 0
        events = [json.loads(line) for line in out.read_text().splitlines()]
        assert events
        assert {e["tenant_id"] for e in events} == {tenant}
        assert {e["prefix"] for e in events} == {prefix}
    expected = [{"type": "ris_subscribe", "data": {"type": "UPDATE", "host": "rrc00.ripe.net"}}]
    assert subscriptions == [expected, expected], "tenant prefixes must never be sent upstream"


def test_cli_requires_a_source(tmp_path):
    with pytest.raises(SystemExit):
        main(["--config", write_config(tmp_path)])  # no --mrt/--replay/--ris-live


# ── RPKI VRP loading via URL (success + degrade, guardrail 10) ──────────────


class _FakeResponse:
    def __init__(self, body: bytes, final_url: str | None = None):
        self._body = body
        self._final_url = final_url

    def geturl(self) -> str | None:
        return self._final_url

    def read(self, amt: int | None = -1) -> bytes:
        # http.client.HTTPResponse.read(amt): the streaming loader reads in chunks.
        if amt is None or amt < 0:
            out, self._body = self._body, b""
        else:
            out, self._body = self._body[:amt], self._body[amt:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_load_vrp_from_url(monkeypatch, tmp_path):
    body = json.dumps(
        {"roas": [{"prefix": "192.0.2.0/24", "asn": "AS64496", "maxLength": 24}]}
    ).encode()
    monkeypatch.setattr(
        "probectl_analyzer.pipeline._open_vrp",
        lambda req, timeout, context: _FakeResponse(body),
    )
    cfg = AnalyzerConfig.from_file(write_config(tmp_path, rpki_vrp_url="https://rpki.example/vrp"))
    vrp = load_vrp(cfg)
    assert vrp is not None and len(vrp) == 1


def test_load_vrp_url_failure_degrades_to_none(monkeypatch, tmp_path):
    def boom(req, timeout, context):
        raise OSError("validator unreachable")

    monkeypatch.setattr("probectl_analyzer.pipeline._open_vrp", boom)
    cfg = AnalyzerConfig.from_file(write_config(tmp_path, rpki_vrp_url="https://rpki.example/vrp"))
    assert load_vrp(cfg) is None, "a down validator must degrade to unknown, not break analysis"


def test_load_vrp_no_source_is_none(tmp_path):
    assert load_vrp(AnalyzerConfig.from_file(write_config(tmp_path))) is None


def _recording_urlopen(calls):
    body = json.dumps(
        {"roas": [{"prefix": "192.0.2.0/24", "asn": "AS64496", "maxLength": 24}]}
    ).encode()

    def fake(req, timeout, context):
        calls.append(getattr(req, "full_url", str(req)))
        return _FakeResponse(body)

    return fake


def test_load_vrp_refuses_file_url_without_fetching(monkeypatch, tmp_path):
    # ING-26: a file:// "URL" would read a local path through the fetcher — it
    # must be refused BEFORE any urlopen (not merely degrade after a failed read).
    calls: list[str] = []
    monkeypatch.setattr("probectl_analyzer.pipeline._open_vrp", _recording_urlopen(calls))
    cfg = AnalyzerConfig.from_file(write_config(tmp_path, rpki_vrp_url="file:///etc/passwd"))
    assert load_vrp(cfg) is None
    assert calls == [], "a file:// source must be refused without opening it"


def test_load_vrp_refuses_http_url_without_fetching(monkeypatch, tmp_path):
    # ING-26: plaintext http:// is refused (only https by default), never fetched.
    calls: list[str] = []
    monkeypatch.setattr("probectl_analyzer.pipeline._open_vrp", _recording_urlopen(calls))
    cfg = AnalyzerConfig.from_file(write_config(tmp_path, rpki_vrp_url="http://rpki.example/vrp"))
    assert load_vrp(cfg) is None
    assert calls == [], "a plaintext http:// source must be refused without opening it"


def test_load_vrp_allows_insecure_only_with_flag(monkeypatch, tmp_path):
    # ING-26: the explicit local-dev flag opts an http:// source back in.
    body = json.dumps(
        {"roas": [{"prefix": "192.0.2.0/24", "asn": "AS64496", "maxLength": 24}]}
    ).encode()
    monkeypatch.setattr(
        "probectl_analyzer.pipeline._open_vrp",
        lambda req, timeout, context: _FakeResponse(body),
    )
    cfg = AnalyzerConfig.from_file(
        write_config(tmp_path, rpki_vrp_url="http://rpki.example/vrp", rpki_vrp_allow_insecure=True)
    )
    vrp = load_vrp(cfg)
    assert vrp is not None and len(vrp) == 1


@pytest.mark.parametrize(
    "value",
    ["false", "0", 0, 1, None, [], {}],
)
def test_rpki_insecure_override_requires_json_boolean(value):
    with pytest.raises(ValueError, match="rpki_vrp_allow_insecure"):
        AnalyzerConfig.from_dict({"tenant_id": "t-test", "rpki_vrp_allow_insecure": value})


def test_rpki_insecure_override_accepts_json_booleans():
    for value in (True, False):
        cfg = AnalyzerConfig.from_dict({"tenant_id": "t-test", "rpki_vrp_allow_insecure": value})
        assert cfg.rpki_vrp_allow_insecure is value


@pytest.mark.parametrize(
    "destination",
    [
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
        "https://127.0.0.1/private",
        "https://other.example/vrp.json",
    ],
)
def test_load_vrp_rejects_redirected_final_source(monkeypatch, tmp_path, destination):
    body = json.dumps(
        {"roas": [{"prefix": "192.0.2.0/24", "asn": "AS64496", "maxLength": 24}]}
    ).encode()

    def fake(req, timeout, context):
        return _FakeResponse(body, destination)

    # The baseline calls urlopen directly; the fixed version uses a private
    # opener. Patching both keeps this proof local and network-free either way.
    monkeypatch.setattr("probectl_analyzer.pipeline.urllib.request.urlopen", fake)
    monkeypatch.setattr("probectl_analyzer.pipeline._open_vrp", fake, raising=False)
    cfg = AnalyzerConfig.from_file(write_config(tmp_path, rpki_vrp_url="https://rpki.example/vrp"))
    assert load_vrp(cfg) is None


def test_load_vrp_does_not_follow_local_redirect(tmp_path):
    paths: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            if self.path == "/vrp":
                self.send_response(307)
                self.send_header("Location", "/private")
                self.end_headers()
                return
            body = b'{"roas":[{"prefix":"192.0.2.0/24","asn":"AS64496","maxLength":24}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        port = server.server_address[1]
        cfg = AnalyzerConfig.from_file(
            write_config(
                tmp_path,
                rpki_vrp_url=f"http://127.0.0.1:{port}/vrp",
                rpki_vrp_allow_insecure=True,
            )
        )
        assert load_vrp(cfg) is None
        assert paths == ["/vrp"]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


# ── JSONL sink contract (one event per line, flushed) ───────────────────────


def test_jsonl_sink_writes_one_line_per_event():
    buf = io.StringIO()
    sink = JsonlSink(buf)
    ev = BGPEvent(
        tenant_id="t-test",
        event_type=EventType.POSSIBLE_HIJACK,
        prefix="192.0.2.0/24",
        severity=Severity.CRITICAL,
        rpki_status=RPKIStatus.UNKNOWN,
        message="test",
    )
    sink.emit(ev)
    sink.emit(ev)
    lines = buf.getvalue().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["prefix"] == "192.0.2.0/24"


# ── RIS Live client: subscriptions + the reconnect/backoff loop ─────────────


def test_subscribe_messages_with_host():
    msgs = [json.loads(m) for m in RISLiveClient(host="rrc00")._subscribe_messages()]
    assert msgs == [{"type": "ris_subscribe", "data": {"type": "UPDATE", "host": "rrc00"}}]


def test_subscribe_messages_firehose_without_prefixes():
    msgs = [json.loads(m) for m in RISLiveClient()._subscribe_messages()]
    assert len(msgs) == 1
    assert "prefix" not in msgs[0]["data"]


class _FakeWS:
    """One connection: accepts subscriptions, yields canned messages, then EOF."""

    def __init__(self, messages):
        self._messages = messages
        self.sent = []

    def send(self, m):
        self.sent.append(m)

    def __iter__(self):
        return iter(self._messages)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_messages_reconnects_with_backoff(monkeypatch):
    """First connect dies mid-stream; the client backs off and reconnects."""
    raw = json.dumps(HIJACK_MESSAGE)
    attempts = []

    def fake_connect(url):
        attempts.append(url)
        if len(attempts) == 1:
            raise ConnectionError("first attempt refused")
        return _FakeWS([raw, raw])

    fake_mod = types.ModuleType("websockets")
    fake_sync = types.ModuleType("websockets.sync")
    fake_client = types.ModuleType("websockets.sync.client")
    fake_client.connect = fake_connect
    fake_mod.sync = fake_sync
    fake_sync.client = fake_client
    monkeypatch.setitem(sys.modules, "websockets", fake_mod)
    monkeypatch.setitem(sys.modules, "websockets.sync", fake_sync)
    monkeypatch.setitem(sys.modules, "websockets.sync.client", fake_client)

    naps = []
    monkeypatch.setattr("probectl_analyzer.rislive.time.sleep", lambda s: naps.append(s))

    client = RISLiveClient(url="wss://example.test/ris", max_backoff=4.0)
    it = client.messages()
    assert next(it) == raw
    assert next(it) == raw
    assert len(attempts) == 2, "must reconnect after the refused first attempt"
    assert naps == [1.0], "one backoff nap after the first failure"
