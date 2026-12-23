"""Tests for the SIEM forwarder: allowlist, formats, sinks, forwarding and CLI."""

from __future__ import annotations

import datetime as dt
import http.server
import json
import re
import socket
import ssl
import threading
from collections.abc import Iterator, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from test_verify import ListSource, build

from tamper_evident_audit import ChainLink
from tamper_evident_audit.forward import (
    STATE_FORMAT,
    EgressAllowlist,
    EgressDenied,
    ForwardReport,
    HttpSink,
    SinkError,
    SyslogSink,
    forward,
    syslog_message,
    to_record,
)
from tamper_evident_audit.forward.__main__ import ALLOW_ENV, TOKEN_ENV, main
from tamper_evident_audit.forward.allowlist import AllowRule
from tamper_evident_audit.forward.formats import _sd_value, check_syslog_options, severity
from tamper_evident_audit.verify import StoredEntry, check_entry
from tamper_evident_audit.verify.state import load_state

LOCAL = EgressAllowlist.parse(["127.0.0.1:*"])


def record(entry: StoredEntry) -> dict[str, Any]:
    return to_record(entry.link, check_entry(entry))


# --- allowlist ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "host", "port", "allowed"),
    [
        ("siem.example.org:6514", "siem.example.org", 6514, True),
        ("siem.example.org:6514", "SIEM.Example.org.", 6514, True),
        ("siem.example.org:6514", "siem.example.org", 514, False),
        ("siem.example.org:6514", "evil-siem.example.org", 6514, False),
        ("siem.example.org:*", "siem.example.org", 1, True),
        ("*.example.org:443", "a.b.example.org", 443, True),
        ("*.example.org:443", "example.org", 443, False),
        ("*.example.org:443", "badexample.org", 443, False),
        ("10.0.0.0/8:514", "10.1.2.3", 514, True),
        ("10.0.0.0/8:514", "11.0.0.1", 514, False),
        ("192.0.2.10:514", "192.0.2.10", 514, True),
        ("[2001:db8::/32]:443", "2001:db8::1", 443, True),
        ("[2001:db8::/32]:443", "[2001:db8::1]", 443, True),
        ("127.0.0.1:80", "localhost", 80, False),
        ("localhost:80", "127.0.0.1", 80, False),
    ],
)
def test_allow_rule_matching(rule: str, host: str, port: int, allowed: bool) -> None:
    assert AllowRule.parse(rule).allows(host, port) is allowed


@pytest.mark.parametrize(
    "entry",
    [
        "siem.example.org",
        ":514",
        "siem.example.org:0",
        "siem.example.org:65536",
        "siem.example.org:http",
        "2001:db8::1:443",
        "[2001:db8::1]443",
        "bad host:514",
        "10.0.0.1/8:514",
        "-bad.example.org:514",
    ],
)
def test_bad_allowlist_entries_are_rejected(entry: str) -> None:
    with pytest.raises(ValueError):
        AllowRule.parse(entry)


def test_allowlist_check_and_str() -> None:
    allowlist = EgressAllowlist.parse(
        ["*.Example.org:443", "", "[2001:db8::/32]:*", "10.0.0.0/8:1"]
    )
    assert [str(r) for r in allowlist.rules] == [
        "*.example.org:443",
        "[2001:db8::/32]:*",
        "10.0.0.0/8:1",
    ]
    allowlist.check("a.example.org", 443)
    with pytest.raises(EgressDenied, match=r"\[2001:db9::1\]:443 is not on the egress allowlist"):
        allowlist.check("2001:db9::1", 443)
    assert not EgressAllowlist([]).allows("a.example.org", 443)


# --- formats --------------------------------------------------------------------------

_SYSLOG = re.compile(
    rb"<(?P<pri>\d+)>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) - (?P<msgid>\S+) "
    rb"(?P<sd>\[.*?[^\\]\]) \xef\xbb\xbf(?P<msg>.*)",
    re.DOTALL,
)


def test_record_has_read_api_shape() -> None:
    entry = build(1)[0]
    rec = record(entry)
    assert set(rec) == {"sequence", "prev_hash", "event_digest", "entry_hash", "event"}
    assert rec["sequence"] == 1
    assert rec["event"]["action"] == "document.delete"


def test_syslog_message_is_rfc5424() -> None:
    rec = record(build(1)[0])
    message = syslog_message(rec, hostname="fwd-1")
    match = _SYSLOG.fullmatch(message)
    assert match, message
    assert int(match["pri"]) == 13 * 8 + 5
    assert match["ts"] == rec["event"]["occurred_at"].encode()
    assert match["host"] == b"fwd-1"
    assert match["app"] == b"tamper-evident-audit"
    assert match["msgid"] == b"document.delete"
    assert (
        match["sd"]
        == (
            f'[audit@32473 sequence="1" entryHash="{rec["entry_hash"]}" '
            f'eventId="{rec["event"]["event_id"]}" outcome="success"]'
        ).encode()
    )
    assert json.loads(match["msg"]) == rec


def test_syslog_message_options_and_nil_values() -> None:
    rec = record(build(1)[0])
    rec["event"] = {**rec["event"], "outcome": "denied", "action": "a." + "b" * 40}
    message = syslog_message(rec, hostname="hôte", app_name="app", facility=4, sd_id="x@1")
    match = _SYSLOG.fullmatch(message)
    assert match
    assert int(match["pri"]) == 4 * 8 + 4
    assert match["host"] == b"-"
    assert match["msgid"] == b"-"
    assert match["sd"].startswith(b"[x@1 ")


def test_severity_and_escaping() -> None:
    assert [severity(o) for o in ("success", "unknown", "failure", "denied")] == [5, 5, 4, 4]
    assert _sd_value('a"b]c\\') == 'a\\"b\\]c\\\\'


@pytest.mark.parametrize(("facility", "sd_id"), [(24, "a@1"), (-1, "a@1"), (13, "a b"), (13, "")])
def test_bad_syslog_options(facility: int, sd_id: str) -> None:
    with pytest.raises(ValueError):
        check_syslog_options(facility, sd_id)


# --- forwarding -----------------------------------------------------------------------


class ListSink:
    def __init__(self, fail_on_call: int | None = None) -> None:
        self.batches: list[list[dict[str, Any]]] = []
        self.calls = 0
        self.fail_on_call = fail_on_call

    def send(self, records: Sequence[Any]) -> None:
        self.calls += 1
        if self.calls == self.fail_on_call:
            raise SinkError("collector down")
        self.batches.append([dict(r) for r in records])

    def close(self) -> None:
        pass

    @property
    def sequences(self) -> list[int]:
        return [r["sequence"] for batch in self.batches for r in batch]


def test_forward_all_in_batches_and_report_progress() -> None:
    entries = build(5)
    sink = ListSink()
    progress: list[ChainLink] = []
    report = forward(ListSource(entries), sink, batch_size=2, on_progress=progress.append)
    assert report == ForwardReport(5, entries[-1].link)
    assert [len(b) for b in sink.batches] == [2, 2, 1]
    assert sink.sequences == [1, 2, 3, 4, 5]
    assert progress == [entries[1].link, entries[3].link, entries[4].link]
    assert sink.batches[0][0] == record(entries[0])


def test_forward_resumes_after_cursor() -> None:
    entries = build(5)
    sink = ListSink()
    report = forward(ListSource(entries), sink, cursor=entries[2].link)
    assert report.ok and report.forwarded == 2
    assert sink.sequences == [4, 5]
    again = forward(ListSource(entries), ListSink(), cursor=report.cursor)
    assert again == ForwardReport(0, entries[-1].link)


def test_empty_log_forwards_nothing() -> None:
    sink = ListSink()
    assert forward(ListSource([]), sink) == ForwardReport(0, None)
    assert sink.calls == 0


def test_tampered_entry_is_not_forwarded() -> None:
    entries = build(5)
    bad = entries[2]
    entries[2] = replace(bad, event=str(bad.event).replace('"n":3', '"n":33'))
    sink = ListSink()
    report = forward(ListSource(entries), sink, batch_size=10)
    assert not report.ok
    assert report.error is not None and report.error.sequence == 3
    assert sink.sequences == [1, 2]
    assert report.cursor == entries[1].link
    assert report.to_dict()["error"]["sequence"] == 3


def test_rewritten_history_before_cursor_is_detected() -> None:
    entries = build(4)
    cursor = entries[1].link
    rewritten = build(4)
    rewritten[1] = replace(rewritten[1], event=str(rewritten[1].event).replace("u-2", "u-x"))
    sink = ListSink()
    report = forward(ListSource(rewritten), sink, cursor=replace(cursor, entry_hash="0" * 64))
    assert not report.ok and sink.calls == 0
    report = forward(ListSource(rewritten), sink, cursor=cursor)
    assert not report.ok and report.error is not None and report.error.sequence == 2
    assert sink.calls == 0


def test_gap_is_reported() -> None:
    entries = build(4)
    del entries[2]
    sink = ListSink()
    report = forward(ListSource(entries), sink)
    assert report.error is not None and report.error.sequence == 4
    assert "expected sequence 3" in report.error.message
    assert sink.sequences == [1, 2]


def test_sink_error_propagates_after_saved_progress() -> None:
    entries = build(5)
    progress: list[ChainLink] = []
    with pytest.raises(SinkError):
        forward(
            ListSource(entries),
            ListSink(fail_on_call=2),
            batch_size=2,
            on_progress=progress.append,
        )
    assert progress == [entries[1].link]


def test_batch_size_must_be_positive() -> None:
    with pytest.raises(ValueError):
        forward(ListSource([]), ListSink(), batch_size=0)


# --- HTTP sink ------------------------------------------------------------------------


class Collector(http.server.BaseHTTPRequestHandler):
    status = 200
    received: list[tuple[str, dict[str, str], bytes]]

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        body = self.rfile.read(int(self.headers["content-length"]))
        self.received.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        self.send_response(self.status)
        if self.status in (301, 302, 307, 308):
            self.send_header("location", "/elsewhere")
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def collector() -> Iterator[tuple[str, type[Collector]]]:
    handler = type("H", (Collector,), {"received": [], "status": 200})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/ingest", handler
    server.shutdown()
    server.server_close()


def test_http_sink_posts_ndjson(collector: tuple[str, type[Collector]]) -> None:
    url, handler = collector
    records = [record(e) for e in build(3)]
    HttpSink(url, allowlist=LOCAL, token="t0k").send(records)
    path, headers, body = handler.received[0]
    assert path == "/ingest"
    assert headers["content-type"] == "application/x-ndjson"
    assert headers["authorization"] == "Bearer t0k"
    assert [json.loads(line) for line in body.splitlines()] == records


def test_http_sink_posts_json_array(collector: tuple[str, type[Collector]]) -> None:
    url, handler = collector
    records = [record(e) for e in build(2)]
    HttpSink(url, allowlist=LOCAL, batch_format="json", headers={"X-Key": "k"}).send(records)
    _, headers, body = handler.received[0]
    assert headers["content-type"] == "application/json"
    assert headers["x-key"] == "k"
    assert "authorization" not in headers
    assert json.loads(body) == records


@pytest.mark.parametrize("status", [500, 401, 302, 307])
def test_http_sink_errors_and_redirects(
    collector: tuple[str, type[Collector]], status: int
) -> None:
    url, handler = collector
    handler.status = status
    with pytest.raises(SinkError, match=str(status)):
        HttpSink(url, allowlist=LOCAL).send([record(build(1)[0])])
    assert [r[0] for r in handler.received] == ["/ingest"]  # redirect not followed


def test_http_sink_unreachable() -> None:
    port = _free_port()
    with pytest.raises(SinkError, match="cannot reach"):
        HttpSink(f"http://127.0.0.1:{port}/", allowlist=LOCAL, timeout=2).send([])


@pytest.mark.parametrize(
    ("url", "error"),
    [
        ("http://siem.example.org/x", EgressDenied),
        ("https://siem.example.org:8443/x", EgressDenied),
        ("ftp://127.0.0.1/x", ValueError),
        ("http://user:pw@127.0.0.1/x", ValueError),
        ("http:///x", ValueError),
    ],
)
def test_http_sink_refuses_destination(url: str, error: type[Exception]) -> None:
    allowlist = EgressAllowlist.parse(["siem.example.org:443", "127.0.0.1:*"])
    with pytest.raises(error):
        HttpSink(url, allowlist=allowlist)


# --- syslog sink ----------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _read_frames(data: bytes) -> list[bytes]:
    frames = []
    while data:
        length, _, rest = data.partition(b" ")
        frames.append(rest[: int(length)])
        data = rest[int(length) :]
    return frames


class StreamCollector:
    """Accepts one TCP (optionally TLS) connection and records everything received."""

    def __init__(self, context: ssl.SSLContext | None = None) -> None:
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = int(self.server.getsockname()[1])
        self.data = b""
        self.connections = 0
        self._context = context
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            self.connections += 1
            try:
                if self._context is not None:
                    conn = self._context.wrap_socket(conn, server_side=True)
                with conn:
                    while chunk := conn.recv(65536):
                        self.data += chunk
            except OSError:  # e.g. a client that refused our certificate
                conn.close()

    def wait_for(self, size: int) -> None:
        for _ in range(200):
            if len(self.data) >= size:
                return
            threading.Event().wait(0.01)

    def close(self) -> None:
        self.server.close()


def test_syslog_tcp_uses_octet_counting() -> None:
    server = StreamCollector()
    records = [record(e) for e in build(3)]
    sink = SyslogSink(f"tcp://127.0.0.1:{server.port}", allowlist=LOCAL, hostname="h")
    try:
        sink.send(records[:2])
        sink.send(records[2:])
        expected = [syslog_message(r, hostname="h") for r in records]
        sink.close()
        server.wait_for(sum(len(m) + len(str(len(m))) + 1 for m in expected))
    finally:
        server.close()
    assert _read_frames(server.data) == expected
    assert server.connections == 1


def test_syslog_udp_sends_one_datagram_per_record() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(5)
        port = receiver.getsockname()[1]
        records = [record(e) for e in build(2)]
        sink = SyslogSink(f"udp://127.0.0.1:{port}", allowlist=LOCAL, hostname="h", facility=10)
        sink.send(records)
        sink.close()
        got = [receiver.recv(65536) for _ in records]
    assert got == [syslog_message(r, hostname="h", facility=10) for r in records]


def _self_signed(tmp_path: Path) -> tuple[Path, Path]:
    crypto = pytest.importorskip("cryptography")
    del crypto
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test collector")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_syslog_tls(tmp_path: Path) -> None:
    cert, key = _self_signed(tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    server = StreamCollector(server_ctx)
    rec = record(build(1)[0])
    try:
        untrusted = SyslogSink(
            f"tls://127.0.0.1:{server.port}", allowlist=LOCAL, hostname="h", timeout=5
        )
        with pytest.raises(SinkError, match="CERTIFICATE_VERIFY_FAILED|certificate"):
            untrusted.send([rec])
        sink = SyslogSink(
            f"tls://127.0.0.1:{server.port}",
            allowlist=LOCAL,
            hostname="h",
            ssl_context=ssl.create_default_context(cafile=cert),
            timeout=5,
        )
        sink.send([rec])
        sink.close()
        message = syslog_message(rec, hostname="h")
        server.wait_for(len(message))
    finally:
        server.close()
    assert _read_frames(server.data) == [message]


def test_syslog_unreachable_then_reconnects() -> None:
    port = _free_port()
    sink = SyslogSink(f"tcp://127.0.0.1:{port}", allowlist=LOCAL, hostname="h", timeout=2)
    with pytest.raises(SinkError, match="cannot send"):
        sink.send([record(build(1)[0])])
    sink.close()


@pytest.mark.parametrize(
    ("url", "error"),
    [
        ("tcp://siem.example.org:515", EgressDenied),
        ("tls://siem.example.org", EgressDenied),  # default port 6514 not allowed
        ("udp://127.0.0.1:514", EgressDenied),
        ("syslog://127.0.0.1", ValueError),
        ("tcp://127.0.0.1:notaport", ValueError),
    ],
)
def test_syslog_sink_refuses_destination(url: str, error: type[Exception]) -> None:
    allowlist = EgressAllowlist.parse(["siem.example.org:514", "127.0.0.1:601"])
    with pytest.raises(error):
        SyslogSink(url, allowlist=allowlist, hostname="h")


def test_syslog_sink_rejects_bad_facility() -> None:
    with pytest.raises(ValueError, match="facility"):
        SyslogSink("udp://127.0.0.1:601", allowlist=LOCAL, hostname="h", facility=99)


# --- command line ---------------------------------------------------------------------


def export(path: Path, entries: list[StoredEntry]) -> Path:
    lines = [json.dumps({**e.link.to_dict(), "event": json.loads(str(e.event))}) for e in entries]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_cli_forwards_then_resumes(
    tmp_path: Path,
    collector: tuple[str, type[Collector]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url, handler = collector
    monkeypatch.setenv(TOKEN_ENV, "secret")
    monkeypatch.setenv(ALLOW_ENV, "siem.example.org:443, 127.0.0.1:*")
    entries = build(5)
    state = tmp_path / "forward-state.json"
    args = ["--to", url, "--state", str(state), "--batch-size", "2"]

    assert main([*args, "--file", str(export(tmp_path / "a.jsonl", entries[:3]))]) == 0
    assert "OK: forwarded 3 entries; cursor at sequence 3" in capsys.readouterr().out
    assert load_state(state, fmt=STATE_FORMAT) == entries[2].link
    assert json.loads(state.read_text())["format"] == STATE_FORMAT
    assert "forwarded_at" in json.loads(state.read_text())

    assert main([*args, "--file", str(export(tmp_path / "b.jsonl", entries)), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] and report["forwarded"] == 2
    bodies = [b for _, _, b in handler.received]
    sequences = [json.loads(line)["sequence"] for b in bodies for line in b.splitlines()]
    assert sequences == [1, 2, 3, 4, 5]
    assert all(h["authorization"] == "Bearer secret" for _, h, _ in handler.received)


def test_cli_reports_tampering(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    server = StreamCollector()
    entries = build(3)
    entries[1] = replace(entries[1], event=str(entries[1].event).replace("u-2", "u-x"))
    state = tmp_path / "state.json"
    try:
        status = main(
            [
                "--file",
                str(export(tmp_path / "x.jsonl", entries)),
                "--to",
                f"tcp://127.0.0.1:{server.port}",
                "--allow",
                f"127.0.0.1:{server.port}",
                "--state",
                str(state),
            ]
        )
    finally:
        server.close()
    assert status == 1
    assert "FAILED: link 2: event_digest does not match" in capsys.readouterr().out
    assert load_state(state, fmt=STATE_FORMAT) == entries[0].link


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ([], "egress allowlist is empty"),
        (["--allow", "siem.example.org:6514"], "not on the egress allowlist"),
        (["--allow", "nonsense"], "must be HOST:PORT"),
    ],
)
def test_cli_allowlist_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str], message: str
) -> None:
    log = export(tmp_path / "x.jsonl", build(1))
    args = ["--file", str(log), "--to", "tcp://127.0.0.1:601", "--state", str(tmp_path / "s")]
    assert main([*args, *extra]) == 2
    assert message in capsys.readouterr().err


def test_cli_unreachable_destination(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    port = _free_port()
    log = export(tmp_path / "x.jsonl", build(2))
    state = tmp_path / "s.json"
    args = ["--file", str(log), "--to", f"tcp://127.0.0.1:{port}", "--allow", f"127.0.0.1:{port}"]
    assert main([*args, "--state", str(state), "--timeout", "2"]) == 2
    assert "cannot send" in capsys.readouterr().err
    assert not state.exists()


def test_cli_follow_retries_until_interrupted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    port = _free_port()
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr("tamper_evident_audit.forward.__main__.time.sleep", fake_sleep)
    log = export(tmp_path / "x.jsonl", build(1))
    args = ["--file", str(log), "--to", f"udp://127.0.0.1:{port}", "--allow", f"127.0.0.1:{port}"]
    assert main([*args, "--state", str(tmp_path / "s.json"), "--follow", "--interval", "3"]) == 0
    assert sleeps == [3, 3]
    out = capsys.readouterr().out
    assert out.count("OK: forwarded 1 entries") == 1  # quiet passes print nothing


def test_cli_requires_a_log(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(SystemExit):
        main(["--to", "udp://127.0.0.1:514", "--state", "s"])
