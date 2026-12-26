import asyncio
import http.client
import importlib.metadata
import json
import socket
import ssl
import threading
import time
import traceback
import urllib.error
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from conftest import HASH, KEY, RECEIPT, Reply, Server

import vitnum
from vitnum import (
    AsyncClient,
    Client,
    EventIdConflict,
    InvalidEvent,
    Receipt,
    Refused,
    Unauthorized,
    Unavailable,
    VitnumError,
)
from vitnum._client import _failure, _Retry, _wait, _Watch


def deep(levels: int) -> list[Any]:
    root: list[Any] = []
    node = root
    for _ in range(levels - 1):
        child: list[Any] = []
        node.append(child)
        node = child
    return root


def cyclic() -> dict[str, Any]:
    loop: dict[str, Any] = {}
    loop["self"] = loop
    return loop


EVENT: dict[str, Any] = {
    "event_id": "e1",
    "ai_system": "claims-triage",
    "kind": "model.call",
    "occurred_at": "2026-12-19T14:11:49.123456Z",
}
OTHER_KEY = "vtn_rotated_key"


def send(client: Client, **extra: Any) -> Receipt:
    return client.send(**{**EVENT, **extra})


def failure(client: Client, **extra: Any) -> VitnumError:
    with pytest.raises(VitnumError) as info:
        send(client, **extra)
    return info.value


def test_receipt_and_request(server: Server) -> None:
    receipt = send(Client(server.url))
    assert receipt == Receipt("e1", 7, HASH)
    [seen] = server.seen
    assert seen.method == "POST"
    assert seen.path == "/v1/events"
    assert seen.headers["authorization"] == f"Bearer {KEY}"
    assert seen.headers["content-type"] == "application/json"
    assert seen.headers["user-agent"] == "vitnum-python/0.1.0"
    assert json.loads(seen.body) == EVENT


def test_receipt_on_200_with_labels(server: Server) -> None:
    body = {
        "event_id": "e1",
        "sequence_num": 0,
        "event_hash": HASH,
        "stream": "main",
        "content_mode": "hashed",
    }
    server.script(Reply(200, json.dumps(body).encode()))
    assert send(Client(server.url)) == Receipt("e1", 0, HASH, "main", "hashed")


def test_null_labels_accepted(server: Server) -> None:
    body = {"event_id": "e1", "sequence_num": 1, "event_hash": HASH}
    server.script(Reply(201, json.dumps(body | {"stream": None, "content_mode": None}).encode()))
    assert send(Client(server.url)) == Receipt("e1", 1, HASH)


def test_labels_at_the_limit(server: Server) -> None:
    body = {"event_id": "e1", "sequence_num": 1, "event_hash": HASH}
    labels = {"stream": "s" * 64, "content_mode": "!~"}
    server.script(Reply(201, json.dumps(body | labels).encode()))
    assert send(Client(server.url)) == Receipt("e1", 1, HASH, "s" * 64, "!~")


def test_receipt_is_frozen() -> None:
    receipt = Receipt("e1", 1, "ff")
    with pytest.raises(FrozenInstanceError):
        receipt.sequence_num = 2  # type: ignore[misc]


def receipt(**fields: object) -> bytes:
    body = {"event_id": "e1", "sequence_num": 1, "event_hash": HASH} | fields
    return json.dumps(body).encode()


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"\xff\xfe",
        b"[]",
        b"{}",
        receipt(sequence_num=-1),
        receipt(sequence_num=True),
        receipt(sequence_num=1.0),
        receipt(sequence_num=None),
        receipt(event_hash=5),
        receipt(event_hash="ff"),
        receipt(event_hash="a" * 63),
        receipt(event_hash="a" * 65),
        receipt(event_hash="A" * 64),
        receipt(event_hash="g" * 64),
        receipt(event_id=5),
        receipt(event_id="e2"),
        receipt(event_id="E1"),
        receipt(stream="main\x01"),
        receipt(stream=""),
        receipt(stream="a b"),
        receipt(stream=1),
        receipt(content_mode="m" * 65),
        receipt(content_mode="\u00e5"),
        receipt(content_mode=False),
        receipt(heartbeat_interval=0),
        receipt(heartbeat_interval=86401),
        receipt(heartbeat_interval=True),
        receipt(heartbeat_interval=1.5),
        receipt(heartbeat_interval="60"),
        b"[" * 100000,
    ],
)
@pytest.mark.parametrize("status", [200, 201])
def test_malformed_receipt(server: Server, status: int, body: bytes) -> None:
    server.script(Reply(status, body))
    error = failure(Client(server.url))
    assert isinstance(error, Unavailable)
    assert error.reason == "malformed_receipt"
    assert len(server.seen) == 1


def test_unauthorized(server: Server) -> None:
    server.script(Reply(401, b'{"error":"unauthorized"}'))
    assert isinstance(failure(Client(server.url)), Unauthorized)
    assert len(server.seen) == 1


@pytest.mark.parametrize("body", [b"{}", b'{"error":"event_id_conflict"}'])
def test_event_id_conflict(server: Server, body: bytes) -> None:
    server.script(Reply(409, body))
    assert isinstance(failure(Client(server.url)), EventIdConflict)
    assert len(server.seen) == 1


@pytest.mark.parametrize("code", ["source_closed", "source_seq_conflict", "close_not_last"])
def test_other_409_is_refused(server: Server, code: str) -> None:
    server.script(Reply(409, json.dumps({"error": code}).encode()))
    error = failure(Client(server.url))
    assert isinstance(error, Refused)
    assert (error.status, error.code) == (409, code)


@pytest.mark.parametrize("interval", [None, 1, 86400])
def test_receipt_heartbeat_interval(server: Server, interval: int | None) -> None:
    server.script(Reply(201, receipt(heartbeat_interval=interval)))
    assert send(Client(server.url)).heartbeat_interval == interval


@pytest.mark.parametrize("kind", ["vitnum.heartbeat", "vitnum.anything"])
def test_reserved_kind_sends_nothing(server: Server, kind: str) -> None:
    with pytest.raises(ValueError, match="reserved"):
        send(Client(server.url), kind=kind)
    assert server.seen == []


def test_invalid_event(server: Server) -> None:
    server.script(Reply(400, b'{"error":"invalid_event","field":"kind","code":"too_long"}'))
    error = failure(Client(server.url))
    assert isinstance(error, InvalidEvent)
    assert (error.field, error.code) == ("kind", "too_long")


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b'{"error":"bad_json"}', "bad_json"),
        (b'{"error":"invalid_event","field":"kind"}', "invalid_event"),
        (b'{"error":"invalid_event","field":1,"code":"x"}', "invalid_event"),
        (b'{"error":1}', "unknown"),
        (b"oops", "unknown"),
        (b"", "unknown"),
    ],
)
def test_other_400(server: Server, body: bytes, code: str) -> None:
    server.script(Reply(400, body))
    error = failure(Client(server.url))
    assert isinstance(error, Refused)
    assert (error.status, error.code) == (400, code)
    assert len(server.seen) == 1


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 403, 404, 408, 413, 500, 418])
def test_refused(server: Server, status: int) -> None:
    server.script(Reply(status, b'{"error":"nope"}', {"location": "http://127.0.0.1:1/"}))
    error = failure(Client(server.url))
    assert isinstance(error, Refused)
    assert (error.status, error.code) == (status, "nope")
    assert len(server.seen) == 1


@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("retry_after", ["1", "0", None, "abc"])
def test_busy_is_retried(server: Server, status: int, retry_after: str | None) -> None:
    headers = {} if retry_after is None else {"retry-after": retry_after}
    server.script(Reply(status, b"", headers), Reply())
    start = time.monotonic()
    assert send(Client(server.url)).sequence_num == 7
    elapsed = time.monotonic() - start
    assert len(server.seen) == 2
    if retry_after == "0":
        assert elapsed < 0.6
    else:
        assert elapsed >= 1.0


@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("retry_after", ["3", "120", "99999999999999999999"])
def test_long_busy_is_not_retried(server: Server, status: int, retry_after: str) -> None:
    server.script(Reply(status, b"", {"retry-after": retry_after}), Reply())
    error = failure(Client(server.url))
    assert isinstance(error, Unavailable)
    assert error.reason == f"status_{status}"
    assert len(server.seen) == 1


@pytest.mark.parametrize(
    ("value", "seconds"),
    [
        ("1", 1.0),
        ("0", 0.0),
        ("2", 2.0),
        ("3", 3.0),
        ("007", 7.0),
        ("+2", 1.0),
        ("2.5", 1.0),
        ("1x", 1.0),
        ("-1", 1.0),
        ("-0", 1.0),
        (" 2 ", 2.0),
        ("2\t", 1.0),
        (" ", 1.0),
        (None, 1.0),
        ("", 1.0),
        ("abc", 1.0),
        ("Wed, 21 Oct 2015 07:28:00 GMT", 1.0),
        ("0000000000000001", 1.0),
        ("10000000000", float("inf")),
    ],
)
def test_retry_after_parse(value: str | None, seconds: float) -> None:
    assert _wait(value) == seconds


@pytest.mark.parametrize("status", [502, 504])
def test_gateway_is_retried(server: Server, status: int) -> None:
    server.script(Reply(status, b"bad gateway"), Reply())
    assert send(Client(server.url)).sequence_num == 7
    assert len(server.seen) == 2


def test_same_body_on_every_retry(server: Server) -> None:
    server.script(Reply(502), Reply(503, b"", {"retry-after": "0"}), Reply(201))
    send(Client(server.url), payload={"a": 1, "z": "\u00e5"}, trace_id="t1")
    assert len(server.seen) == 3
    assert len({seen.body for seen in server.seen}) == 1


def test_attempts_honoured(server: Server) -> None:
    server.script(Reply(502))
    error = failure(Client(server.url, attempts=2))
    assert isinstance(error, Unavailable)
    assert error.reason == "status_502"
    assert len(server.seen) == 2


def test_single_attempt(server: Server) -> None:
    server.script(Reply(504))
    error = failure(Client(server.url, attempts=1))
    assert isinstance(error, Unavailable)
    assert error.reason == "status_504"
    assert len(server.seen) == 1


def test_deadline_stops_retries(server: Server) -> None:
    server.script(Reply(503, b"", {"retry-after": "1"}))
    start = time.monotonic()
    error = failure(Client(server.url, attempts=10, deadline=1.5))
    assert time.monotonic() - start < 1.5
    assert isinstance(error, Unavailable)
    assert error.reason == "status_503"
    assert len(server.seen) == 2


def test_attempt_gets_only_time_left(server: Server) -> None:
    server.script(Reply(hang=5))
    start = time.monotonic()
    error = failure(Client(server.url, timeout=5, deadline=0.4))
    assert time.monotonic() - start < 1.5
    assert isinstance(error, Unavailable)
    assert error.reason == "timeout"
    assert isinstance(error.__cause__, TimeoutError)
    assert len(server.seen) == 1


def test_timeout_is_retried(server: Server) -> None:
    server.script(Reply(hang=2), Reply())
    assert send(Client(server.url, timeout=0.3)).sequence_num == 7
    assert len(server.seen) == 2


def test_lost_connection_is_retried(server: Server) -> None:
    server.script(Reply(close=True), Reply())
    assert send(Client(server.url)).sequence_num == 7
    assert len(server.seen) == 2


def test_lost_connection_gives_up(server: Server) -> None:
    server.script(Reply(close=True))
    error = failure(Client(server.url, attempts=2))
    assert isinstance(error, Unavailable)
    assert error.reason == "connection"
    assert isinstance(error.__cause__, http.client.RemoteDisconnected)
    assert error.__cause__.__traceback__ is None


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
    return port


def test_connection_refused_is_retried() -> None:
    start = time.monotonic()
    error = failure(Client(f"http://127.0.0.1:{closed_port()}", attempts=2))
    assert time.monotonic() - start >= 0.25
    assert isinstance(error, Unavailable)
    assert error.reason == "connection"
    assert isinstance(error.__cause__, ConnectionRefusedError)


def test_dns_failure_is_a_retried_connection_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    def fail(*args: object, **kwargs: object) -> object:
        calls.append(args[0])
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    error = failure(Client("https://vitnum.invalid", attempts=2))
    assert isinstance(error, Unavailable)
    assert error.reason == "connection"
    assert isinstance(error.__cause__, socket.gaierror)
    assert calls == ["vitnum.invalid", "vitnum.invalid"]


def test_http_never_uses_a_proxy(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = Server()
    try:
        monkeypatch.setenv("http_proxy", proxy.url)
        monkeypatch.setenv("no_proxy", "")
        assert send(Client(server.url)).sequence_num == 7
        assert len(server.seen) == 1
        assert proxy.seen == []
    finally:
        proxy.close()


def test_https_uses_the_environment_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = Server()
    try:
        monkeypatch.setenv("https_proxy", proxy.url)
        monkeypatch.setenv("no_proxy", "")
        error = failure(Client("https://vitnum.example.eu", attempts=1))
        assert isinstance(error, Unavailable)
        assert error.reason == "connection"
        [seen] = proxy.seen
        assert (seen.method, seen.path) == ("CONNECT", "vitnum.example.eu:443")
        assert "authorization" not in seen.headers
    finally:
        proxy.close()


@pytest.mark.parametrize(
    ("error", "reason", "cause"),
    [
        (urllib.error.URLError("unknown url type: socks5"), "config", urllib.error.URLError),
        (
            urllib.error.URLError(ssl.SSLCertVerificationError(1, "bad cert")),
            "tls",
            ssl.SSLCertVerificationError,
        ),
        (urllib.error.URLError(ssl.SSLError(1, "handshake")), "tls", ssl.SSLError),
        (ValueError("bad header"), "config", ValueError),
    ],
)
def test_lasting_transport_failures(error: Exception, reason: str, cause: type[Exception]) -> None:
    result = _failure(error)
    assert isinstance(result, Unavailable)
    assert result.reason == reason
    assert type(result.__cause__) is cause


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (urllib.error.URLError(TimeoutError("timed out")), "timeout"),
        (TimeoutError("timed out"), "timeout"),
        (urllib.error.URLError(socket.gaierror(-2, "unknown")), "connection"),
        (urllib.error.URLError(ConnectionResetError()), "connection"),
        (urllib.error.URLError(ssl.SSLEOFError(8, "eof")), "connection"),
        (ssl.SSLZeroReturnError(6, "closed"), "connection"),
        (http.client.IncompleteRead(b"x"), "connection"),
        (OSError(101, "Network is unreachable"), "connection"),
    ],
)
def test_transient_transport_failures(error: Exception, reason: str) -> None:
    result = _failure(error)
    assert isinstance(result, _Retry)
    assert result.reason == reason
    assert 0.25 < result.wait <= 0.5


def test_failure_drops_tracebacks() -> None:
    try:
        try:
            raise ConnectionResetError("reset")
        except ConnectionResetError as inner:
            raise ConnectionError("lost") from inner
    except ConnectionError as e:
        result = _failure(e)
    assert isinstance(result, _Retry)
    assert result.cause is not None
    assert result.cause.__traceback__ is None
    assert result.cause.__cause__ is not None
    assert result.cause.__cause__.__traceback__ is None


def test_redirect_is_not_followed(server: Server) -> None:
    other = Server()
    try:
        location = other.url.replace("127.0.0.1", "localhost") + "/v1/events"
        server.script(Reply(307, b"", {"location": location}))
        error = failure(Client(server.url))
        assert isinstance(error, Refused)
        assert (error.status, error.code) == (307, "unknown")
        assert other.seen == []
    finally:
        other.close()


def test_optional_fields_absent_and_present(server: Server) -> None:
    send(Client(server.url))
    send(
        Client(server.url),
        trace_id="t1",
        parent_event_id="p1",
        payload={"tokens": {"in": 1}},
    )
    send(Client(server.url), payload_hash="a" * 64)
    first, second, third = (json.loads(s.body) for s in server.seen)
    assert set(first) == {"event_id", "ai_system", "kind", "occurred_at"}
    assert second["trace_id"] == "t1"
    assert second["parent_event_id"] == "p1"
    assert second["payload"] == {"tokens": {"in": 1}}
    assert "payload_hash" not in second
    assert third["payload_hash"] == "a" * 64
    assert "payload" not in third


def test_occurred_at_datetime(server: Server) -> None:
    at = datetime(2026, 12, 19, 15, 11, 49, 123456, tzinfo=timezone(timedelta(hours=1)))
    send(Client(server.url), occurred_at=at)
    assert json.loads(server.seen[0].body)["occurred_at"] == "2026-12-19T14:11:49.123456Z"


@pytest.mark.parametrize(
    ("extra", "error"),
    [
        ({"payload": {"a": 1}, "payload_hash": "a" * 64}, ValueError),
        ({"occurred_at": datetime(2026, 12, 19, 14, 11, 49)}, ValueError),
        ({"occurred_at": 1797689509123456}, TypeError),
        ({"event_id": 1}, TypeError),
        ({"ai_system": None}, TypeError),
        ({"kind": b"model.call"}, TypeError),
        ({"trace_id": 1}, TypeError),
        ({"parent_event_id": 1}, TypeError),
        ({"payload_hash": 1}, TypeError),
        ({"payload": [1]}, TypeError),
        ({"payload": {"a": float("nan")}}, ValueError),
        ({"payload": {"a": object()}}, TypeError),
        ({"payload": {"a": "\ud800"}}, ValueError),
        ({"payload": {1: "a", "1": "b"}}, TypeError),
        ({"payload": {"a": {None: 1}}}, TypeError),
        ({"payload": {"a": [{True: 1}]}}, TypeError),
        ({"payload": {"a": deep(1000)}}, ValueError),
        ({"payload": cyclic()}, ValueError),
        ({"occurred_at": datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1)))}, ValueError),
    ],
)
def test_argument_errors_send_nothing(
    server: Server, extra: dict[str, Any], error: type[Exception]
) -> None:
    with pytest.raises(error):
        send(Client(server.url), **extra)
    assert server.seen == []


@pytest.mark.parametrize(
    ("url", "endpoint"),
    [
        ("https://vitnum.example.eu", "https://vitnum.example.eu/v1/events"),
        ("https://vitnum.example.eu/", "https://vitnum.example.eu/v1/events"),
        ("https://h.example/base//", "https://h.example/base/v1/events"),
        ("https://h.example:8443/a/b", "https://h.example:8443/a/b/v1/events"),
        ("http://localhost:4000", "http://localhost:4000/v1/events"),
        ("http://127.0.0.1", "http://127.0.0.1/v1/events"),
        ("http://[::1]:8080/", "http://[::1]:8080/v1/events"),
        ("http://LOCALHOST", "http://LOCALHOST/v1/events"),
    ],
)
def test_url_accepted(url: str, endpoint: str) -> None:
    assert Client(url)._endpoint == endpoint


@pytest.mark.parametrize(
    "url",
    [
        "http://vitnum.example.eu",
        "http://127.0.0.2",
        "http://localhost.example",
        "ftp://vitnum.example.eu",
        "https://user@vitnum.example.eu",
        "https://user:pw@vitnum.example.eu",
        "https://vitnum.example.eu?x=1",
        "https://vitnum.example.eu/?",
        "https://vitnum.example.eu#f",
        "https://vitnum.example.eu/#",
        "https://",
        "https:///path",
        "vitnum.example.eu",
        "",
        "https://vitnum.example.eu:99999",
        "https://vitnum.example.eu:port",
        "https://vitnum example.eu",
        "https://vitnum.example.eu/\n",
        "https://v\u00e5.example",
    ],
)
def test_url_refused(url: str) -> None:
    with pytest.raises(ValueError, match="url"):
        Client(url)


@pytest.mark.parametrize("url", [None, b"https://vitnum.example.eu"])
def test_url_wrong_type(url: Any) -> None:
    with pytest.raises(TypeError, match="url"):
        Client(url)


@pytest.mark.parametrize(
    ("option", "value", "error"),
    [
        ("timeout", 0, ValueError),
        ("timeout", -1.0, ValueError),
        ("timeout", float("nan"), ValueError),
        ("timeout", float("inf"), ValueError),
        ("timeout", "5", TypeError),
        ("timeout", True, TypeError),
        ("deadline", 0.0, ValueError),
        ("deadline", -10, ValueError),
        ("deadline", None, TypeError),
        ("attempts", 0, ValueError),
        ("attempts", -1, ValueError),
        ("attempts", 1.5, TypeError),
        ("attempts", True, TypeError),
    ],
)
def test_options_refused(option: str, value: Any, error: type[Exception]) -> None:
    with pytest.raises(error, match=option):
        Client("https://vitnum.example.eu", **{option: value})


def test_options_accepted() -> None:
    client = Client("https://vitnum.example.eu", timeout=0.5, attempts=1, deadline=2)
    assert repr(client) == (
        "Client(url='https://vitnum.example.eu', key_env='VITNUM_KEY', "
        "timeout=0.5, attempts=1, deadline=2.0)"
    )


def test_bad_trust_options(tmp_path: Any) -> None:
    with pytest.raises(ValueError, match="cafile"):
        Client("https://vitnum.example.eu", cafile=tmp_path / "missing.pem")
    with pytest.raises(ValueError, match="cadata"):
        Client("https://vitnum.example.eu", cadata="not a certificate")
    with pytest.raises(TypeError, match="cadata"):
        Client("https://vitnum.example.eu", cadata=5)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("cafile", ""),
        ("cafile", "  "),
        ("cadata", ""),
        ("cadata", b""),
        ("cadata", " \n"),
        ("cadata", b"\n"),
    ],
)
def test_empty_trust_option_refused(option: str, value: Any) -> None:
    with pytest.raises(ValueError, match=f"{option} is empty"):
        Client("https://vitnum.example.eu", **{option: value})


def test_literal_key(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VITNUM_KEY")
    send(Client(server.url, key=OTHER_KEY))
    assert server.seen[0].headers["authorization"] == f"Bearer {OTHER_KEY}"


def test_env_key_read_for_each_send(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    client = Client(server.url)
    send(client)
    monkeypatch.setenv("VITNUM_KEY", OTHER_KEY)
    send(client)
    assert [s.headers["authorization"] for s in server.seen] == [
        f"Bearer {KEY}",
        f"Bearer {OTHER_KEY}",
    ]


def test_named_env_key(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_KEY", OTHER_KEY)
    send(Client(server.url, key_env="AGENT_KEY"))
    assert server.seen[0].headers["authorization"] == f"Bearer {OTHER_KEY}"


@pytest.mark.parametrize("value", [None, "", "vtn_\u00e5", "vtn_ x", "sk_live"])
def test_env_key_unavailable_at_send(
    server: Server, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    client = Client(server.url)
    if value is None:
        monkeypatch.delenv("VITNUM_KEY")
    else:
        monkeypatch.setenv("VITNUM_KEY", value)
    error = failure(client)
    assert isinstance(error, Unavailable)
    assert error.reason == "key_unavailable"
    assert server.seen == []


@pytest.mark.parametrize("value", [None, "", "vtn_\u00e5", "vtn_x\n", "VTN_x"])
def test_env_key_checked_at_make(monkeypatch: pytest.MonkeyPatch, value: str | None) -> None:
    if value is None:
        monkeypatch.delenv("VITNUM_KEY")
    else:
        monkeypatch.setenv("VITNUM_KEY", value)
    with pytest.raises(ValueError, match="VITNUM_KEY"):
        Client("https://vitnum.example.eu")


@pytest.mark.parametrize("key_env", ["", None])
def test_key_env_must_be_named(key_env: Any) -> None:
    with pytest.raises(ValueError, match="key_env"):
        Client("https://vitnum.example.eu", key_env=key_env)


BAD_KEYS = ["vtn_x\n", "vtn_\u00e5\u00e4\u00f6", "vtn_ space", "sk_vtn_x", "", "vtn\u00e5"]


@pytest.mark.parametrize("key", [*BAD_KEYS, b"vtn_bytes", 42])
def test_literal_key_refused(key: Any) -> None:
    with pytest.raises(ValueError, match="key") as info:
        Client("https://vitnum.example.eu", key=key)
    if isinstance(key, str) and key:
        assert key not in str(info.value)


def test_minimal_key_accepted() -> None:
    Client("https://vitnum.example.eu", key="vtn_")


def printed(error: BaseException) -> str:
    return "".join(traceback.TracebackException.from_exception(error, capture_locals=True).format())


def make_with_bad_key() -> None:
    Client("https://vitnum.example.eu", key=BAD_KEYS[0])


def test_key_absent_from_printed_forms(server: Server) -> None:
    literal = Client(server.url, key=OTHER_KEY)
    env = Client(server.url)
    forms = [repr(literal), str(literal), repr(env), str(env)]
    forms += [repr(AsyncClient(server.url, key=OTHER_KEY)), repr(literal._key)]
    server.script(Reply(401))
    for client in (literal, env):
        error = failure(client)
        forms += [repr(error), str(error), printed(error)]
    with pytest.raises(ValueError, match="key") as info:
        make_with_bad_key()
    forms += [repr(info.value), printed(info.value)]
    for text in forms:
        assert OTHER_KEY not in text
        assert KEY not in text
        assert BAD_KEYS[0].strip() not in text
    assert "<redacted>" in repr(literal)


def test_key_absent_from_transport_failure() -> None:
    error = failure(Client(f"http://127.0.0.1:{closed_port()}", key=OTHER_KEY, attempts=1))
    assert OTHER_KEY not in printed(error)


def test_error_forms() -> None:
    assert str(Unauthorized()) == "unauthorized"
    assert str(EventIdConflict()) == "event id conflict"
    assert str(InvalidEvent("kind", "too_long")) == "invalid event: kind: too_long"
    assert str(Refused(404, "unknown")) == "refused: 404 unknown"
    assert str(Unavailable("timeout")) == "unavailable: timeout"
    assert repr(Refused(404, "unknown")) == "Refused(404, 'unknown')"


def test_async_client(server: Server) -> None:
    client = AsyncClient(server.url)
    assert asyncio.run(client.send(**EVENT)) == Receipt("e1", 7, HASH)
    server.script(Reply(409))
    with pytest.raises(EventIdConflict):
        asyncio.run(client.send(**EVENT))
    assert repr(client).startswith("AsyncClient(url=")


def test_async_client_checks_options() -> None:
    with pytest.raises(ValueError, match="key"):
        AsyncClient("https://vitnum.example.eu", key="nope")


def test_shared_between_threads(server: Server) -> None:
    client = Client(server.url)

    async def many() -> list[Receipt]:
        return await asyncio.gather(*(asyncio.to_thread(send, client) for _ in range(20)))

    assert len(asyncio.run(many())) == 20
    assert len(server.seen) == 20


def test_version() -> None:
    assert vitnum.__version__ == importlib.metadata.version("vitnum")


BIG = 64 * 1024


def padded(body: bytes, size: int) -> bytes:
    return body[:-1] + b" " * (size - len(body)) + b"}"


@pytest.mark.parametrize("length", [True, False])
def test_receipt_at_the_body_limit(server: Server, length: bool) -> None:
    server.script(Reply(201, padded(RECEIPT, BIG), length=length))
    assert send(Client(server.url)).sequence_num == 7


@pytest.mark.parametrize("length", [True, False])
def test_receipt_over_the_body_limit(server: Server, length: bool) -> None:
    server.script(Reply(201, padded(RECEIPT, BIG + 1), length=length))
    error = failure(Client(server.url))
    assert isinstance(error, Unavailable)
    assert error.reason == "malformed_receipt"
    assert len(server.seen) == 1


@pytest.mark.parametrize("length", [True, False])
@pytest.mark.parametrize("status", [400, 500])
def test_error_body_over_the_limit(server: Server, status: int, length: bool) -> None:
    server.script(Reply(status, padded(b'{"error":"nope"}', BIG + 1), length=length))
    error = failure(Client(server.url))
    assert isinstance(error, Refused)
    assert (error.status, error.code) == (status, "unknown")
    assert len(server.seen) == 1


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b'{"error":"invalid_event","field":"kind","code":"' + b"c" * 64 + b'"}', "c" * 64),
        (b'{"error":"invalid_event","field":"kind","code":"' + b"c" * 65 + b'"}', "unknown"),
        (b'{"error":"invalid_event","field":"kind","code":"too long"}', "unknown"),
        (b'{"error":"invalid_event","field":"kind","code":""}', "unknown"),
        (b'{"error":"invalid_event","field":"kind","code":"\\u00e5"}', "unknown"),
    ],
)
def test_invalid_event_code_is_bounded(server: Server, body: bytes, expected: str) -> None:
    server.script(Reply(400, body))
    error = failure(Client(server.url))
    assert isinstance(error, InvalidEvent)
    assert (error.field, error.code) == ("kind", expected)


@pytest.mark.parametrize("field", ["", "a b", "f" * 65, "a\tb"])
def test_invalid_event_field_is_bounded(server: Server, field: str) -> None:
    body = json.dumps({"error": "invalid_event", "field": field, "code": "bad"}).encode()
    server.script(Reply(400, body))
    error = failure(Client(server.url))
    assert isinstance(error, Refused)
    assert (error.status, error.code) == (400, "unknown")


@pytest.mark.parametrize("code", ["", "a b", "e" * 65, "\u00e5", "line\nbreak"])
@pytest.mark.parametrize("status", [400, 404])
def test_error_code_is_bounded(server: Server, status: int, code: str) -> None:
    server.script(Reply(status, json.dumps({"error": code}).encode()))
    error = failure(Client(server.url))
    assert isinstance(error, Refused)
    assert error.code == "unknown"


class Trickle:
    """Answers one byte at a time, far slower than any deadline."""

    def __init__(self, head: bytes, answer: bytes) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        self.head = head
        self.answer = answer
        self.stop = threading.Event()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self) -> None:
        conn, _ = self.sock.accept()
        with conn:
            conn.recv(65536)
            conn.sendall(self.head)
            for byte in self.answer:
                if self.stop.wait(0.1):
                    return
                try:
                    conn.send(bytes([byte]))
                except OSError:
                    return

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


@pytest.mark.parametrize(
    ("head", "answer"),
    [
        (b"", b"HTTP/1.1 201 Created\r\nX-A: " + b"a" * 200 + b"\r\n\r\n"),
        (b"HTTP/1.1 201 Created\r\ncontent-length: 400\r\n\r\n", b" " * 400),
        (b"HTTP/1.0 201 Created\r\n\r\n", RECEIPT + b" " * 400),
    ],
)
def test_deadline_bounds_a_trickling_server(head: bytes, answer: bytes) -> None:
    trickle = Trickle(head, answer)
    try:
        start = time.monotonic()
        error = failure(Client(trickle.url, timeout=1, deadline=1.5, attempts=1))
        assert time.monotonic() - start < 1.4
        assert isinstance(error, Unavailable)
        assert error.reason == "timeout"
        assert error.__cause__ is not None
    finally:
        trickle.close()


def test_slow_name_resolution_is_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(*args: object, **kwargs: object) -> object:
        time.sleep(2)
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", slow)
    start = time.monotonic()
    error = failure(Client("https://vitnum.invalid", timeout=0.3, attempts=1))
    assert time.monotonic() - start < 1
    assert isinstance(error, Unavailable)
    assert error.reason == "timeout"
    assert isinstance(error.__cause__, TimeoutError)


def test_key_absent_from_uncaught_exceptions(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(*args: object, **kwargs: object) -> object:
        raise KeyboardInterrupt

    monkeypatch.setattr(http.client.HTTPConnection, "getresponse", interrupt)
    client = Client(server.url, key=OTHER_KEY)
    with pytest.raises(KeyboardInterrupt) as info:
        send(client)
    assert OTHER_KEY not in printed(info.value)


def test_deep_payload_within_the_limit(server: Server) -> None:
    send(Client(server.url), payload={"a": deep(400)})
    assert server.seen[0].body.count(b"[") == 400


def test_payload_too_deep_for_the_encoder(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    def overflow(*args: object, **kwargs: object) -> str:
        raise RecursionError

    monkeypatch.setattr(json, "dumps", overflow)
    with pytest.raises(ValueError, match="deeply"):
        send(Client(server.url), payload={"a": 1})
    assert server.seen == []


def test_async_client_uses_its_own_threads(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    names: list[str] = []
    original = Client.send

    def spy(self: Client, **event: Any) -> Receipt:
        names.append(threading.current_thread().name)
        return original(self, **event)

    monkeypatch.setattr(Client, "send", spy)
    asyncio.run(AsyncClient(server.url).send(**EVENT))
    assert names[0].startswith("vitnum")


def test_watch_shuts_a_socket_attached_late() -> None:
    watch = _Watch(0.01)
    time.sleep(0.1)
    a, b = socket.socketpair()
    with a, b:
        watch.attach(a)
        assert a.recv(1) == b""
        assert watch.stop()


def test_host_name_is_resolved(server: Server) -> None:
    url = server.url.replace("127.0.0.1", "localhost")
    assert send(Client(url)).sequence_num == 7
