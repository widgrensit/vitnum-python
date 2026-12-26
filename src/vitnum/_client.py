import asyncio
import contextlib
import functools
import http.client
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, NamedTuple, cast

from ._errors import (
    EventIdConflict,
    InvalidEvent,
    Refused,
    Unauthorized,
    Unavailable,
    VitnumError,
)
from ._jcs import MAX_DEPTH

VERSION = "0.1.0"

_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})
_KEY = re.compile(r"vtn_[\x21-\x7e]*\Z")
_PRINTABLE = re.compile(r"[\x21-\x7e]+\Z")
_TEXT = re.compile(r"[\x21-\x7e]{1,64}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_RETRY_AFTER = re.compile(r" *(\d+) *\Z")
_MAX_WAIT = 2.0
_MAX_BODY = 64 * 1024


@dataclass(frozen=True)
class Receipt:
    """The server's receipt for a stored event.

    `heartbeat_interval` is the AI system's interval in seconds as it is now,
    even in the receipt for a retry, or None when it has none.
    """

    event_id: str
    sequence_num: int
    event_hash: str
    stream: str | None = None
    content_mode: str | None = None
    heartbeat_interval: int | None = None


class _Secret:
    __slots__ = ("value",)

    def __init__(self, value: object) -> None:
        self.value = value

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__

    def valid(self) -> bool:
        return isinstance(self.value, str) and _KEY.match(self.value) is not None


class _Retry(NamedTuple):
    reason: str
    wait: float
    cause: BaseException | None


class _Watch:
    """Shuts an attempt's sockets down when its time is up.

    Socket timeouts apply to each read, so a server sending one byte at a
    time could hold an attempt indefinitely without this.
    """

    def __init__(self, seconds: float) -> None:
        self.until = time.monotonic() + seconds
        self.fired = False
        self._socks: list[socket.socket] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def left(self) -> float:
        return max(0.001, self.until - time.monotonic())

    def attach(self, sock: socket.socket) -> None:
        # A duplicate descriptor still reaches the socket after TLS wraps
        # (and detaches) the original object.
        with self._lock:
            dup = sock.dup()
            self._socks.append(dup)
            if self.fired:
                _shut(dup)

    def _fire(self) -> None:
        with self._lock:
            self.fired = True
            for sock in self._socks:
                _shut(sock)

    def stop(self) -> bool:
        self._timer.cancel()
        with self._lock:
            for sock in self._socks:
                sock.close()
            self._socks.clear()
            return self.fired


def _shut(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


class _Request(urllib.request.Request):
    def __init__(self, url: str, body: bytes, headers: dict[str, str], watch: _Watch) -> None:
        super().__init__(url, data=body, method="POST", headers=headers)
        self.watch = watch


def _resolve(host: str, port: int, seconds: float) -> list[Any]:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    box: list[Any] = []
    done = threading.Event()

    def run() -> None:
        try:
            box.append(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
        except Exception as e:
            box.append(e)
        finally:
            done.set()

    # getaddrinfo has no timeout of its own; a resolver that hangs is left
    # to finish in its thread.
    threading.Thread(target=run, daemon=True).start()
    if not done.wait(seconds):
        raise TimeoutError("name resolution timed out")
    if isinstance(box[0], Exception):
        raise box[0]
    result: list[Any] = box[0]
    return result


def _connect(
    watch: _Watch,
    address: tuple[str, int],
    timeout: float | None = None,
    source_address: None = None,
) -> socket.socket:
    error = OSError("no address to connect to")
    for family, kind, proto, _, addr in _resolve(*address, watch.left()):
        sock = socket.socket(family, kind, proto)
        try:
            watch.attach(sock)
            sock.settimeout(watch.left())
            sock.connect(addr)
            sock.settimeout(timeout)
            return sock
        except OSError as e:
            error = e
            sock.close()
    raise error


class _HTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, watch: _Watch, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = functools.partial(_connect, watch)


class _HTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, watch: _Watch, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = functools.partial(_connect, watch)


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        watch = cast(_Request, req).watch
        return self.do_open(functools.partial(_HTTPConnection, watch=watch), req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext) -> None:
        super().__init__(context=context)
        self._trust = context

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        connection = functools.partial(_HTTPSConnection, watch=cast(_Request, req).watch)
        return self.do_open(connection, req, context=self._trust)


class Client:
    """Sends AI events to a Vitnum server. Safe to share between threads.

    `url` must be `https`, or `http` on a loopback host. The key is read from
    the environment variable `key_env` for each send unless `key` gives it.
    `timeout` (seconds) bounds each attempt in wall-clock time and `deadline`
    (seconds) the whole send; no retry starts after it. `cafile` or `cadata`
    (PEM) replace the system CA store. Redirects are never followed. `https`
    goes through the proxy named by the standard environment variables, as in
    urllib; plain `http` (loopback only) never does.
    """

    __slots__ = (
        "_attempts",
        "_deadline",
        "_endpoint",
        "_key",
        "_key_env",
        "_opener",
        "_timeout",
        "_url",
    )

    def __init__(
        self,
        url: str,
        *,
        key: str | None = None,
        key_env: str = "VITNUM_KEY",
        timeout: float = 5.0,
        attempts: int = 3,
        deadline: float = 10.0,
        cafile: str | os.PathLike[str] | None = None,
        cadata: str | bytes | None = None,
    ) -> None:
        secret = _Secret(key)
        # Keep the key out of this frame's locals in case of a traceback.
        del key
        self._setup(url, secret, key_env, timeout, attempts, deadline, cafile, cadata)

    def _setup(
        self,
        url: str,
        secret: _Secret,
        key_env: str,
        timeout: float,
        attempts: int,
        deadline: float,
        cafile: str | os.PathLike[str] | None,
        cadata: str | bytes | None,
    ) -> None:
        self._url = _url(url)
        self._endpoint = self._url + "/v1/events"
        if secret.value is not None:
            if not secret.valid():
                raise ValueError("key must start with vtn_ and hold only printable ASCII")
            self._key: _Secret | None = secret
            self._key_env = ""
        else:
            if not isinstance(key_env, str) or not key_env:
                raise ValueError("key_env must name an environment variable")
            if not _Secret(os.environ.get(key_env)).valid():
                raise ValueError(f"environment variable {key_env} must hold a vtn_ key")
            self._key = None
            self._key_env = key_env
        self._timeout = _positive("timeout", timeout)
        self._deadline = _positive("deadline", deadline)
        if not isinstance(attempts, int) or isinstance(attempts, bool):
            raise TypeError("attempts must be an int")
        if attempts < 1:
            raise ValueError("attempts must be positive")
        self._attempts = attempts
        self._opener = _opener(self._url.startswith("https:"), cafile, cadata)

    def __repr__(self) -> str:
        if not hasattr(self, "_opener"):
            return f"<{type(self).__name__} being made>"
        key = "key=<redacted>" if self._key else f"key_env={self._key_env!r}"
        return (
            f"{type(self).__name__}(url={self._url!r}, {key}, "
            f"timeout={self._timeout}, attempts={self._attempts}, deadline={self._deadline})"
        )

    def send(
        self,
        *,
        event_id: str,
        ai_system: str,
        kind: str,
        occurred_at: datetime | str,
        trace_id: str | None = None,
        parent_event_id: str | None = None,
        payload: Mapping[str, object] | None = None,
        payload_hash: str | None = None,
    ) -> Receipt:
        """Send one event and return its receipt, the same one for a retry
        of a stored event. Raises a `VitnumError` when there is no receipt."""
        return self._post(
            _fields(
                event_id,
                ai_system,
                kind,
                occurred_at,
                trace_id,
                parent_event_id,
                payload,
                payload_hash,
            )
        )

    def _post(self, fields: dict[str, object]) -> Receipt:
        body = _encode(fields)
        event_id = cast(str, fields["event_id"])
        secret = self._key or _Secret(os.environ.get(self._key_env))
        if not secret.valid():
            raise Unavailable("key_unavailable")
        until = time.monotonic() + self._deadline
        attempt = 1
        while True:
            timeout = max(0.001, min(self._timeout, until - time.monotonic()))
            outcome = self._attempt(body, secret, timeout, event_id)
            if isinstance(outcome, Receipt):
                return outcome
            if isinstance(outcome, VitnumError):
                raise outcome
            if attempt < self._attempts and time.monotonic() + outcome.wait < until:
                time.sleep(outcome.wait)
                attempt += 1
                continue
            error = Unavailable(outcome.reason)
            error.__cause__ = outcome.cause
            raise error

    def _attempt(
        self, body: bytes, secret: _Secret, seconds: float, sent: str
    ) -> Receipt | VitnumError | _Retry:
        watch = _Watch(seconds)
        # A fresh request each time: a proxy rewrites the one it is given.
        request = _Request(
            self._endpoint,
            body,
            {
                "Authorization": f"Bearer {secret.value}",
                "Content-Type": "application/json",
                "User-Agent": f"vitnum-python/{VERSION}",
            },
            watch,
        )
        try:
            try:
                with self._opener.open(request, timeout=seconds) as response:
                    status: int = response.status
                    retry_after: str | None = response.headers.get("retry-after")
                    answer = _read(response)
            finally:
                late = watch.stop()
        except (OSError, http.client.HTTPException, ValueError) as e:
            return _failure(e, late)
        except BaseException as e:
            # Not ours to handle, but the HTTP stack's frames hold the key.
            raise _bare(e) from None
        if late:
            return _Retry("timeout", 0.25 + _jitter(), TimeoutError("attempt timed out"))
        return _answer(status, retry_after, answer, sent)


class AsyncClient:
    """`Client` for asyncio: `send` runs the blocking send on the client's own
    small thread pool, not the loop's default executor.

    Cancelling `send` stops the wait but not the request already in flight.
    """

    __slots__ = ("_client", "_pool")

    def __init__(
        self,
        url: str,
        *,
        key: str | None = None,
        key_env: str = "VITNUM_KEY",
        timeout: float = 5.0,
        attempts: int = 3,
        deadline: float = 10.0,
        cafile: str | os.PathLike[str] | None = None,
        cadata: str | bytes | None = None,
    ) -> None:
        secret = _Secret(key)
        del key
        client = Client.__new__(Client)
        client._setup(url, secret, key_env, timeout, attempts, deadline, cafile, cadata)
        self._client = client
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="vitnum")

    def __repr__(self) -> str:
        return "Async" + repr(self._client)

    async def send(
        self,
        *,
        event_id: str,
        ai_system: str,
        kind: str,
        occurred_at: datetime | str,
        trace_id: str | None = None,
        parent_event_id: str | None = None,
        payload: Mapping[str, object] | None = None,
        payload_hash: str | None = None,
    ) -> Receipt:
        """See `Client.send`."""
        send: Callable[[], Receipt] = functools.partial(
            self._client.send,
            event_id=event_id,
            ai_system=ai_system,
            kind=kind,
            occurred_at=occurred_at,
            trace_id=trace_id,
            parent_event_id=parent_event_id,
            payload=payload,
            payload_hash=payload_hash,
        )
        return await asyncio.get_running_loop().run_in_executor(self._pool, send)


def _url(url: object) -> str:
    if not isinstance(url, str):
        raise TypeError("url must be a str")
    refused = ValueError(
        "url must be https (http only on loopback) with no user, query or fragment"
    )
    if not _PRINTABLE.match(url) or "?" in url or "#" in url:
        raise refused
    parts = urllib.parse.urlsplit(url)
    try:
        parts.port  # noqa: B018
    except ValueError:
        raise refused from None
    host = parts.hostname
    if not host or "@" in parts.netloc:
        raise refused
    if parts.scheme != "https" and not (parts.scheme == "http" and host in _LOOPBACK):
        raise refused
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def _positive(name: str, value: object) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise TypeError(f"{name} must be a number")
    if not (math.isfinite(value) and value > 0):
        raise ValueError(f"{name} must be positive")
    return float(value)


def _opener(
    secure: bool, cafile: str | os.PathLike[str] | None, cadata: str | bytes | None
) -> urllib.request.OpenerDirector:
    if cafile is not None and not os.fspath(cafile).strip():
        raise ValueError("cafile is empty")
    if cadata is not None and not isinstance(cadata, (str, bytes)):
        raise TypeError("cadata must be str or bytes")
    if cadata is not None and not cadata.strip():
        raise ValueError("cadata is empty")
    try:
        context = ssl.create_default_context(cafile=cafile, cadata=cadata)
    except (OSError, ValueError) as e:
        raise ValueError("cafile or cadata cannot be loaded") from e
    # No redirect or error-processing handler: every status, 3xx included,
    # comes back as a response. Plain http (loopback only) never goes through
    # a proxy, which would see the key in clear text.
    opener = urllib.request.OpenerDirector()
    opener.addheaders = []
    opener.add_handler(urllib.request.ProxyHandler() if secure else urllib.request.ProxyHandler({}))
    opener.add_handler(_HTTPHandler())
    opener.add_handler(_HTTPSHandler(context))
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


def _fields(
    event_id: object,
    ai_system: object,
    kind: object,
    occurred_at: object,
    trace_id: object,
    parent_event_id: object,
    payload: object,
    payload_hash: object,
) -> dict[str, object]:
    body: dict[str, object] = {}
    for name, value in (("event_id", event_id), ("ai_system", ai_system), ("kind", kind)):
        if not isinstance(value, str):
            raise TypeError(f"{name} must be a str")
        body[name] = value
    if cast(str, kind).startswith("vitnum."):
        raise ValueError("kinds starting with vitnum. are reserved for sources")
    body["occurred_at"] = _rfc3339(occurred_at)
    optional = (
        ("trace_id", trace_id),
        ("parent_event_id", parent_event_id),
        ("payload_hash", payload_hash),
    )
    for name, value in optional:
        if value is not None:
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a str")
            body[name] = value
    if payload is not None:
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")
        if payload_hash is not None:
            raise ValueError("give payload or payload_hash, not both")
        _check_payload(payload)
        body["payload"] = dict(payload)
    return body


def _encode(body: dict[str, object]) -> bytes:
    try:
        text = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    except RecursionError:
        raise ValueError("payload is nested too deeply") from None
    return text.encode("utf-8")


def _check_payload(payload: Mapping[object, object]) -> None:
    # json.dumps turns 1, True and None keys into strings, which can collide.
    stack: list[tuple[object, int]] = [(payload, 0)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (Mapping, list, tuple)):
            if depth >= MAX_DEPTH:
                raise ValueError(f"payload is nested deeper than {MAX_DEPTH} levels")
            if isinstance(value, Mapping):
                if not all(isinstance(k, str) for k in value):
                    raise TypeError("payload keys must be str")
                stack += [(v, depth + 1) for v in value.values()]
            else:
                stack += [(v, depth + 1) for v in value]


def _rfc3339(at: object) -> str:
    if isinstance(at, str):
        return at
    if not isinstance(at, datetime):
        raise TypeError("occurred_at must be a datetime or a str")
    if at.utcoffset() is None:
        raise ValueError("occurred_at must be timezone-aware")
    try:
        u = at.astimezone(timezone.utc)
    except OverflowError:
        raise ValueError("occurred_at is out of range") from None
    return (
        f"{u.year:04d}-{u.month:02d}-{u.day:02d}T"
        f"{u.hour:02d}:{u.minute:02d}:{u.second:02d}.{u.microsecond:06d}Z"
    )


def _answer(
    status: int, retry_after: str | None, body: bytes | None, sent: str
) -> Receipt | VitnumError | _Retry:
    doc = _decoded(body)
    if status in (200, 201):
        return _receipt(doc, sent)
    if status == 401:
        return Unauthorized()
    if status == 409:
        conflict = _code(doc)
        if conflict in ("event_id_conflict", "unknown"):
            return EventIdConflict()
        return Refused(409, conflict)
    if status == 400:
        field, code = doc.get("field"), doc.get("code")
        if doc.get("error") == "invalid_event" and isinstance(field, str) and isinstance(code, str):
            if not _TEXT.match(field):
                return Refused(400, "unknown")
            return InvalidEvent(field, code if _TEXT.match(code) else "unknown")
        return Refused(400, _code(doc))
    if status in (429, 503):
        wait = _wait(retry_after)
        if wait <= _MAX_WAIT:
            return _Retry(f"status_{status}", wait + _jitter(), None)
        return Unavailable(f"status_{status}")
    if status in (502, 504):
        return _Retry(f"status_{status}", 0.25 + _jitter(), None)
    return Refused(status, _code(doc))


def _read(response: http.client.HTTPResponse) -> bytes | None:
    """The body, or None when it is larger than the client reads."""
    if response.length is not None and response.length > _MAX_BODY:
        return None
    body = response.read(_MAX_BODY + 1)
    return None if len(body) > _MAX_BODY else body


def _receipt(doc: dict[str, object], sent: str) -> Receipt | Unavailable:
    event_id, seq, event_hash = doc.get("event_id"), doc.get("sequence_num"), doc.get("event_hash")
    stream, mode = doc.get("stream"), doc.get("content_mode")
    interval = doc.get("heartbeat_interval")
    if (
        event_id == sent
        and isinstance(event_id, str)
        and isinstance(seq, int)
        and not isinstance(seq, bool)
        and seq >= 0
        and isinstance(event_hash, str)
        and _HASH.match(event_hash)
        and _label(stream)
        and _label(mode)
        and _interval(interval)
    ):
        return Receipt(
            event_id,
            seq,
            event_hash,
            cast("str | None", stream),
            cast("str | None", mode),
            cast("int | None", interval),
        )
    return Unavailable("malformed_receipt")


def _label(value: object) -> bool:
    return value is None or (isinstance(value, str) and _TEXT.match(value) is not None)


def _interval(value: object) -> bool:
    return value is None or (
        isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 86400
    )


def _decoded(body: bytes | None) -> dict[str, object]:
    if body is None:
        return {}
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _code(doc: dict[str, object]) -> str:
    code = doc.get("error")
    return code if isinstance(code, str) and _TEXT.match(code) else "unknown"


def _wait(retry_after: str | None) -> float:
    match = _RETRY_AFTER.match(retry_after or "")
    if match is None:
        return 1.0
    digits = match[1].lstrip("0")
    return math.inf if len(digits) > 9 else float(int(digits or "0"))


def _jitter() -> float:
    return random.randint(1, 250) / 1000  # noqa: S311


def _failure(error: Exception, late: bool = False) -> Unavailable | _Retry:
    cause: BaseException = error
    if isinstance(error, urllib.error.URLError):
        if not isinstance(error.reason, BaseException):
            return _lasting("config", error)
        cause = error.reason
    if late:
        timeout = TimeoutError("attempt timed out")
        timeout.__cause__ = cause
        return _Retry("timeout", 0.25 + _jitter(), _bare(timeout))
    reason = _transient(cause)
    if reason is None:
        return _lasting("tls" if isinstance(cause, ssl.SSLError) else "config", cause)
    return _Retry(reason, 0.25 + _jitter(), _bare(cause))


def _transient(cause: BaseException) -> str | None:
    if isinstance(cause, (ssl.SSLEOFError, ssl.SSLZeroReturnError)):
        return "connection"
    if isinstance(cause, ssl.SSLError):
        return None
    if isinstance(cause, TimeoutError):
        return "timeout"
    if isinstance(cause, (OSError, http.client.HTTPException)):
        return "connection"
    return None


def _lasting(reason: str, cause: BaseException) -> Unavailable:
    error = Unavailable(reason)
    error.__cause__ = _bare(cause)
    return error


def _bare(error: BaseException) -> BaseException:
    # Tracebacks of the HTTP stack hold the request headers in frame locals,
    # so drop them before the exception can reach a logger.
    seen: set[int] = set()
    stack = [error]
    while stack:
        e = stack.pop()
        if id(e) in seen:
            continue
        seen.add(id(e))
        e.__traceback__ = None
        stack += [
            x
            for x in (e.__cause__, e.__context__, getattr(e, "reason", None))
            if isinstance(x, BaseException)
        ]
    return error
