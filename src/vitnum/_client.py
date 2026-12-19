import asyncio
import http.client
import json
import math
import os
import random
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import NamedTuple

from ._errors import (
    EventIdConflict,
    InvalidEvent,
    Refused,
    Unauthorized,
    Unavailable,
    VitnumError,
)

VERSION = "0.1.0"

_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})
_KEY = re.compile(r"vtn_[\x21-\x7e]*\Z")
_PRINTABLE = re.compile(r"[\x21-\x7e]+\Z")
_RETRY_AFTER = re.compile(r"([+-]?)(\d+)")
_MAX_WAIT = 2.0
_MAX_BODY = 1 << 20


@dataclass(frozen=True)
class Receipt:
    """The server's receipt for a stored event."""

    event_id: str
    sequence_num: int
    event_hash: str
    stream: str | None = None
    content_mode: str | None = None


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


class Client:
    """Sends AI events to a Vitnum server. Safe to share between threads.

    `url` must be `https`, or `http` on a loopback host. The key is read from
    the environment variable `key_env` for each send unless `key` gives it.
    `timeout` (seconds) applies to each socket operation of an attempt, so a
    server that trickles its answer can hold one attempt past it; `deadline`
    (seconds) bounds the whole send and no retry starts after it. `cafile` or
    `cadata` (PEM) replace the system CA store. Redirects are never followed.
    Proxies come from the standard environment variables, as in urllib.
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
        self._opener = _opener(cafile, cadata)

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
        body = _body(
            event_id, ai_system, kind, occurred_at, trace_id, parent_event_id, payload, payload_hash
        )
        secret = self._key or _Secret(os.environ.get(self._key_env))
        if not secret.valid():
            raise Unavailable("key_unavailable")
        until = time.monotonic() + self._deadline
        attempt = 1
        while True:
            timeout = max(0.001, min(self._timeout, until - time.monotonic()))
            outcome = self._attempt(body, secret, timeout)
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
        self, body: bytes, secret: _Secret, timeout: float
    ) -> Receipt | VitnumError | _Retry:
        # A fresh request each time: a proxy rewrites the one it is given.
        request = urllib.request.Request(  # noqa: S310 (scheme checked in _url)
            self._endpoint,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {secret.value}",
                "Content-Type": "application/json",
                "User-Agent": f"vitnum-python/{VERSION}",
            },
        )
        try:
            with self._opener.open(request, timeout=timeout) as response:
                status: int = response.status
                retry_after: str | None = response.headers.get("retry-after")
                answer: bytes = response.read(_MAX_BODY)
        except (OSError, http.client.HTTPException, ValueError) as e:
            return _failure(e)
        return _answer(status, retry_after, answer)


class AsyncClient:
    """`Client` for asyncio: `send` runs the blocking send in a worker thread.

    Cancelling `send` stops the wait but not the request already in flight.
    """

    __slots__ = ("_client",)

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
        return await asyncio.to_thread(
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
    cafile: str | os.PathLike[str] | None, cadata: str | bytes | None
) -> urllib.request.OpenerDirector:
    try:
        context = ssl.create_default_context(cafile=cafile, cadata=cadata)
    except (OSError, ValueError) as e:
        raise ValueError("cafile or cadata cannot be loaded") from e
    # No redirect or error-processing handler: every status, 3xx included,
    # comes back as a response.
    opener = urllib.request.OpenerDirector()
    opener.addheaders = []
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=context))
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


def _body(
    event_id: object,
    ai_system: object,
    kind: object,
    occurred_at: object,
    trace_id: object,
    parent_event_id: object,
    payload: object,
    payload_hash: object,
) -> bytes:
    body: dict[str, object] = {}
    for name, value in (("event_id", event_id), ("ai_system", ai_system), ("kind", kind)):
        if not isinstance(value, str):
            raise TypeError(f"{name} must be a str")
        body[name] = value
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
        body["payload"] = dict(payload)
    text = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return text.encode("utf-8")


def _rfc3339(at: object) -> str:
    if isinstance(at, str):
        return at
    if not isinstance(at, datetime):
        raise TypeError("occurred_at must be a datetime or a str")
    if at.utcoffset() is None:
        raise ValueError("occurred_at must be timezone-aware")
    u = at.astimezone(timezone.utc)
    return (
        f"{u.year:04d}-{u.month:02d}-{u.day:02d}T"
        f"{u.hour:02d}:{u.minute:02d}:{u.second:02d}.{u.microsecond:06d}Z"
    )


def _answer(status: int, retry_after: str | None, body: bytes) -> Receipt | VitnumError | _Retry:
    if status in (200, 201):
        return _receipt(_decoded(body))
    if status == 401:
        return Unauthorized()
    if status == 409:
        return EventIdConflict()
    if status == 400:
        doc = _decoded(body)
        field, code = doc.get("field"), doc.get("code")
        if doc.get("error") == "invalid_event" and isinstance(field, str) and isinstance(code, str):
            return InvalidEvent(field, code)
        return Refused(400, _code(doc))
    if status in (429, 503):
        wait = _wait(retry_after)
        if wait <= _MAX_WAIT:
            return _Retry(f"http_{status}", wait + _jitter(), None)
        return Unavailable(f"http_{status}")
    if status in (502, 504):
        return _Retry(f"http_{status}", 0.25 + _jitter(), None)
    return Refused(status, _code(_decoded(body)))


def _receipt(doc: dict[str, object]) -> Receipt | Unavailable:
    event_id, seq, event_hash = doc.get("event_id"), doc.get("sequence_num"), doc.get("event_hash")
    if (
        isinstance(event_id, str)
        and isinstance(seq, int)
        and not isinstance(seq, bool)
        and seq >= 0
        and isinstance(event_hash, str)
    ):
        stream, mode = doc.get("stream"), doc.get("content_mode")
        return Receipt(
            event_id,
            seq,
            event_hash,
            stream if isinstance(stream, str) else None,
            mode if isinstance(mode, str) else None,
        )
    return Unavailable("malformed_receipt")


def _decoded(body: bytes) -> dict[str, object]:
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _code(doc: dict[str, object]) -> str:
    code = doc.get("error")
    return code if isinstance(code, str) else "unknown"


def _wait(retry_after: str | None) -> float:
    match = _RETRY_AFTER.match(retry_after or "")
    if match is None:
        return 1.0
    digits = match[2].lstrip("0")
    if len(digits) > 9:
        return math.inf
    seconds = int(digits or "0")
    return 1.0 if match[1] == "-" and seconds else float(seconds)


def _jitter() -> float:
    return random.randint(1, 250) / 1000  # noqa: S311


def _failure(error: Exception) -> Unavailable | _Retry:
    cause: BaseException = error
    if isinstance(error, urllib.error.URLError):
        if not isinstance(error.reason, BaseException):
            return _lasting("config", error)
        cause = error.reason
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
    if isinstance(cause, socket.gaierror):
        return "dns"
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
