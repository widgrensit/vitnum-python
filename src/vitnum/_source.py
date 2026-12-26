import asyncio
import contextlib
import functools
import math
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from types import TracebackType
from typing import TypeVar

from ._client import AsyncClient, Client, Receipt, _encode, _fields, _rfc3339
from ._errors import EventIdConflict, InvalidEvent, Refused, Unauthorized, Unavailable, VitnumError

_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
_PENDING = 10_000
_UNSENT = 1_000
_IN_FLIGHT = 64
_RETRY = 5.0
_HEARTBEAT = "vitnum.heartbeat"
_CLOSED = "vitnum.source_closed"
_REFUSED = "vitnum.refused"

_T = TypeVar("_T")


def _random_id() -> str:
    bits = secrets.randbits(130)
    return "".join(_ALPHABET[(bits >> (5 * (25 - i))) & 31] for i in range(26))


def _outcome(error: VitnumError) -> str:
    """Whether the server stored the event: a 4xx says no, anything else
    may be either."""
    if isinstance(error, Refused):
        if error.status == 409 and error.code == "source_seq_conflict":
            return "unknown"
        return "refused" if error.status < 500 else "unknown"
    if isinstance(error, (InvalidEvent, Unauthorized, EventIdConflict)):
        return "refused"
    return "unknown"


class Source:
    """Numbers every event it sends for one AI system, so the server can tell
    an event that never arrived from one that never happened. Safe to share
    between threads.

    It makes a random `id` and gives each event the next `source_seq` once
    the event is known to be well formed. An event sent again with the same
    `event_id` after `Unavailable` keeps its number (up to 10,000 awaiting a
    retry). A number whose event the server refused with a 4xx is sent as
    `vitnum.refused`. While receipts carry a `heartbeat_interval`, a source
    that has numbered nothing for that long sends `vitnum.heartbeat`; one
    that does not arrive is sent again with the same number and body, and
    no new number is taken for another while it waits. `close()`, or
    leaving a `with` block, sends waiting heartbeats, then
    `vitnum.source_closed`.
    """

    __slots__ = (
        "_client",
        "_closed",
        "_cond",
        "_flying",
        "_interval",
        "_last",
        "_next",
        "_pending",
        "_retry_at",
        "_system",
        "_unsent",
        "id",
    )

    def __init__(self, client: Client, ai_system: str) -> None:
        if not isinstance(client, Client):
            raise TypeError("client must be a vitnum.Client")
        if not isinstance(ai_system, str):
            raise TypeError("ai_system must be a str")
        self._client = client
        self._system = ai_system
        self.id = _random_id()
        self._cond = threading.Condition()
        self._next = 1
        self._pending: dict[str, int] = {}
        self._unsent: dict[int, dict[str, object]] = {}
        self._flying: set[int] = set()
        self._interval: int | None = None
        self._last = time.monotonic()
        self._retry_at: float | None = None
        self._closed = False
        threading.Thread(target=self._run, name="vitnum-source", daemon=True).start()

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(id={self.id!r}, ai_system={self._system!r}, "
            f"client={self._client!r})"
        )

    def __enter__(self) -> "Source":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._leave(exc_type is not None)

    def send(
        self,
        *,
        event_id: str,
        kind: str,
        occurred_at: datetime | str,
        ai_system: str | None = None,
        trace_id: str | None = None,
        parent_event_id: str | None = None,
        payload: Mapping[str, object] | None = None,
        payload_hash: str | None = None,
    ) -> Receipt:
        """`Client.send` with the next number. `ai_system`, if given, must be
        the source's. Raises `Unavailable("source_closed")` once closed."""
        if ai_system is not None and ai_system != self._system:
            raise ValueError("ai_system is not this source's")
        fields = _fields(
            event_id,
            self._system,
            kind,
            occurred_at,
            trace_id,
            parent_event_id,
            payload,
            payload_hash,
        )
        _encode(fields)
        seq = self._number(event_id)
        try:
            receipt = self._client._post({**fields, "source": self.id, "source_seq": seq})
        except VitnumError as e:
            outcome = _outcome(e)
            self._sent(event_id, seq, outcome, None)
            if outcome == "refused":
                self._fill(seq)
            raise
        self._sent(event_id, seq, "stored", receipt.heartbeat_interval)
        return receipt

    def close(self) -> None:
        """Send any waiting heartbeats, while the client's deadline allows,
        then `vitnum.source_closed` with the last number. Raises a
        `VitnumError` if the close is not stored, and
        `Unavailable("source_closed")` if the source is already closed."""
        with self._cond:
            if self._closed:
                raise Unavailable("source_closed")
            self._closed = True
            seq = self._take()
            waiting = [self._unsent[s] for s in sorted(self._unsent)]
        until = time.monotonic() + self._client._deadline
        for fields in waiting:
            if time.monotonic() >= until:
                break
            with contextlib.suppress(VitnumError):
                self._client._post(fields)
        self._client._post(self._own(_CLOSED, seq))

    def _leave(self, failing: bool) -> None:
        if self._closed:
            return
        try:
            self.close()
        except VitnumError:
            if not failing:
                raise

    def _own(self, kind: str, seq: int) -> dict[str, object]:
        return {
            "event_id": "vitnum-" + secrets.token_hex(16),
            "ai_system": self._system,
            "kind": kind,
            "occurred_at": _rfc3339(datetime.now(timezone.utc)),
            "source": self.id,
            "source_seq": seq,
        }

    def _take(self) -> int:
        seq = self._next
        self._next += 1
        self._last = time.monotonic()
        self._cond.notify()
        return seq

    def _number(self, event_id: str) -> int:
        with self._cond:
            if self._closed:
                raise Unavailable("source_closed")
            seq = self._pending.get(event_id)
            if seq is None:
                seq = self._take()
                if len(self._pending) >= _PENDING:
                    del self._pending[next(iter(self._pending))]
                self._pending[event_id] = seq
            return seq

    def _sent(self, event_id: str, seq: int, outcome: str, interval: int | None) -> None:
        with self._cond:
            if outcome != "unknown" and self._pending.get(event_id) == seq:
                del self._pending[event_id]
            if outcome == "stored":
                self._learn(interval)

    def _learn(self, interval: int | None) -> None:
        self._interval = interval
        self._cond.notify()

    def _fill(self, seq: int) -> None:
        # Sent before the refused send returns, so a close after it cannot
        # leave the number empty.
        fields = self._own(_REFUSED, seq)
        try:
            receipt = self._client._post(fields)
        except VitnumError as e:
            if _outcome(e) == "unknown":
                with self._cond:
                    self._keep(seq, fields)
                    self._retried()
            return
        with self._cond:
            self._learn(receipt.heartbeat_interval)

    def _keep(self, seq: int, fields: dict[str, object]) -> None:
        if seq not in self._unsent and len(self._unsent) >= _UNSENT:
            del self._unsent[min(self._unsent)]
        self._unsent[seq] = fields

    def _retried(self) -> None:
        if self._unsent and self._retry_at is None:
            self._retry_at = time.monotonic() + _RETRY
            self._cond.notify()

    def _run(self) -> None:
        with self._cond:
            while not self._closed:
                now = time.monotonic()
                beat_at = self._last + self._interval if self._interval else math.inf
                retry_at = math.inf if self._retry_at is None else self._retry_at
                due = min(beat_at, retry_at)
                if now < due:
                    self._cond.wait(None if due == math.inf else due - now)
                    continue
                if now >= retry_at:
                    self._retry_at = None
                    self._pump()
                if now >= beat_at:
                    self._beat()
                self._retried()

    def _beat(self) -> None:
        # A heartbeat still waiting is sent again instead of taking a new
        # number, so an outage leaves no run of missing numbers.
        if self._unsent:
            self._last = time.monotonic()
        else:
            seq = self._take()
            self._keep(seq, self._own(_HEARTBEAT, seq))
        self._pump()

    def _pump(self) -> None:
        due = [s for s in sorted(self._unsent) if s not in self._flying]
        for seq in due[: _IN_FLIGHT - len(self._flying)]:
            self._flying.add(seq)
            threading.Thread(
                target=self._deliver, args=(seq, self._unsent[seq]), daemon=True
            ).start()

    def _deliver(self, seq: int, fields: dict[str, object]) -> None:
        outcome, interval = "unknown", None
        try:
            receipt = self._client._post(fields)
            outcome, interval = "stored", receipt.heartbeat_interval
        except VitnumError as e:
            outcome = _outcome(e)
        finally:
            with self._cond:
                self._flying.discard(seq)
                if outcome != "unknown":
                    self._unsent.pop(seq, None)
                if outcome == "stored":
                    self._learn(interval)
                self._retried()


class AsyncSource:
    """`Source` for asyncio, on an `AsyncClient`'s thread pool."""

    __slots__ = ("_pool", "_source")

    def __init__(self, client: AsyncClient, ai_system: str) -> None:
        if not isinstance(client, AsyncClient):
            raise TypeError("client must be a vitnum.AsyncClient")
        self._source = Source(client._client, ai_system)
        self._pool = client._pool

    @property
    def id(self) -> str:
        return self._source.id

    def __repr__(self) -> str:
        return "Async" + repr(self._source)

    async def __aenter__(self) -> "AsyncSource":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._run(functools.partial(self._source._leave, exc_type is not None))

    async def send(
        self,
        *,
        event_id: str,
        kind: str,
        occurred_at: datetime | str,
        ai_system: str | None = None,
        trace_id: str | None = None,
        parent_event_id: str | None = None,
        payload: Mapping[str, object] | None = None,
        payload_hash: str | None = None,
    ) -> Receipt:
        """See `Source.send`."""
        return await self._run(
            functools.partial(
                self._source.send,
                event_id=event_id,
                kind=kind,
                occurred_at=occurred_at,
                ai_system=ai_system,
                trace_id=trace_id,
                parent_event_id=parent_event_id,
                payload=payload,
                payload_hash=payload_hash,
            )
        )

    async def close(self) -> None:
        """See `Source.close`."""
        await self._run(self._source.close)

    async def _run(self, call: Callable[[], _T]) -> _T:
        return await asyncio.get_running_loop().run_in_executor(self._pool, call)
