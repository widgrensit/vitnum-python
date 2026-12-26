import asyncio
import json
import re
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import datetime
from typing import Any

import pytest
from conftest import HASH, KEY, Reply, Server

from vitnum import (
    AsyncClient,
    AsyncSource,
    Client,
    InvalidEvent,
    Refused,
    Source,
    Unavailable,
    VitnumError,
    _source,
)

SYSTEM = "claims-triage"
OTHER_KEY = "vtn_source_key"
ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def event(event_id: str, **extra: Any) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "kind": "model.call",
        "occurred_at": "2026-12-23T09:00:00Z",
    } | extra


def stored(body: bytes, interval: int | None = None) -> Reply:
    doc = json.loads(body)
    answer = {
        "event_id": doc["event_id"],
        "sequence_num": 1,
        "event_hash": HASH,
        "heartbeat_interval": interval,
    }
    return Reply(201, json.dumps(answer).encode())


def receipts(interval: int | None = None) -> Callable[[bytes], Reply]:
    return lambda body: stored(body, interval)


def answers(by_kind: dict[str, Reply], interval: int | None = None) -> Callable[[bytes], Reply]:
    def answer(body: bytes) -> Reply:
        doc = json.loads(body)
        found = by_kind.get(doc["event_id"]) or by_kind.get(doc["kind"])
        return found or stored(body, interval)

    return answer


def down(body: bytes) -> Reply:
    return Reply(502, b"{}")


def posted(server: Server) -> list[dict[str, Any]]:
    return [json.loads(seen.body) for seen in list(server.seen)]


def numbers(server: Server) -> list[tuple[str, int]]:
    return [(d["kind"], d["source_seq"]) for d in posted(server)]


def wait_for(done: Callable[[], bool], seconds: float = 4.0) -> bool:
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if done():
            return True
        time.sleep(0.05)
    return False


def stop(source: Source) -> None:
    with source._cond:
        source._closed = True
        source._cond.notify()


def make(server: Server, **options: Any) -> Source:
    settings: dict[str, Any] = {"attempts": 1, "deadline": 2.0} | options
    client = Client(server.url, **settings)
    return Source(client, SYSTEM)


@pytest.fixture
def source(server: Server) -> Iterator[Source]:
    server.answer = receipts()
    s = make(server)
    yield s
    stop(s)


def test_events_are_numbered_from_one(server: Server, source: Source) -> None:
    for event_id in ("a", "b", "c"):
        assert source.send(**event(event_id)).event_id == event_id
    assert numbers(server) == [("model.call", 1), ("model.call", 2), ("model.call", 3)]
    assert {d["source"] for d in posted(server)} == {source.id}
    assert {d["ai_system"] for d in posted(server)} == {SYSTEM}
    assert re.fullmatch(f"[{ALPHABET}]{{26}}", source.id)


def test_ids_are_random_base32() -> None:
    ids = [_source._random_id() for _ in range(60)]
    assert all(len(i) == 26 for i in ids)
    assert all(len({i[p] for i in ids}) > 1 for p in range(26))
    assert set("".join(ids)) == set(ALPHABET)


def test_a_retry_keeps_its_number(server: Server, source: Source) -> None:
    server.answer = down
    with pytest.raises(Unavailable):
        source.send(**event("a"))
    server.answer = receipts()
    source.send(**event("a"))
    source.send(**event("b"))
    assert [(d["event_id"], d["source_seq"]) for d in posted(server)] == [
        ("a", 1),
        ("a", 1),
        ("b", 2),
    ]


def test_a_refused_number_is_recorded_as_refused(server: Server, source: Source) -> None:
    invalid = b'{"error":"invalid_event","field":"kind","code":"invalid_kind"}'
    server.answer = answers({"bad.kind": Reply(400, invalid)})
    with pytest.raises(InvalidEvent):
        source.send(**event("a", kind="bad.kind"))
    source.send(**event("b"))
    assert numbers(server) == [("bad.kind", 1), ("vitnum.refused", 1), ("model.call", 2)]
    refused = posted(server)[1]
    assert re.fullmatch("vitnum-[0-9a-f]{32}", refused["event_id"])
    assert "payload" not in refused
    assert "payload_hash" not in refused


def test_only_a_4xx_answer_is_refused(server: Server, source: Source) -> None:
    server.answer = answers(
        {
            "seq": Reply(409, b'{"error":"source_seq_conflict"}'),
            "key": Reply(401, b"{}"),
            "taken": Reply(409, b'{"error":"event_id_conflict"}'),
            "down": Reply(500, b"{}"),
            "edge": Reply(499, b"{}"),
        }
    )
    for event_id in ("seq", "key", "taken", "down", "edge"):
        with pytest.raises(VitnumError):
            source.send(**event(event_id))
    server.answer = receipts()
    source.send(**event("down"))
    refused = [n for k, n in numbers(server) if k == "vitnum.refused"]
    assert refused == [2, 3, 5]
    assert numbers(server)[-1] == ("model.call", 4)


def test_a_refused_filler_is_not_kept(server: Server, source: Source) -> None:
    server.answer = lambda body: Reply(400, b'{"error":"nope"}')
    with pytest.raises(Refused):
        source.send(**event("a"))
    assert numbers(server) == [("model.call", 1), ("vitnum.refused", 1)]
    assert source._unsent == {}


def test_a_filler_that_does_not_arrive_is_sent_again(
    server: Server, source: Source, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_source, "_RETRY", 0.2)
    server.answer = answers({"a": Reply(400, b"{}"), "vitnum.refused": Reply(502, b"{}")})
    with pytest.raises(Refused):
        source.send(**event("a"))
    server.answer = answers({"a": Reply(400, b"{}")})
    assert wait_for(lambda: not source._unsent)
    fillers = [d for d in posted(server) if d["kind"] == "vitnum.refused"]
    assert len(fillers) == 2
    assert fillers[0] == fillers[1]
    assert wait_for(lambda: source._retry_at is None)


def test_a_fill_teaches_the_interval(server: Server, source: Source) -> None:
    server.answer = answers({"a": Reply(400, b"{}")}, interval=1)
    with pytest.raises(Refused):
        source.send(**event("a"))
    assert wait_for(lambda: ("vitnum.heartbeat", 2) in numbers(server))


def test_a_quiet_source_sends_heartbeats(server: Server, source: Source) -> None:
    server.answer = receipts(1)
    assert source.send(**event("a")).heartbeat_interval == 1
    assert wait_for(lambda: ("vitnum.heartbeat", 2) in numbers(server))
    beat = posted(server)[1]
    assert beat["source"] == source.id
    assert "payload" not in beat
    assert "payload_hash" not in beat


def test_a_number_puts_the_heartbeat_off(server: Server, source: Source) -> None:
    server.answer = receipts(1)
    source.send(**event("a"))
    time.sleep(0.6)
    source.send(**event("b"))
    time.sleep(0.6)
    assert [k for k, _ in numbers(server)] == ["model.call", "model.call"]
    assert wait_for(lambda: ("vitnum.heartbeat", 3) in numbers(server))


def test_no_interval_stops_heartbeats(server: Server, source: Source) -> None:
    server.answer = receipts(1)
    source.send(**event("a"))
    server.answer = receipts()
    source.send(**event("b"))
    time.sleep(1.5)
    assert [k for k, _ in numbers(server)] == ["model.call", "model.call"]


def test_a_heartbeat_that_does_not_arrive_is_sent_again(server: Server, source: Source) -> None:
    server.answer = receipts(1)
    source.send(**event("a"))
    server.answer = down
    time.sleep(2.5)
    during = [d for d in posted(server) if d["kind"] == "vitnum.heartbeat"]
    server.answer = receipts(1)
    assert wait_for(lambda: not source._unsent)
    source.send(**event("b"))
    seqs = sorted({n for _, n in numbers(server)})
    assert {d["source_seq"] for d in during} == {2}
    assert len(during) >= 2
    assert all(d == during[0] for d in during)
    assert seqs == list(range(1, len(seqs) + 1))
    assert numbers(server)[-1] == ("model.call", seqs[-1])


def test_a_refused_heartbeat_is_not_kept(server: Server, source: Source) -> None:
    server.answer = answers({"vitnum.heartbeat": Reply(400, b"{}")}, interval=1)
    source.send(**event("a"))
    assert wait_for(lambda: ("vitnum.heartbeat", 2) in numbers(server))
    assert wait_for(lambda: not source._unsent)


def test_close_sends_the_last_number(server: Server, source: Source) -> None:
    source.send(**event("a"))
    source.send(**event("b"))
    source.close()
    assert numbers(server)[-1] == ("vitnum.source_closed", 3)
    assert re.fullmatch("vitnum-[0-9a-f]{32}", posted(server)[-1]["event_id"])
    with pytest.raises(Unavailable, match="source_closed"):
        source.send(**event("c"))
    with pytest.raises(Unavailable, match="source_closed"):
        source.close()
    assert len(server.seen) == 3


def test_close_sends_what_is_waiting_first(server: Server, source: Source) -> None:
    server.answer = answers({"a": Reply(400, b"{}"), "vitnum.refused": Reply(502, b"{}")})
    with pytest.raises(Refused):
        source.send(**event("a"))
    server.answer = answers({"a": Reply(400, b"{}")})
    source.close()
    assert numbers(server)[-2:] == [("vitnum.refused", 1), ("vitnum.source_closed", 2)]


def test_close_stops_resending_at_the_deadline(server: Server) -> None:
    server.answer = answers({"vitnum.heartbeat": Reply(hang=1.0)})
    source = make(server, timeout=0.2, deadline=0.3)
    with source._cond:
        for seq in range(1, 6):
            source._keep(seq, source._own("vitnum.heartbeat", seq))
        source._next = 6
    source.close()
    beats = [n for k, n in numbers(server) if k == "vitnum.heartbeat"]
    assert 1 <= len(beats) < 5
    assert numbers(server)[-1] == ("vitnum.source_closed", 6)


def test_a_failed_close_raises(server: Server, source: Source) -> None:
    server.answer = lambda body: Reply(422, b'{"error":"nope"}')
    with pytest.raises(Refused) as info:
        source.close()
    assert (info.value.status, info.value.code) == (422, "nope")
    with pytest.raises(Unavailable, match="source_closed"):
        source.send(**event("a"))


def test_a_with_block_closes(server: Server) -> None:
    server.answer = receipts()
    with make(server) as source:
        source.send(**event("a"))
    assert numbers(server) == [("model.call", 1), ("vitnum.source_closed", 2)]
    with make(server) as closed:
        closed.close()
    assert len(server.seen) == 3


def test_a_with_block_keeps_its_own_error(server: Server) -> None:
    server.answer = lambda body: Reply(422, b"{}")
    with pytest.raises(KeyError), make(server):
        raise KeyError("body")
    with pytest.raises(Refused), make(server):
        pass


def test_wrong_events_take_no_number(server: Server, source: Source) -> None:
    with pytest.raises(ValueError, match="reserved"):
        source.send(**event("a", kind="vitnum.heartbeat"))
    with pytest.raises(ValueError, match="source's"):
        source.send(**event("a", ai_system="other"))
    with pytest.raises(ValueError, match="timezone"):
        source.send(**event("a", occurred_at=datetime(2026, 12, 23)))
    with pytest.raises(TypeError):
        source.send(**event("a", payload={"a": object()}))
    assert server.seen == []
    source.send(**event("b", ai_system=SYSTEM))
    assert numbers(server) == [("model.call", 1)]


def test_wrong_arguments(server: Server) -> None:
    client = Client(server.url)
    with pytest.raises(TypeError, match="Client"):
        Source(AsyncClient(server.url), SYSTEM)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="AsyncClient"):
        AsyncSource(client, SYSTEM)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ai_system"):
        Source(client, 1)  # type: ignore[arg-type]


def test_numbers_awaiting_a_retry_are_capped(source: Source) -> None:
    for n in range(1, 10_002):
        assert source._number(str(n)) == n
    assert len(source._pending) == 10_000
    assert "1" not in source._pending
    assert source._pending["10001"] == 10_001


def test_waiting_heartbeats_are_capped(source: Source) -> None:
    with source._cond:
        for seq in range(1, 1_002):
            source._keep(seq, {"source_seq": seq})
        source._keep(1_001, {"source_seq": 1_001})
    assert len(source._unsent) == 1_000
    assert 1 not in source._unsent
    assert 2 in source._unsent


def test_at_most_64_are_in_flight(server: Server, source: Source) -> None:
    server.answer = lambda body: replace(stored(body), hang=0.3)
    with source._cond:
        for seq in range(1, 101):
            source._keep(seq, source._own("vitnum.heartbeat", seq))
        source._pump()
        source._pump()
        flying = len(source._flying)
    assert flying == 64
    assert wait_for(lambda: len(server.seen) >= 64)
    assert wait_for(lambda: not source._flying)
    assert len(source._unsent) == 36


def test_async_source(server: Server) -> None:
    server.answer = receipts()

    async def run() -> AsyncSource:
        async with AsyncSource(AsyncClient(server.url), SYSTEM) as source:
            await source.send(**event("a"))
        with pytest.raises(Unavailable, match="source_closed"):
            await source.close()
        return source

    source = asyncio.run(run())
    assert numbers(server) == [("model.call", 1), ("vitnum.source_closed", 2)]
    assert {d["source"] for d in posted(server)} == {source.id}
    assert repr(source).startswith("AsyncSource(id=")


def printed(error: BaseException) -> str:
    return "".join(traceback.TracebackException.from_exception(error, capture_locals=True).format())


def test_key_kept_out(server: Server) -> None:
    server.answer = answers({"a": Reply(400, b"{}"), "vitnum.source_closed": Reply(422, b"{}")})
    source = Source(Client(server.url, key=OTHER_KEY, attempts=1), SYSTEM)
    forms = [repr(source), str(source)]
    other = AsyncSource(AsyncClient(server.url, key=OTHER_KEY), SYSTEM)
    forms.append(repr(other))
    stop(other._source)
    with pytest.raises(Refused) as refused:
        source.send(**event("a"))
    with pytest.raises(Refused) as closed:
        source.close()
    for error in (refused.value, closed.value):
        forms += [repr(error), str(error), printed(error)]
    for text in forms:
        assert OTHER_KEY not in text
        assert KEY not in text
    assert "<redacted>" in repr(source)


def test_shared_between_threads(server: Server, source: Source) -> None:
    threads = [threading.Thread(target=source.send, kwargs=event(f"e{n}")) for n in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(n for _, n in numbers(server)) == list(range(1, 21))
