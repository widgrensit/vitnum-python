import time
from collections.abc import Iterator
from typing import Any

import pytest
from conftest import Pki, Reply, Server

from vitnum import Client, Receipt, Unavailable, VitnumError

EVENT: dict[str, Any] = {
    "event_id": "e1",
    "ai_system": "claims-triage",
    "kind": "model.call",
    "occurred_at": "2026-12-19T14:11:49.123456Z",
}


@pytest.fixture
def good(pki: Pki) -> Iterator[Server]:
    s = Server(pki.good)
    yield s
    s.close()


@pytest.fixture
def wrong_host(pki: Pki) -> Iterator[Server]:
    s = Server(pki.wrong_host)
    yield s
    s.close()


def refused(client: Client) -> Unavailable:
    start = time.monotonic()
    with pytest.raises(VitnumError) as info:
        client.send(**EVENT)
    assert time.monotonic() - start < 0.25, "a TLS failure must not be retried"
    assert isinstance(info.value, Unavailable)
    return info.value


def test_private_ca_given_as_pem(good: Server, pki: Pki) -> None:
    good.script(Reply())
    assert Client(good.url, cadata=pki.ca).send(**EVENT) == Receipt("e1", 7, "ab12")
    assert len(good.seen) == 1


def test_private_ca_given_as_file(good: Server, pki: Pki) -> None:
    url = good.url.replace("127.0.0.1", "localhost")
    assert Client(url, cafile=pki.ca_file).send(**EVENT).sequence_num == 7


def test_private_ca_refused_by_system_store(good: Server) -> None:
    error = refused(Client(good.url, attempts=3))
    assert error.reason == "tls"
    assert good.seen == []


def test_hostname_mismatch_refused(wrong_host: Server, pki: Pki) -> None:
    error = refused(Client(wrong_host.url, cadata=pki.ca, attempts=3))
    assert error.reason == "tls"
    assert "hostname" in str(error.__cause__).lower() or "IP address" in str(error.__cause__)
    assert wrong_host.seen == []
