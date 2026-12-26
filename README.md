# vitnum

Python client for [Vitnum](https://vitnum.eu)'s evidence API: send AI events
and keep the receipts. Standard library only, Python 3.10 or later. Python
3.10 reached its end of life in October 2026; support for it will be dropped
in a later release.

Pre-release. The API follows the Vitnum server and may change before 1.0.

## Install

```sh
pip install vitnum
```

## Send an event

```python
from datetime import datetime, timezone

import vitnum

client = vitnum.Client("https://vitnum.example.eu")  # key from VITNUM_KEY
receipt = client.send(
    event_id=vitnum.new_event_id(),
    ai_system="claims-triage",
    kind="model.call",
    occurred_at=datetime.now(timezone.utc),
)
print(receipt.sequence_num, receipt.event_hash)
```

The key is read from the environment variable `VITNUM_KEY` (or the one named
by `key_env`) for each send, so it can be rotated and is not kept in the
client. `key=` takes it directly instead. `vitnum.AsyncClient` has the same
surface with `await client.send(...)`.

Errors are subclasses of `vitnum.VitnumError`: `Unauthorized`,
`EventIdConflict`, `InvalidEvent(field, code)`, `Refused(status, code)` and
`Unavailable(reason)`, where `reason` is one of `status_429`, `status_502`,
`status_503`, `status_504`, `timeout`, `connection`, `tls`, `config`,
`malformed_receipt`, `key_unavailable` or `source_closed`, and the underlying
error is the `__cause__`. Wrong arguments, such as both `payload` and
`payload_hash`, raise `TypeError` or `ValueError` before anything is sent.

## Number what you send

A receipt proves an event arrived; it cannot show one that never did. A
numbered source can. Make one for each AI system and send through it:

```python
with vitnum.Source(client, "claims-triage") as source:
    receipt = source.send(
        event_id=vitnum.new_event_id(),
        kind="model.call",
        occurred_at=datetime.now(timezone.utc),
    )
```

The source makes a random id and gives each event the next number. Sending
the same `event_id` again after `Unavailable` keeps its number, so the
server stores it once; an event that is not well formed raises before it
takes one. A number whose event the server refused is sent as
`vitnum.refused`, so the chain shows a refusal there and not a gap. When the
AI system has a heartbeat interval, which every receipt carries, a quiet
source sends `vitnum.heartbeat` once per interval, and sends one that did
not arrive again rather than taking new numbers through an outage.
`close()`, or leaving the `with` block, sends `vitnum.source_closed` last;
a process that dies without closing sends none, and the server reports the
source silent. After a close, `send` raises `Unavailable("source_closed")`.
Kinds starting `vitnum.` belong to the source and raise `ValueError`.
`vitnum.AsyncSource` takes an `AsyncClient` and has the same surface with
`await` and `async with`. A 409 other than a reused event id is
`Refused(409, code)`, such as `source_closed`.

## Content as a commitment

An event carries at most one of `payload` (a dict, sent as it is) and
`payload_hash`. To prove content later without sending it, send its HMAC
under a key of at least 32 bytes that you keep:

```python
payload_hash = vitnum.commitment_of(commitment_key, {"prompt": prompt, "answer": answer})
```

`commitment_of` hashes the RFC 8785 canonical JSON of the value, so the same
content gives the same hash in every Vitnum client. `commitment(key, data)`
hashes bytes as they are.

## Retries, redirects and TLS

Busy answers, timeouts and lost connections are retried with the same body,
so an event is never recorded twice, until `deadline` (10 s) runs out.
`timeout` (5 s) bounds each attempt in wall-clock time, name resolution and a
server that answers one byte at a time included. Redirects are not followed.

The URL must be `https` except on loopback, and plain `http` never goes
through a proxy. For `https`, proxies come from the usual `https_proxy`
variable, read when the client is made, while `no_proxy` is checked on each
send. `cafile` or `cadata` replace the system CA store for a private CA; from
Python 3.13 the standard library verifies certificates strictly (RFC 5280),
so a private CA needs proper key usage, basic constraints and key identifier
extensions.

## Personal data

Never put personal data in `event_id`, `kind`, `trace_id` or
`parent_event_id`: they are hashed into the chain in the clear.

## Licence

MIT. The Vitnum server is a separate product with its own licence.
