import json
import random
import re
import struct
from collections.abc import Iterator, Mapping
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from vitnum import canonical, commitment, commitment_of, new_event_id
from vitnum._client import _rfc3339

VECTORS: dict[str, Any] = json.loads((Path(__file__).parent / "vectors.json").read_text())
JCS_KEY = bytes.fromhex(VECTORS["jcs_commitment_key_hex"])


@pytest.mark.parametrize("vector", VECTORS["jcs"])
def test_jcs_vector(vector: dict[str, str]) -> None:
    out = canonical(json.loads(vector["input"]))
    assert out == vector["canonical"].encode()
    assert commitment(JCS_KEY, out) == vector["commitment"]
    assert commitment_of(JCS_KEY, json.loads(vector["input"])) == vector["commitment"]


@pytest.mark.parametrize("vector", VECTORS["hmac_sha256"])
def test_hmac_vector(vector: dict[str, str]) -> None:
    key = bytes.fromhex(vector["key_hex"])
    assert commitment(key, vector["data"].encode()) == vector["hex"]


@pytest.mark.parametrize("vector", VECTORS["rfc3339"])
def test_rfc3339_vector(vector: dict[str, Any]) -> None:
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    at = epoch + timedelta(microseconds=vector["unix_micros"])
    assert _rfc3339(at) == vector["text"]
    assert _rfc3339(at.astimezone(timezone(timedelta(hours=-5)))) == vector["text"]


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), [1.0, float("nan")]])
def test_refuses_nonfinite(value: object) -> None:
    with pytest.raises(ValueError, match="NaN"):
        canonical(value)


@pytest.mark.parametrize("value", [2**53, -(2**53), 2**64, {"a": [10**30]}])
def test_refuses_unsafe_int(value: object) -> None:
    with pytest.raises(ValueError, match="2\\^53"):
        canonical(value)


def test_safe_int_and_large_float() -> None:
    assert canonical([2**53 - 1, -(2**53 - 1), 2.0**60]) == (
        b"[9007199254740991,-9007199254740991,1152921504606847000]"
    )


@pytest.mark.parametrize("value", ["a\ud800", "\udfff", {"k\ud83d": 1}, ["\ud83d\ude00"]])
def test_refuses_lone_surrogate(value: object) -> None:
    with pytest.raises(ValueError, match="surrogate"):
        canonical(value)


class Twice(Mapping[str, int]):
    def __getitem__(self, key: str) -> int:
        return 1

    def __iter__(self) -> Iterator[str]:
        return iter(["a", "a"])

    def __len__(self) -> int:
        return 2


def test_refuses_duplicate_keys() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        canonical(Twice())


@pytest.mark.parametrize("value", [{1: "a"}, {None: 1}, {True: 1}])
def test_refuses_non_str_keys(value: object) -> None:
    with pytest.raises(TypeError, match="keys"):
        canonical(value)


@pytest.mark.parametrize("value", [b"x", {1, 2}, Decimal("1.5"), object()])
def test_refuses_other_types(value: object) -> None:
    with pytest.raises(TypeError):
        canonical(value)


def test_bool_is_not_number() -> None:
    assert canonical([True, False, 1, 0, None]) == b"[true,false,1,0,null]"
    assert canonical({"a": True}) == b'{"a":true}'


def test_tuple_and_negative_zero() -> None:
    assert canonical((1, -0.0, 0)) == b"[1,0,0]"


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (1.5, "1.5"),
        (-1.5, "-1.5"),
        (100.0, "100"),
        (123e-20, "1.23e-18"),
        (-1e21, "-1e+21"),
        (1.2e21, "1.2e+21"),
        (0.1 + 0.2, "0.30000000000000004"),
        (1e-6, "0.000001"),
        (1.5e-6, "0.0000015"),
        (1e-7, "1e-7"),
        (123456.789, "123456.789"),
        (5e-324, "5e-324"),
        (2.0**-1074 * 3, "1.5e-323"),
    ],
)
def test_number_form(value: float, text: str) -> None:
    assert canonical(value) == text.encode()


def test_numbers_round_trip() -> None:
    rng = random.Random(8785)  # noqa: S311
    for _ in range(20000):
        x = struct.unpack("<d", rng.getrandbits(64).to_bytes(8, "little"))[0]
        if x != x or x in (float("inf"), float("-inf")):
            continue
        text = canonical(x).decode()
        assert float(text) == x
        assert re.fullmatch(r"-?(0|[1-9]\d*)(\.\d*[1-9])?(e[+-][1-9]\d*)?", text), text


def test_string_escapes() -> None:
    assert canonical('\x00\x1f\x7f\u2028"\\/\b\t\n\f\r') == (
        '"\\u0000\\u001f\x7f\u2028\\"\\\\/\\b\\t\\n\\f\\r"'.encode()
    )


def test_keys_sort_by_utf16_units() -> None:
    assert canonical({"\U0001f600": 1, "\ufb33": 2}) == '{"\U0001f600":1,"\ufb33":2}'.encode()


def test_commitment_refuses_short_key() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        commitment(b"k" * 31, b"data")


@pytest.mark.parametrize(("key", "data"), [("k" * 32, b"d"), (b"k" * 32, "d")])
def test_commitment_wants_bytes(key: Any, data: Any) -> None:
    with pytest.raises(TypeError):
        commitment(key, data)


def test_new_event_id() -> None:
    ids = {new_event_id() for _ in range(100)}
    assert len(ids) == 100
    assert all(re.fullmatch("[0-9a-f]{40}", i) for i in ids)


REFUSALS: dict[str, tuple[str, list[object]]] = {
    "NaN, Infinity": ("NaN", [float("nan"), float("inf"), float("-inf")]),
    "native integer type": ("2\\^53", [2**53, -(2**53)]),
    "unpaired UTF-16 surrogate": ("surrogate", ["\ud800", {"\udc00": 1}]),
    "two equal keys": ("duplicate", [Twice()]),
}


@pytest.mark.parametrize("entry", VECTORS["jcs_must_refuse"])
def test_must_refuse_entry(entry: str) -> None:
    [(message, examples)] = [v for k, v in REFUSALS.items() if k in entry]
    for value in examples:
        with pytest.raises(ValueError, match=message):
            canonical(value)


def test_must_refuse_entries_all_known() -> None:
    assert len(VECTORS["jcs_must_refuse"]) == len(REFUSALS)


def nested(levels: int) -> list[Any]:
    root: list[Any] = []
    node = root
    for _ in range(levels - 1):
        child: list[Any] = []
        node.append(child)
        node = child
    return root


def test_depth_limit() -> None:
    assert canonical(nested(1000)) == b"[" * 1000 + b"]" * 1000
    with pytest.raises(ValueError, match="1000"):
        canonical(nested(1001))
    with pytest.raises(ValueError, match="1000"):
        canonical({"a": nested(1000)})


def test_cyclic_values_refused() -> None:
    loop: list[Any] = []
    loop.append(loop)
    with pytest.raises(ValueError, match="cyclic"):
        canonical(loop)
    member: dict[str, Any] = {}
    member["self"] = member
    with pytest.raises(ValueError, match="cyclic"):
        canonical(member)


class Loud(float):
    def __repr__(self) -> str:
        return f"Loud({float(self)!r})"

    def __float__(self) -> float:
        return 99.0


class Eleven(int):
    def __str__(self) -> str:
        return "eleven"

    def __repr__(self) -> str:
        return "eleven"

    def __index__(self) -> int:
        return 12


class Shout(str):
    def __str__(self) -> str:
        return "SHOUT"

    def translate(self, table: Any) -> str:
        return "SHOUT"

    def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
        return b"SHOUT"


def test_subclasses_write_their_value() -> None:
    assert canonical([Loud(1.5), Loud(2.0), Eleven(11)]) == b"[1.5,2,11]"
    assert canonical({Shout("b"): Shout("x\n"), "a": 1}) == b'{"a":1,"b":"x\\n"}'


def test_large_inputs_stay_linear() -> None:
    assert len(canonical("\x01" * 1_000_000)) == 6_000_002
    assert len(canonical(list(range(200_000)))) > 200_000


def test_mixed_nesting() -> None:
    value = [[1, {"b": [2.5, None]}], {"z": {}, "a": [[], "x"]}, 3]
    assert canonical(value) == b'[[1,{"b":[2.5,null]}],{"a":[[],"x"],"z":{}},3]'


def wrap(levels: int, inner: object, kind: str) -> object:
    value = inner
    for _ in range(levels):
        value = [value] if kind == "array" else {"a": value}
    return value


def test_depth_vector_is_known() -> None:
    depth = VECTORS["jcs_depth"]
    assert depth["max_containers"] == 1000
    assert len(depth["accepted"]) == 3
    assert len(depth["refused"]) == 2


def test_depth_accepted() -> None:
    assert canonical(wrap(1000, 1, "array")) == b"[" * 1000 + b"1" + b"]" * 1000
    assert canonical(wrap(1000, 1, "object")) == b'{"a":' * 1000 + b"1" + b"}" * 1000
    assert canonical(wrap(999, [], "array")) == b"[" * 1000 + b"]" * 1000


@pytest.mark.parametrize("kind", ["array", "object"])
def test_depth_refused(kind: str) -> None:
    with pytest.raises(ValueError, match="1000"):
        canonical(wrap(1001, 1, kind))
