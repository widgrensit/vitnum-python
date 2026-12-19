import hashlib
import hmac
import math
import re
import secrets
from collections.abc import Mapping

MAX_SAFE = 2**53 - 1
MIN_KEY = 32

_SURROGATE = re.compile("[\ud800-\udfff]")
_ESCAPES = {i: f"\\u{i:04x}" for i in range(0x20)} | {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def commitment(key: bytes, data: bytes) -> str:
    """Lowercase hex HMAC-SHA256 of `data` under `key`, for `payload_hash`.

    `key` must be at least 32 bytes and kept secret, so that short or
    guessable content cannot be confirmed by hashing guesses.
    """
    if not isinstance(key, bytes) or not isinstance(data, bytes):
        raise TypeError("key and data must be bytes")
    if len(key) < MIN_KEY:
        raise ValueError(f"key must be at least {MIN_KEY} bytes")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def canonical(value: object) -> bytes:
    """`value` as RFC 8785 (JCS) canonical JSON, UTF-8 encoded."""
    return _encode(value).encode("utf-8")


def commitment_of(key: bytes, value: object) -> str:
    """`commitment(key, canonical(value))`."""
    return commitment(key, canonical(value))


def new_event_id() -> str:
    """40 lowercase hex characters (160 bits) from a CSPRNG."""
    return secrets.token_hex(20)


def _encode(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE:
            raise ValueError("integer beyond 2^53 - 1")
        return str(int(value))
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(v) for v in value) + "]"
    if isinstance(value, Mapping):
        return _object(value)
    raise TypeError(f"cannot canonicalise {type(value).__name__}")


def _object(value: Mapping[object, object]) -> str:
    members: dict[str, str] = {}
    for k, v in value.items():
        if not isinstance(k, str):
            raise TypeError("object keys must be str")
        if k in members:
            raise ValueError("duplicate object key")
        members[k] = _string(k) + ":" + _encode(v)
    # RFC 8785 orders keys by UTF-16 code units; big-endian UTF-16 bytes
    # compare the same way.
    keys = sorted(members, key=lambda k: k.encode("utf-16-be"))
    return "{" + ",".join(members[k] for k in keys) + "}"


def _string(value: str) -> str:
    if _SURROGATE.search(value):
        raise ValueError("unpaired surrogate in string")
    return '"' + value.translate(_ESCAPES) + '"'


def _number(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError("NaN and infinity are not JSON")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # repr gives the shortest digits that round-trip, as ECMAScript's
    # Number::toString wants; only the layout differs.
    mantissa, _, exp = repr(abs(value)).partition("e")
    whole, _, frac = mantissa.partition(".")
    raw = whole + frac
    digits = raw.lstrip("0")
    n = len(whole) + int(exp or 0) - (len(raw) - len(digits))
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * -n + digits
    else:
        e = n - 1
        lead = digits if k == 1 else digits[0] + "." + digits[1:]
        text = f"{lead}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + text
