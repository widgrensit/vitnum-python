import hashlib
import hmac
import math
import re
import secrets
from collections.abc import Mapping
from json.encoder import encode_basestring

MAX_SAFE = 2**53 - 1
MAX_DEPTH = 1000
MIN_KEY = 32

_SURROGATE = re.compile("[\ud800-\udfff]")
_CONTAINERS = (list, tuple, Mapping)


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
    """`value` as RFC 8785 (JCS) canonical JSON, UTF-8 encoded.

    Takes None, bool, int (within 2^53 - 1), finite float, str, list, tuple
    and mappings with str keys, nested at most 1000 levels.
    """
    return _encode(value).encode("utf-8")


def commitment_of(key: bytes, value: object) -> str:
    """`commitment(key, canonical(value))`."""
    return commitment(key, canonical(value))


def new_event_id() -> str:
    """40 lowercase hex characters (160 bits) from a CSPRNG."""
    return secrets.token_hex(20)


def _encode(root: object) -> str:
    # Iterative, so depth is bounded by MAX_DEPTH and never by the
    # interpreter's recursion limit. Text on the stack is written as it is;
    # (value, depth) pairs are encoded.
    out: list[str] = []
    stack: list[str | tuple[object, int]] = [(root, 0)]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
            continue
        value, depth = item
        if not isinstance(value, _CONTAINERS):
            out.append(_scalar(value))
            continue
        if depth >= MAX_DEPTH:
            raise ValueError(f"nested deeper than {MAX_DEPTH} levels, or cyclic")
        if isinstance(value, Mapping):
            members = _members(value)
            if not any(isinstance(v, _CONTAINERS) for _, v in members):
                out.append("{" + ",".join(k + ":" + _scalar(v) for k, v in members) + "}")
                continue
            out.append("{")
            stack.append("}")
            for i in reversed(range(len(members))):
                key, member = members[i]
                stack.append((member, depth + 1))
                stack.append(("," if i else "") + key + ":")
        else:
            if not any(isinstance(v, _CONTAINERS) for v in value):
                out.append("[" + ",".join(map(_scalar, value)) + "]")
                continue
            out.append("[")
            stack.append("]")
            for i in reversed(range(len(value))):
                stack.append((value[i], depth + 1))
                if i:
                    stack.append(",")
    return "".join(out)


def _scalar(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return _integer(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    raise TypeError(f"cannot canonicalise {type(value).__name__}")


def _members(value: Mapping[object, object]) -> list[tuple[str, object]]:
    members: dict[str, object] = {}
    for k, v in value.items():
        if not isinstance(k, str):
            raise TypeError("object keys must be str")
        key = str.__str__(k)
        if key in members:
            raise ValueError("duplicate object key")
        members[key] = v
    keys = {key: _string(key) for key in members}
    # RFC 8785 orders keys by UTF-16 code units; big-endian UTF-16 bytes
    # compare the same way.
    ordered = sorted(members, key=lambda k: k.encode("utf-16-be"))
    return [(keys[k], members[k]) for k in ordered]


def _integer(value: int) -> str:
    n = int.__index__(value)
    if abs(n) > MAX_SAFE:
        raise ValueError("integer beyond 2^53 - 1")
    return str(n)


def _string(value: str) -> str:
    if _SURROGATE.search(value):
        raise ValueError("unpaired surrogate in string")
    # The same escapes as JSON.stringify: quote, backslash and U+0000-U+001F,
    # from a table, with lowercase hex.
    return encode_basestring(value)


def _number(value: float) -> str:
    # The base class's methods, so a subclass (numpy.float64) cannot change
    # the text.
    x = float.__float__(value)
    if not math.isfinite(x):
        raise ValueError("NaN and infinity are not JSON")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    # repr gives the shortest digits that round-trip, as ECMAScript's
    # Number::toString wants; only the layout differs.
    mantissa, _, exp = float.__repr__(abs(x)).partition("e")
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
