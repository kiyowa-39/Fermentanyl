"""Pull RSA material out of the loose formats CTF challenges ship.

Challenges rarely agree on how to present numbers.  The helpers here accept
``n = 0x...`` lines, ``{"n": "..."}`` JSON (optionally Base64-wrapped), PEM
blocks and raw DER bytes, and normalise the result to integers.

Example:
    >>> parse_values("n = 0x0ca1\\ne = 65537\\nc = 2790")
    {'n': 3233, 'e': 65537, 'c': 2790}
    >>> extract_rsa('{"n": "3233", "e": 17}')["n"]
    3233
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .rsa import RSAPrivateKey, RSAPublicKey, load_private_key, load_public_key
from .utils import to_bytes

__all__ = [
    "RSA_FIELDS",
    "extract",
    "extract_file",
    "extract_key",
    "extract_rsa",
    "parse_values",
]

RSA_FIELDS = ("n", "e", "d", "p", "q", "c", "phi", "dp", "dq", "qinv")
"""RSA field names that :func:`parse_values` and :func:`extract_rsa` keep."""

_ALIASES = {
    "cipher": "c",
    "ciphertext": "c",
    "ct": "c",
    "modulus": "n",
    "private_exponent": "d",
    "public_exponent": "e",
    "prime1": "p",
    "prime2": "q",
}

_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*"
    r"(0[xX][0-9a-fA-F]+|\d+)"
)


def _text(data: str | bytes | bytearray | memoryview) -> str | None:
    if isinstance(data, str):
        return data
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        return None


def _normalise_key(key: str) -> str:
    lowered = key.lower()
    return _ALIASES.get(lowered, lowered)


def _coerce_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text, 10)
    except ValueError:
        return None


def parse_values(
    data: str | bytes | bytearray | memoryview,
    *,
    fields: Sequence[str] = RSA_FIELDS,
) -> dict[str, int]:
    """Parse labelled integers such as ``n = 0x...`` from text.

    Keys are matched case-insensitively and a few common aliases are folded in
    (``ct``/``ciphertext`` become ``c``, ``modulus`` becomes ``n``).  A repeated
    field keeps its last value.

    Args:
        data: Text or bytes to scan.
        fields: Field names to keep.  Defaults to :data:`RSA_FIELDS`.

    Returns:
        A dictionary of integer values; empty when nothing matched.

    Example:
        >>> parse_values("N: 3233, e=17, ct = 0xae6")
        {'n': 3233, 'e': 17, 'c': 2790}
        >>> parse_values("no numbers here")
        {}
    """
    text = _text(data)
    if text is None:
        return {}
    allowed = {field.lower() for field in fields}
    values: dict[str, int] = {}
    for match in _VALUE_RE.finditer(text):
        key = _normalise_key(match.group(1))
        if key not in allowed:
            continue
        number = _coerce_int(match.group(2))
        if number is not None:
            values[key] = number
    return values


def _parse_json(
    data: str | bytes | bytearray | memoryview,
) -> tuple[dict[str, Any], str] | None:
    text = _text(data)
    if text is None:
        return None
    stripped = text.strip()
    if not stripped:
        return None

    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            return parsed, "json"
        return None

    compact = "".join(stripped.split())
    if len(compact) < 8:
        return None
    # Accept both the standard and URL-safe alphabets without relying on
    # ``altchars`` (which rejects standard '+'/'/' characters on newer Pythons).
    normalised = compact.replace("-", "+").replace("_", "/")
    padded = normalised + "=" * (-len(normalised) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if isinstance(parsed, dict):
        return parsed, "base64_json"
    return None


def _coerce_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    converted: dict[str, Any] = {}
    for key, value in data.items():
        if not isinstance(key, str):
            continue
        number = _coerce_int(value)
        converted[key] = number if number is not None else value
    return converted


def _rsa_values(data: Mapping[str, Any]) -> dict[str, int]:
    values: dict[str, int] = {}
    for key, value in data.items():
        if not isinstance(key, str):
            continue
        normalised = _normalise_key(key)
        if normalised not in RSA_FIELDS:
            continue
        number = _coerce_int(value)
        if number is not None:
            values[normalised] = number
    return values


def extract_rsa(data: str | bytes | bytearray | memoryview) -> dict[str, int]:
    """Collect RSA integers from keys, labelled text, JSON or Base64 JSON.

    PEM and DER keys contribute ``n``/``e`` (and ``d``/``p``/``q`` for a private
    key).  Text values override JSON values when both are present.

    Args:
        data: Challenge text, JSON, a PEM block or raw DER bytes.

    Returns:
        Known RSA fields as integers.

    Example:
        >>> extract_rsa("p = 61\\nq = 53\\ne = 17\\nn = 3233")["p"]
        61
        >>> extract_rsa("nothing") == {}
        True
    """
    values: dict[str, int] = {}
    key = extract_key(data)
    if key is not None:
        values.update({"n": key.n, "e": key.e})
        if isinstance(key, RSAPrivateKey):
            values["d"] = key.d
            if key.p is not None:
                values["p"] = key.p
            if key.q is not None:
                values["q"] = key.q
    parsed = _parse_json(data)
    if parsed is not None:
        values.update(_rsa_values(parsed[0]))
    text = _text(data)
    if text is not None:
        values.update(parse_values(text))
    return values


def _load_candidate(
    loader: Callable[[str | bytes], RSAPublicKey | RSAPrivateKey],
    candidate: str | bytes,
) -> RSAPublicKey | RSAPrivateKey | None:
    try:
        return loader(candidate)
    except (ValueError, TypeError, IndexError):
        return None


def extract_key(
    data: str | bytes | bytearray | memoryview,
) -> RSAPublicKey | RSAPrivateKey | None:
    """Parse a PEM or DER RSA key, preferring the private key.

    Args:
        data: PEM text, PEM bytes or raw DER bytes.

    Returns:
        An :class:`~fermentanyl.rsa.RSAPrivateKey` or
        :class:`~fermentanyl.rsa.RSAPublicKey`, or ``None`` when the input is
        not a key this package can parse.

    Example:
        >>> extract_key(b"not a key") is None
        True
    """
    raw = to_bytes(data)
    candidates: list[str | bytes] = []
    if b"-----BEGIN" in raw:
        candidates.append(raw)
        with contextlib.suppress(UnicodeDecodeError):
            candidates.append(raw.decode("utf-8"))
    elif raw.startswith(b"\x30"):
        candidates.append(raw)
    else:
        return None

    for candidate in candidates:
        for loader in (load_private_key, load_public_key):
            key = _load_candidate(loader, candidate)
            if key is not None:
                return key
    return None


def extract(data: str | bytes | bytearray | memoryview) -> dict[str, Any]:
    """Identify RSA keys, JSON objects or labelled integers in one call.

    Args:
        data: Challenge text or bytes.

    Returns:
        A dictionary with ``kind`` (``rsa_private_key``, ``rsa_public_key``,
        ``json``, ``values`` or ``raw``), ``value`` and ``details``.

    Example:
        >>> extract("n=3233 e=17")["value"]
        {'n': 3233, 'e': 17}
        >>> extract(b"\\x00\\xff")["kind"]
        'raw'
    """
    key = extract_key(data)
    if key is not None:
        raw = to_bytes(data)
        return {
            "kind": (
                "rsa_private_key"
                if isinstance(key, RSAPrivateKey)
                else "rsa_public_key"
            ),
            "value": key,
            "details": {"source": "pem" if b"-----BEGIN" in raw else "der"},
        }

    parsed = _parse_json(data)
    if parsed is not None:
        obj, source = parsed
        return {
            "kind": "json",
            "value": _coerce_mapping(obj),
            "details": {"source": source},
        }

    text = _text(data)
    if text is not None:
        values = parse_values(text)
        if values:
            return {"kind": "values", "value": values, "details": {"source": "text"}}

    return {"kind": "raw", "value": to_bytes(data), "details": {}}


def extract_file(path: str | Path) -> dict[str, Any]:
    """Read a file and return :func:`extract`'s result.

    Args:
        path: File to read.

    Returns:
        The same dictionary as :func:`extract`, with ``details["path"]`` added.

    Example:
        >>> import tempfile
        >>> from pathlib import Path
        >>> with tempfile.TemporaryDirectory() as directory:
        ...     target = Path(directory) / "output.txt"
        ...     _ = target.write_text("n=3233 e=17")
        ...     extract_file(target)["value"]["n"]
        3233
    """
    target = Path(path)
    result = extract(target.read_bytes())
    result["details"] = {"path": str(target), **result["details"]}
    return result
