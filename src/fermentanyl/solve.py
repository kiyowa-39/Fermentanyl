"""Best-effort auto-detection for raw CTF challenge data.

``solve`` is deliberately a convenience, not an oracle: it peels encodings,
identifies digests, recognises RSA PEM blocks, and tries the cheap classical
attacks.  Anything that needs a live callback (padding oracles, ECDSA nonces,
etc.) still belongs in the corresponding module.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .classical import caesar_bruteforce
from .decoders import auto_decode, decode_candidates, text_score
from .extract import extract
from .flags import first_flag
from .hashes import identify_hash
from .utils import (
    english_score,
    looks_like_text,
    printable_ratio,
    single_byte_xor_bruteforce,
    to_bytes,
)

__all__ = ["auto_solve", "classify", "solve"]

_ECC_HINTS = re.compile(
    r"\b(ecdsa|ecdh|elliptic|secp256k1|secp256r1|curve25519|ed25519|"
    r"curve|scalar|generator)\b",
    re.IGNORECASE,
)
_SYMMETRIC_HINTS = re.compile(
    r"\b(aes|gcm|cbc|ctr|ecb|chacha|poly1305|keystream|padding oracle)\b",
    re.IGNORECASE,
)
_PRNG_HINTS = re.compile(
    r"\b(lcg|mt19937|mersenne|rand|random|seed|state|xorshift)\b", re.IGNORECASE
)
_JWT_SHAPE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")


def _integer_outputs(text: str) -> list[int] | None:
    """Return a sequence of integers from JSON, comma- or line-separated text.

    Space-separated numbers are *not* treated as PRNG outputs: octal, binary and
    Morse encodings use the same shape, and guessing ``prng`` there would
    pre-empt the decoder.  The CLI still accepts whitespace-separated values.
    """
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
    except (TypeError, ValueError):
        parsed = None
    if (
        isinstance(parsed, list)
        and len(parsed) >= 3
        and all(isinstance(item, int) and not isinstance(item, bool) for item in parsed)
    ):
        return parsed
    if "\n" in stripped:
        chunks = stripped.splitlines()
    elif "," in stripped:
        chunks = stripped.split(",")
    else:
        return None
    values: list[int] = []
    for chunk in chunks:
        token = chunk.strip()
        if not token:
            continue
        try:
            values.append(int(token, 0))
        except ValueError:
            return None
    return values if len(values) >= 3 else None


def _jwt_header(text: str) -> dict[str, Any] | None:
    """Decode a JWT header without verifying the token."""
    if not _JWT_SHAPE.match(text.strip()):
        return None
    import base64

    part = text.strip().split(".", 1)[0]
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        header = json.loads(raw)
    except (ValueError, json.JSONDecodeError):
        return None
    return header if isinstance(header, dict) else None


def _json_rsa(text: str) -> dict[str, Any] | None:
    if not text.lstrip().startswith("{"):
        return None
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None

    interesting = {"n", "e", "d", "p", "q", "c", "ct", "ciphertext"}
    if not interesting.intersection(data):
        return None
    parsed: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, str) and value.isdigit():
            parsed[key] = int(value)
        elif isinstance(value, int):
            parsed[key] = value
        else:
            parsed[key] = value
    return parsed


def classify(
    data: str | bytes | bytearray | memoryview,
) -> dict[str, Any]:
    """Rank likely challenge types without attempting a full solve.

    The classifier is heuristic.  It returns a ``kind`` for the strongest guess,
    that guess's ``score``, and every candidate under ``candidates`` so callers
    can see close alternatives.  Recognised kinds are ``flag``, ``rsa``,
    ``encoding``, ``hash``, ``ecc``, ``symmetric``, ``prng``, ``jwt``,
    ``classical``, ``text`` and ``raw``.

    Example:
        >>> classify("ZmxhZ3t4fQ==")["kind"]
        'encoding'
        >>> classify("n = 3233\\ne = 17")["kind"]
        'rsa'
        >>> classify("5d41402abc4b2a76b9719d911017c592")["kind"]
        'hash'
    """
    raw = to_bytes(data)
    text: str | None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    found: dict[str, tuple[float, str]] = {}

    def add(kind: str, score: float, reason: str) -> None:
        previous = found.get(kind)
        if previous is None or score > previous[0]:
            found[kind] = (score, reason)

    if first_flag(raw) is not None:
        add("flag", 100.0, "contains a flag-shaped token")

    parsed = extract(raw)
    if parsed["kind"] in {"rsa_private_key", "rsa_public_key"}:
        add("rsa", 90.0, f"parsed as {parsed['kind']}")
    elif parsed["kind"] in {"values", "json"}:
        fields = set(parsed["value"]) if isinstance(parsed["value"], dict) else set()
        if fields & {"n", "e", "d", "p", "q", "phi"}:
            add("rsa", 85.0, "labelled RSA integers")

    if text is not None:
        decoded = decode_candidates(raw)
        if decoded:
            best = decoded[0]
            add(
                "encoding",
                min(85.0, 45.0 + max(0.0, best.score)),
                f"best decoder: {best.kind}",
            )
        if identify_hash(text):
            add("hash", 80.0, "digest-shaped hex string")
        if _ECC_HINTS.search(text):
            add("ecc", 65.0, "elliptic-curve keywords")
        if _SYMMETRIC_HINTS.search(text):
            add("symmetric", 60.0, "block/stream-cipher keywords")
        if _PRNG_HINTS.search(text):
            add("prng", 55.0, "generator or seed keywords")
        if _integer_outputs(text) is not None:
            add("prng", 70.0, "integer output sequence")
        if _jwt_header(text) is not None:
            add("jwt", 75.0, "JWT-shaped token")

        letters = sum(1 for char in text if char.isalpha())
        if letters >= 12:
            shift, _plaintext, score = caesar_bruteforce(text, top=1)[0]
            if shift != 0 and score > english_score(text) + 1.0:
                add("classical", 70.0, f"Caesar shift {shift} improves the text")
            else:
                add("classical", 25.0, "enough letters for a classical cipher")

        if looks_like_text(raw):
            add("text", 30.0, "mostly printable text")

    if not found:
        add("raw", 5.0, "no text or recognised structure")

    ordered = [
        {"kind": kind, "score": score, "reason": reason}
        for kind, (score, reason) in found.items()
    ]
    ordered.sort(key=lambda item: (-item["score"], item["kind"]))
    return {
        "kind": ordered[0]["kind"],
        "score": ordered[0]["score"],
        "candidates": ordered,
    }


def solve(
    data: str | bytes | bytearray | memoryview,
    *,
    max_depth: int = 10,
    try_classical: bool = True,
) -> dict[str, Any]:
    """Try to identify and solve common CTF encodings and simple ciphers.

    Detection order is:

    1. An already-visible flag.
    2. RSA PEM private/public keys.
    3. JSON objects containing RSA-style fields (``n``, ``e``, ``c``, ...).
    4. Nested URL/HTML, binary, octal, Morse, ROT47, hex, Base32/58/62/85/91,
       Base64, uuencode, gzip, bzip2 and zlib layers.
    5. Recognisable hash digests.
    6. Caesar shifts and single-byte XOR, ranked by English/quadgram score.

    The return value is a dictionary with ``kind``, ``value`` and ``details``
    keys.  ``kind`` is one of ``"flag"``, ``"rsa_private_key"``,
    ``"rsa_public_key"``, ``"rsa_parameters"``, ``"encoding"``, ``"hash"``,
    ``"prng"``, ``"jwt"``, ``"caesar"``, ``"xor"``, ``"text"`` or ``"raw"``.

    Args:
        data: Challenge data as text or bytes.
        max_depth: Maximum number of encoding layers to peel.
        try_classical: Set to ``False`` to skip the Caesar/XOR heuristics.

    Example:
        >>> solve("ZmxhZ3tmZXJtZW50YW55bH0=")["value"]
        b'flag{fermentanyl}'
        >>> solve("5d41402abc4b2a76b9719d911017c592")["details"]["candidates"][0]
        'MD5'
        >>> solve("flag{plain}")["kind"]
        'flag'
    """
    raw = to_bytes(data)
    try:
        text: str | None = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    visible = first_flag(raw)
    if visible is not None:
        return {"kind": "flag", "value": visible, "details": {"source": "input"}}

    if text is not None and "-----BEGIN" in text and "KEY-----" in text:
        from .rsa import load_private_key, load_public_key

        if "PRIVATE KEY" in text:
            try:
                key = load_private_key(text)
                return {"kind": "rsa_private_key", "value": key, "details": {}}
            except ValueError:
                pass
        try:
            key = load_public_key(text)
            return {"kind": "rsa_public_key", "value": key, "details": {}}
        except ValueError:
            pass

    if text is not None:
        params = _json_rsa(text)
        if params is not None:
            return {
                "kind": "rsa_parameters",
                "value": params,
                "details": {
                    "hint": "RSA values detected; factor n or apply an attack "
                    "from fermentanyl.rsa"
                },
            }

        outputs = _integer_outputs(text)
        if outputs is not None:
            return {
                "kind": "prng",
                "value": outputs,
                "details": {
                    "hint": "integer outputs detected; try fermentanyl.prng."
                    "seed_search or a generator-specific recovery helper"
                },
            }

        header = _jwt_header(text)
        if header is not None:
            return {
                "kind": "jwt",
                "value": text.strip(),
                "details": {
                    "alg": header.get("alg"),
                    "hint": "try fermentanyl.bruteforce.jwt_crack or jwt_alg_confusion",
                },
            }

    decoded, steps = auto_decode(raw, max_depth=max_depth)
    if steps:
        details: dict[str, Any] = {"steps": steps}
        flag = first_flag(decoded)
        if flag is not None:
            details["flag"] = flag
        return {"kind": "encoding", "value": decoded, "details": details}

    if text is not None:
        candidates = identify_hash(text)
        if candidates:
            return {
                "kind": "hash",
                "value": text.strip(),
                "details": {"candidates": candidates},
            }

    candidates: list[dict[str, Any]] = []
    if try_classical and text is not None:
        letters = sum(1 for ch in text if ch.isalpha())
        if letters >= 12:
            shift, plaintext, score = caesar_bruteforce(text, top=1)[0]
            if shift != 0 and score > english_score(text) + 1.0:
                flag = first_flag(plaintext)
                details = {
                    "shift": shift,
                    "score": score,
                    "quality": text_score(plaintext),
                }
                if flag is not None:
                    details["flag"] = flag
                candidates.append(
                    {"kind": "caesar", "value": plaintext, "details": details}
                )

    if try_classical and raw:
        best_key, plaintext, score = single_byte_xor_bruteforce(raw, top=1)[0]
        if (
            best_key != 0
            and looks_like_text(plaintext)
            and printable_ratio(plaintext) >= 0.95
            and score > english_score(raw) + 2.0
        ):
            flag = first_flag(plaintext)
            details = {
                "key": best_key,
                "score": score,
                "quality": text_score(plaintext),
            }
            if flag is not None:
                details["flag"] = flag
            candidates.append({"kind": "xor", "value": plaintext, "details": details})

    if candidates:
        return max(candidates, key=lambda item: item["details"]["quality"])

    if text is not None and looks_like_text(raw):
        return {"kind": "text", "value": text, "details": {}}
    return {"kind": "raw", "value": raw, "details": {}}


# Alias for people who prefer an explicit name in challenge scripts.
auto_solve = solve
