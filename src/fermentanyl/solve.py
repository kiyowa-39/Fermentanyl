"""Best-effort auto-detection for raw CTF challenge data.

``solve`` is deliberately a convenience, not an oracle: it peels encodings,
identifies digests, recognises RSA PEM blocks, and tries the cheap classical
attacks.  Anything that needs a live callback (padding oracles, ECDSA nonces,
etc.) still belongs in the corresponding module.
"""

from __future__ import annotations

import json
from typing import Any

from .classical import auto_decode, caesar_bruteforce
from .hashes import identify_hash
from .utils import (
    english_score,
    looks_like_text,
    printable_ratio,
    single_byte_xor_bruteforce,
    to_bytes,
)

__all__ = ["auto_solve", "solve"]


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


def solve(
    data: str | bytes | bytearray | memoryview,
    *,
    max_depth: int = 10,
    try_classical: bool = True,
) -> dict[str, Any]:
    """Try to identify and solve common CTF encodings and simple ciphers.

    Detection order is:

    1. RSA PEM private/public keys.
    2. JSON objects containing RSA-style fields (``n``, ``e``, ``c``, ...).
    3. Nested URL / hex / Base32 / Base64 encodings.
    4. Recognisable hash digests.
    5. Caesar shifts that clearly improve the English score.
    6. Single-byte XOR with a readable result.
    7. Plain text or raw bytes.

    The return value is a dictionary with ``kind``, ``value`` and ``details``
    keys.  ``kind`` is one of ``"rsa_private_key"``, ``"rsa_public_key"``,
    ``"rsa_parameters"``, ``"encoding"``, ``"hash"``, ``"caesar"``, ``"xor"``,
    ``"text"`` or ``"raw"``.

    Args:
        data: Challenge data as text or bytes.
        max_depth: Maximum number of encoding layers to peel.
        try_classical: Set to ``False`` to skip the Caesar/XOR heuristics.

    Example:
        >>> solve("ZmxhZ3tmZXJtZW50YW55bH0=")["value"]
        b'flag{fermentanyl}'
        >>> solve("5d41402abc4b2a76b9719d911017c592")["details"]["candidates"][0]
        'MD5'
    """
    raw = to_bytes(data)
    try:
        text: str | None = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None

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

    decoded, steps = auto_decode(raw, max_depth=max_depth)
    if steps:
        return {"kind": "encoding", "value": decoded, "details": {"steps": steps}}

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
                candidates.append(
                    {
                        "kind": "caesar",
                        "value": plaintext,
                        "details": {"shift": shift, "score": score},
                    }
                )

    if try_classical and raw:
        best_key, plaintext, score = single_byte_xor_bruteforce(raw, top=1)[0]
        if (
            best_key != 0
            and looks_like_text(plaintext)
            and printable_ratio(plaintext) >= 0.95
            and score > english_score(raw) + 2.0
        ):
            candidates.append(
                {
                    "kind": "xor",
                    "value": plaintext,
                    "details": {"key": best_key, "score": score},
                }
            )

    if candidates:
        return max(candidates, key=lambda item: item["details"]["score"])

    if text is not None and looks_like_text(raw):
        return {"kind": "text", "value": text, "details": {}}
    return {"kind": "raw", "value": raw, "details": {}}


# Alias for people who prefer an explicit name in challenge scripts.
auto_solve = solve
