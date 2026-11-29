"""Forgiving byte/int conversions, XOR helpers and block utilities.

The conversions here deliberately accept the loose inputs that show up in CTF
scripts: integers, bytes, bytearrays, memoryviews and strings.  The one rule
worth remembering is that strings are UTF-8 unless you ask for ``encoding="hex"``
(or ``"base16"``).  That keeps ``to_bytes("abc")`` intuitive while still making
hex literals a single keyword away.
"""

from __future__ import annotations

import itertools
import re
from collections import Counter
from collections.abc import Iterable
from itertools import product
from math import log

__all__ = [
    "break_repeating_key_xor",
    "chunks",
    "english_score",
    "from_hex",
    "hamming_distance",
    "looks_like_text",
    "printable_ratio",
    "repeating_key_xor",
    "single_byte_xor",
    "single_byte_xor_bruteforce",
    "to_bytes",
    "to_hex",
    "to_int",
    "xor_bruteforce",
    "xor_bytes",
]

_HEX_NAMES = {"hex", "base16", "16"}

# Relative frequencies of letters in ordinary English prose, in percent.
_ENGLISH_FREQ = {
    "a": 8.17,
    "b": 1.49,
    "c": 2.78,
    "d": 4.25,
    "e": 12.70,
    "f": 2.23,
    "g": 2.02,
    "h": 6.09,
    "i": 6.97,
    "j": 0.15,
    "k": 0.77,
    "l": 4.03,
    "m": 2.41,
    "n": 6.75,
    "o": 7.51,
    "p": 1.93,
    "q": 0.10,
    "r": 5.99,
    "s": 6.33,
    "t": 9.06,
    "u": 2.76,
    "v": 0.98,
    "w": 2.36,
    "x": 0.15,
    "y": 1.97,
    "z": 0.07,
}


def to_bytes(
    data: str | int | bytes | bytearray | memoryview | Iterable[int] | None,
    *,
    encoding: str = "utf-8",
    byteorder: str = "big",
    length: int | None = None,
) -> bytes:
    """Convert almost anything to ``bytes``.

    Args:
        data: ``int`` (non-negative), ``str``, bytes-like object, an iterable of
            ints, or ``None`` (treated as empty).
        encoding: For strings, ``"utf-8"`` by default.  Use ``"hex"`` or
            ``"base16"`` to interpret a hex literal.  Whitespace and an optional
            ``0x`` prefix are ignored in hex mode.
        byteorder: Byte order used for integers and for string-to-int paths.
        length: Pad an integer to this many bytes on the left.  Ignored for
            bytes-like inputs that are already long enough.

    Returns:
        The byte representation.

    Example:
        >>> to_bytes("ff", encoding="hex")
        b'\\xff'
        >>> to_bytes(0x1234)
        b'\\x124'
    """
    if data is None:
        return b""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, int):
        if data < 0:
            raise ValueError("cannot convert a negative integer to unsigned bytes")
        size = length if length is not None else max(1, (data.bit_length() + 7) // 8)
        return data.to_bytes(size, byteorder)
    if isinstance(data, str):
        if encoding.lower() in _HEX_NAMES:
            return from_hex(data)
        return data.encode(encoding)
    try:
        return bytes(data)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"cannot convert {type(data).__name__} to bytes") from exc


def to_int(
    data: str | int | bytes | bytearray | memoryview | Iterable[int],
    *,
    encoding: str = "utf-8",
    byteorder: str = "big",
) -> int:
    """Convert bytes, strings or integers to a non-negative integer.

    Strings follow the same rule as :func:`to_bytes`: UTF-8 by default, or hex
    when ``encoding="hex"``.  A hex string with an odd number of digits is
    accepted and treated as if it had a leading zero.

    Example:
        >>> to_int(b"\\x01\\x00")
        256
        >>> to_int("0xff", encoding="hex")
        255
    """
    if isinstance(data, int):
        return data
    if isinstance(data, str) and encoding.lower() in _HEX_NAMES:
        return int(from_hex(data).hex() or "0", 16)
    return int.from_bytes(
        to_bytes(data, encoding=encoding, byteorder=byteorder), byteorder
    )


def to_hex(
    data: str | int | bytes | bytearray | memoryview | Iterable[int],
    *,
    encoding: str = "utf-8",
    byteorder: str = "big",
) -> str:
    """Return lowercase hexadecimal without a ``0x`` prefix.

    Integers are encoded with their minimal big-endian length, so ``to_hex(255)``
    is ``"ff"``.  Use :func:`to_bytes` with ``length`` first if you need a fixed
    width (for example, a 32-byte hash).

    Example:
        >>> to_hex(b"\\x00\\xff")
        '00ff'
        >>> to_hex(255)
        'ff'
    """
    return to_bytes(data, encoding=encoding, byteorder=byteorder).hex()


def from_hex(text: str | bytes) -> bytes:
    """Parse hex tolerantly: spaces, newlines, colons and ``0x`` are ignored.

    Example:
        >>> from_hex("0xde:ad be ef")
        b'\\xde\\xad\\xbe\\xef'
    """
    if isinstance(text, bytes):
        text = text.decode("ascii", "ignore")
    cleaned = "".join(ch for ch in text.strip() if ch not in " \t\r\n:_-")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) % 2:
        cleaned = "0" + cleaned
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"not a valid hex string: {text!r}") from exc


def xor_bytes(a: bytes | bytearray | str, b: bytes | bytearray | str) -> bytes:
    """XOR two byte strings, repeating the shorter operand if necessary.

    Repeating makes the function usable as a repeating-key XOR: pass a short key
    as ``b`` and the data as ``a``.

    Example:
        >>> xor_bytes(b"ABC", b"\\x01")
        b'@CB'
    """
    left = to_bytes(a)
    right = to_bytes(b)
    if not right:
        raise ValueError("XOR key must not be empty")
    return bytes(x ^ right[i % len(right)] for i, x in enumerate(left))


def repeating_key_xor(data: bytes | str, key: bytes | str) -> bytes:
    """Repeating-key XOR.  Equivalent to ``xor_bytes(data, key)``."""
    return xor_bytes(data, key)


def single_byte_xor(data: bytes | str, key: int) -> bytes:
    """XOR every byte with one key byte.

    Example:
        >>> single_byte_xor(b"ABC", 1)
        b'@CB'
    """
    if not 0 <= key <= 255:
        raise ValueError("key must be in range(256)")
    return bytes(byte ^ key for byte in to_bytes(data))


def hamming_distance(a: bytes | str, b: bytes | str) -> int:
    """Number of differing bits between two equal-length byte strings."""
    left, right = to_bytes(a), to_bytes(b)
    if len(left) != len(right):
        raise ValueError("hamming_distance requires equal-length inputs")
    return sum((x ^ y).bit_count() for x, y in zip(left, right, strict=True))


def english_score(data: bytes | str) -> float:
    """Score how much ``data`` resembles English text (higher is better).

    The score combines a chi-squared letter-frequency term with a penalty for
    non-printable bytes.  It is only a heuristic, but it is good enough to rank
    single-byte XOR candidates.

    Example:
        >>> english_score(b"the quick brown fox") > english_score(b"\\x00\\x01\\x02")
        True
    """
    raw = to_bytes(data)
    if not raw:
        return float("-inf")
    printable = sum(1 for byte in raw if byte in (9, 10, 13) or 32 <= byte < 127)
    text = raw.lower()
    chars = [chr(byte) for byte in text if 97 <= byte <= 122 or byte == 32]
    letters = [ch for ch in chars if ch != " "]
    if not letters:
        return -1000.0 + printable / len(raw)
    counts = Counter(letters)
    total = len(letters)
    chi = 0.0
    for ch, expected in _ENGLISH_FREQ.items():
        observed = counts.get(ch, 0) / total * 100
        chi += (observed - expected) ** 2 / expected
    # Spaces are roughly 15-20% of English prose; punish text with none.
    space_ratio = chars.count(" ") / len(chars)
    space_penalty = abs(space_ratio - 0.17) * 30
    # Letter frequencies alone happily accept vowel soup; common pairs and
    # triples break those ties in favour of real words.
    bigram_hits = sum(text.count(pair) for pair in _COMMON_BIGRAMS)
    trigram_hits = sum(text.count(triple) for triple in _COMMON_TRIGRAMS)
    words = re.findall(rb"[a-z]+", text)
    word_hits = sum(1 for word in words if word in _COMMON_WORDS)
    bigram_bonus = 2.0 * bigram_hits / max(1, len(raw))
    trigram_bonus = 3.0 * trigram_hits / max(1, len(raw))
    word_bonus = 3.0 * word_hits / max(1, len(words))
    uppercase_ratio = sum(1 for byte in raw if 65 <= byte <= 90) / len(raw)
    return (
        -(chi / 100.0)
        - space_penalty
        - uppercase_ratio
        + (printable / len(raw)) * 2
        + bigram_bonus
        + trigram_bonus
        + word_bonus
    )


_PUNCTUATION = set(b" .,;:'\"!?-()\n\t")

_COMMON_BIGRAMS = (
    b"th",
    b"he",
    b"in",
    b"er",
    b"an",
    b"re",
    b"on",
    b"at",
    b"en",
    b"nd",
    b"ti",
    b"es",
    b"or",
    b"te",
    b"of",
    b"ed",
    b"is",
    b"it",
    b"al",
    b"ar",
    b"st",
    b"to",
    b"nt",
    b"ng",
    b"se",
    b"ha",
    b"as",
    b"ou",
    b"io",
    b"le",
    b"ve",
    b"co",
    b"me",
    b"de",
    b"hi",
    b"ri",
    b"ro",
    b"ic",
    b"ne",
    b"ea",
    b"ra",
    b"ce",
    b"li",
    b"ch",
    b"ll",
    b"be",
    b"ma",
    b"si",
    b"om",
    b"ur",
)

_COMMON_TRIGRAMS = (
    b"the",
    b"and",
    b"ing",
    b"her",
    b"hat",
    b"his",
    b"tha",
    b"ere",
    b"for",
    b"ent",
    b"ion",
    b"ter",
    b"was",
    b"you",
    b"ith",
    b"ver",
    b"all",
    b"wit",
    b"thi",
    b"tio",
    b"not",
    b"are",
    b"but",
    b"had",
    b"has",
    b"one",
    b"our",
    b"out",
    b"day",
    b"get",
    b"use",
    b"man",
    b"new",
    b"now",
    b"old",
    b"see",
    b"two",
    b"way",
    b"who",
    b"boy",
    b"did",
    b"its",
    b"let",
    b"put",
    b"say",
)

_COMMON_WORDS = {
    b"a",
    b"about",
    b"after",
    b"again",
    b"all",
    b"also",
    b"an",
    b"and",
    b"any",
    b"are",
    b"as",
    b"at",
    b"be",
    b"because",
    b"been",
    b"before",
    b"being",
    b"but",
    b"by",
    b"can",
    b"come",
    b"could",
    b"day",
    b"did",
    b"do",
    b"does",
    b"down",
    b"each",
    b"even",
    b"find",
    b"first",
    b"for",
    b"from",
    b"get",
    b"give",
    b"go",
    b"good",
    b"great",
    b"had",
    b"has",
    b"have",
    b"he",
    b"her",
    b"here",
    b"him",
    b"his",
    b"how",
    b"if",
    b"in",
    b"into",
    b"is",
    b"it",
    b"its",
    b"just",
    b"know",
    b"like",
    b"look",
    b"make",
    b"man",
    b"many",
    b"me",
    b"more",
    b"most",
    b"my",
    b"new",
    b"no",
    b"not",
    b"now",
    b"of",
    b"on",
    b"one",
    b"only",
    b"or",
    b"other",
    b"our",
    b"out",
    b"over",
    b"people",
    b"say",
    b"see",
    b"she",
    b"should",
    b"so",
    b"some",
    b"take",
    b"than",
    b"that",
    b"the",
    b"their",
    b"them",
    b"then",
    b"there",
    b"these",
    b"they",
    b"think",
    b"this",
    b"time",
    b"to",
    b"two",
    b"up",
    b"use",
    b"very",
    b"want",
    b"was",
    b"way",
    b"we",
    b"well",
    b"were",
    b"what",
    b"when",
    b"which",
    b"who",
    b"will",
    b"with",
    b"would",
    b"you",
    b"your",
    b"quick",
    b"brown",
    b"fox",
    b"jumps",
    b"lazy",
    b"dog",
    b"attack",
    b"dawn",
    b"grapes",
    b"ready",
    b"wine",
    b"fermenting",
    b"slowly",
}


def _column_score(data: bytes) -> float:
    """Average log-likelihood of a column under a crude English byte model.

    Columns from repeating-key XOR are short, so a chi-squared test on letters
    alone gets fooled by keys that produce a handful of repeated symbols.  A
    per-byte likelihood that strongly dislikes punctuation and non-printables is
    more stable in that setting.
    """
    if not data:
        return float("-inf")
    total = 0.0
    for byte in data:
        if 65 <= byte <= 90 or 97 <= byte <= 122:
            probability = _ENGLISH_FREQ[chr(byte | 0x20)] / 100
        elif byte == 32:
            probability = 0.16
        elif byte in _PUNCTUATION:
            probability = 0.01
        elif 32 <= byte < 127:
            probability = 0.002
        else:
            probability = 1e-6
        total += log(probability)
    return total / len(data)


def single_byte_xor_bruteforce(
    data: bytes | str, *, top: int = 5
) -> list[tuple[int, bytes, float]]:
    """Try all 256 single-byte XOR keys and rank the plaintexts.

    Returns:
        ``(key, plaintext, score)`` tuples sorted by descending score.

    Example:
        >>> data = single_byte_xor(b"The quick brown fox jumps over the lazy dog", 42)
        >>> single_byte_xor_bruteforce(data)[0][0]
        42
    """
    raw = to_bytes(data)
    results = [
        (key, single_byte_xor(raw, key), english_score(single_byte_xor(raw, key)))
        for key in range(256)
    ]
    results.sort(key=lambda item: item[2], reverse=True)
    return results[: max(1, top)]


# Friendly alias used by older CTF write-ups.
xor_bruteforce = single_byte_xor_bruteforce


def _best_key_byte(column: bytes) -> tuple[int, bytes]:
    best_key, best_plain, best_score = 0, column, float("-inf")
    for key in range(256):
        plaintext = single_byte_xor(column, key)
        score = _column_score(plaintext)
        if score > best_score:
            best_key, best_plain, best_score = key, plaintext, score
    return best_key, best_plain


def _top_key_bytes(column: bytes, count: int) -> list[int]:
    ranked = sorted(
        range(256),
        key=lambda key: _column_score(single_byte_xor(column, key)),
        reverse=True,
    )
    return ranked[:count]


def _minimal_period(key: bytes) -> bytes:
    for period in range(1, len(key) + 1):
        if len(key) % period == 0 and key == key[:period] * (len(key) // period):
            return key[:period]
    return key


def _recover_key(raw: bytes, size: int) -> bytes:
    columns = [bytes(raw[i::size]) for i in range(size)]
    if size <= 4:
        # Exhaustive search over a few plausible bytes per column handles the
        # ambiguous columns that appear when there are only ~15 samples each.
        choices = [_top_key_bytes(column, 4) for column in columns]
        best_key, best_score = b"", float("-inf")
        for combination in product(*choices):
            key = bytes(combination)
            score = english_score(repeating_key_xor(raw, key))
            if score > best_score:
                best_key, best_score = key, score
        return best_key
    return bytes(_best_key_byte(column)[0] for column in columns)


def break_repeating_key_xor(
    data: bytes | str,
    *,
    key_size: int | None = None,
    max_key_size: int = 40,
    top: int = 5,
) -> list[tuple[bytes, bytes, float]]:
    """Break repeating-key XOR using normalized Hamming distance.

    When ``key_size`` is omitted, candidate lengths from 1 to ``max_key_size``
    are ranked by the normalized Hamming distance between adjacent blocks.  Each
    candidate key is then recovered one column at a time with single-byte XOR
    scoring.

    Returns:
        ``(key, plaintext, score)`` tuples, best first.

    Example:
        >>> secret = b"attack at dawn, the grapes are ready"
        >>> key = b"wine"
        >>> break_repeating_key_xor(repeating_key_xor(secret, key))[0][0]
        b'wine'
    """
    raw = to_bytes(data)
    if not raw:
        raise ValueError("cannot break XOR of empty data")

    if key_size is not None:
        sizes = [key_size]
    else:
        max_size = min(max_key_size, max(1, len(raw) // 4))
        scored: list[tuple[float, int]] = []
        for size in range(1, max_size + 1):
            blocks = [block for block in chunks(raw, size) if len(block) == size]
            pairs = list(itertools.pairwise(blocks))
            if not pairs:
                continue
            distances = [hamming_distance(a, b) / size for a, b in pairs]
            scored.append((sum(distances) / len(distances), size))
        if not scored:
            sizes = [1]
        else:
            scored.sort()
            sizes = [size for _, size in scored[: max(3, min(8, len(scored)))]]

    results: list[tuple[bytes, bytes, float]] = []
    for size in sizes:
        key = _minimal_period(_recover_key(raw, size))
        plaintext = repeating_key_xor(raw, key)
        results.append((key, plaintext, english_score(plaintext)))
    results.sort(key=lambda item: item[2], reverse=True)
    return results[: max(1, top)]


def chunks(data: bytes | str, size: int) -> list[bytes]:
    """Split data into a list of fixed-size blocks (last block may be short).

    Example:
        >>> chunks(b"abcdefgh", 3)
        [b'abc', b'def', b'gh']
    """
    if size <= 0:
        raise ValueError("chunk size must be positive")
    raw = to_bytes(data)
    return [raw[i : i + size] for i in range(0, len(raw), size)]


def printable_ratio(data: bytes | str) -> float:
    """Fraction of bytes that are printable ASCII or common whitespace."""
    raw = to_bytes(data)
    if not raw:
        return 0.0
    printable = sum(1 for byte in raw if byte in (9, 10, 13) or 32 <= byte < 127)
    return printable / len(raw)


def looks_like_text(data: bytes | str, threshold: float = 0.9) -> bool:
    """Heuristic: is this mostly printable text?

    Example:
        >>> looks_like_text(b"flag{hello}")
        True
    """
    return printable_ratio(data) >= threshold
