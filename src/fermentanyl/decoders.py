"""Encoding, compression and text-layer decoders used by :func:`fermentanyl.solve`.

The functions here are deliberately small and independent: each one converts one
representation and raises :class:`ValueError` when the input is not in that
representation.  :func:`decode_candidates` applies all of them to a single
layer and ranks the plausible results, which is what the auto-solver needs.

Example:
    >>> base58_decode(base58_encode(b"flag{base58}"))
    b'flag{base58}'
    >>> rot47("w6==@[ (@C=5P")
    'Hello, World!'
    >>> binary_decode("01100110 01101100 01100001 01100111")
    b'flag'
"""

from __future__ import annotations

import base64
import binascii
import bz2
import contextlib
import gzip
import html
import math
import re
import zlib
from collections import Counter
from dataclasses import dataclass
from urllib.parse import quote, unquote

from .flags import DEFAULT_PATTERN
from .utils import looks_like_text, printable_ratio, to_bytes

__all__ = [
    "B58_ALPHABET",
    "B62_ALPHABET",
    "Decoded",
    "auto_decode",
    "base32_decode",
    "base32_encode",
    "base58_decode",
    "base58_encode",
    "base62_decode",
    "base62_encode",
    "base85_decode",
    "base85_encode",
    "base91_decode",
    "base91_encode",
    "binary_decode",
    "binary_encode",
    "bz2_decompress",
    "decode_candidates",
    "decompress",
    "gzip_decompress",
    "html_decode",
    "morse_decode",
    "morse_encode",
    "octal_decode",
    "octal_encode",
    "quadgram_score",
    "rot47",
    "shannon_entropy",
    "text_score",
    "url_decode",
    "url_encode",
    "uu_decode",
    "zlib_decompress",
]

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
"""Bitcoin Base58 alphabet (no ``0``, ``O``, ``I`` or ``l``)."""

B62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
"""Default Base62 alphabet, digits then uppercase then lowercase."""

_B91_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    '!#$%&()*+,./:;<=>?@[]^_`{|}~"'
)

_B58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]+$")
_B62_RE = re.compile(r"^[0-9A-Za-z]+$")
_B85_RE = re.compile(r"^[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+$")
_B91_RE = re.compile(r"^[A-Za-z0-9!#$%&()*+,./:;<=>?@\[\]^_`{|}~\"]+$")
_BIN_RE = re.compile(r"^[01\s]+$")
_OCT_RE = re.compile(r"^\s*[0-7]{1,3}(?:\s+[0-7]{1,3})*\s*$")
_MORSE_RE = re.compile(r"^[.\-/ \t\r\n]+$")
_URL_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HTML_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);")
_FLAG_RE = re.compile(DEFAULT_PATTERN, re.IGNORECASE)

_MORSE = {
    ".-": "A",
    "-...": "B",
    "-.-.": "C",
    "-..": "D",
    ".": "E",
    "..-.": "F",
    "--.": "G",
    "....": "H",
    "..": "I",
    ".---": "J",
    "-.-": "K",
    ".-..": "L",
    "--": "M",
    "-.": "N",
    "---": "O",
    ".--.": "P",
    "--.-": "Q",
    ".-.": "R",
    "...": "S",
    "-": "T",
    "..-": "U",
    "...-": "V",
    ".--": "W",
    "-..-": "X",
    "-.--": "Y",
    "--..": "Z",
    "-----": "0",
    ".----": "1",
    "..---": "2",
    "...--": "3",
    "....-": "4",
    ".....": "5",
    "-....": "6",
    "--...": "7",
    "---..": "8",
    "----.": "9",
    ".-.-.-": ".",
    "--..--": ",",
    "..--..": "?",
    ".----.": "'",
    "-.-.--": "!",
    "-..-.": "/",
    "-.--.": "(",
    "-.--.-": ")",
    ".-...": "&",
    "---...": ":",
    "-.-.-.": ";",
    "-...-": "=",
    ".-.-.": "+",
    "-....-": "-",
    "..--.-": "_",
    ".-..-.": '"',
    "...-..-": "$",
    ".--.-.": "@",
}
_MORSE_REVERSE = {value: key for key, value in _MORSE.items()}


def _text(data: str | bytes | bytearray | memoryview) -> str:
    if isinstance(data, str):
        return data
    try:
        return bytes(data).decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("encoded text must be ASCII") from exc


# ---------------------------------------------------------------------------
# Base encodings
# ---------------------------------------------------------------------------


def base32_encode(data: str | bytes | bytearray | memoryview) -> str:
    """Encode bytes with RFC 4648 Base32 (uppercase, ``=`` padded).

    Example:
        >>> base32_encode(b"flag")
        'MZWGCZY='
    """
    return base64.b32encode(to_bytes(data)).decode("ascii")


def base32_decode(data: str | bytes) -> bytes:
    """Decode Base32, ignoring whitespace and fixing missing padding.

    The alphabet is case-insensitive, which matches the usual CTF presentation.

    Example:
        >>> base32_decode("mzwgczy")
        b'flag'
    """
    text = _text(data)
    cleaned = "".join(text.split()).upper()
    if not cleaned:
        return b""
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        return base64.b32decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("not a valid Base32 string") from exc


def base58_encode(data: str | bytes | bytearray | memoryview) -> str:
    """Encode bytes as Bitcoin Base58.

    Leading zero bytes are represented by leading ``1`` characters, so decoding
    round-trips exactly.

    Example:
        >>> base58_encode(b"hello")
        'Cn8eVZg'
    """
    raw = to_bytes(data)
    number = int.from_bytes(raw, "big")
    out: list[str] = []
    while number:
        number, remainder = divmod(number, 58)
        out.append(B58_ALPHABET[remainder])
    padding = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * padding + "".join(reversed(out))


def base58_decode(data: str | bytes) -> bytes:
    """Decode Bitcoin Base58, preserving leading-zero bytes.

    Example:
        >>> base58_decode("Cn8eVZg")
        b'hello'
    """
    text = _text(data).strip()
    if not text:
        return b""
    if not _B58_RE.match(text):
        raise ValueError("not a valid Base58 string")
    number = 0
    for char in text:
        number = number * 58 + B58_ALPHABET.index(char)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    padding = len(text) - len(text.lstrip("1"))
    return b"\x00" * padding + body


def base62_encode(
    data: str | bytes | bytearray | memoryview, *, alphabet: str = B62_ALPHABET
) -> str:
    """Encode bytes as Base62 using ``alphabet``.

    Like Base58, leading zero bytes become leading zero characters.

    Example:
        >>> base62_encode(b"\\x00hi").startswith("0")
        True
    """
    if len(alphabet) != 62 or len(set(alphabet)) != 62:
        raise ValueError("Base62 alphabet must contain 62 distinct characters")
    raw = to_bytes(data)
    number = int.from_bytes(raw, "big")
    out: list[str] = []
    while number:
        number, remainder = divmod(number, 62)
        out.append(alphabet[remainder])
    padding = len(raw) - len(raw.lstrip(b"\x00"))
    return alphabet[0] * padding + "".join(reversed(out))


def base62_decode(data: str | bytes, *, alphabet: str = B62_ALPHABET) -> bytes:
    """Decode Base62 produced with ``alphabet``.

    Example:
        >>> base62_decode(base62_encode(b"ferment")) == b"ferment"
        True
    """
    if len(alphabet) != 62 or len(set(alphabet)) != 62:
        raise ValueError("Base62 alphabet must contain 62 distinct characters")
    text = _text(data).strip()
    if not text:
        return b""
    table = {char: index for index, char in enumerate(alphabet)}
    number = 0
    for char in text:
        index = table.get(char)
        if index is None:
            raise ValueError(f"not a valid Base62 string: {char!r}")
        number = number * 62 + index
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    padding = len(text) - len(text.lstrip(alphabet[0]))
    return b"\x00" * padding + body


def base85_encode(data: str | bytes | bytearray | memoryview) -> str:
    """Encode bytes with Python's RFC 1924 Base85 (``b85``) alphabet."""
    return base64.b85encode(to_bytes(data)).decode("ascii")


def base85_decode(data: str | bytes) -> bytes:
    """Decode RFC 1924 Base85 text.

    Example:
        >>> base85_decode(base85_encode(b"flag")) == b"flag"
        True
    """
    text = "".join(_text(data).split())
    if not text:
        return b""
    return base64.b85decode(text)


def base91_encode(data: str | bytes | bytearray | memoryview) -> str:
    """Encode bytes with the standard basE91 alphabet."""
    raw = to_bytes(data)
    out: list[str] = []
    queue = 0
    bits = 0
    for byte in raw:
        queue |= byte << bits
        bits += 8
        if bits > 13:
            value = queue & 8191
            if value > 88:
                queue >>= 13
                bits -= 13
            else:
                value = queue & 16383
                queue >>= 14
                bits -= 14
            out.append(_B91_ALPHABET[value % 91])
            out.append(_B91_ALPHABET[value // 91])
    if bits:
        out.append(_B91_ALPHABET[queue % 91])
        if bits > 7 or queue > 90:
            out.append(_B91_ALPHABET[queue // 91])
    return "".join(out)


def base91_decode(data: str | bytes) -> bytes:
    """Decode standard basE91 text.

    Example:
        >>> base91_decode(base91_encode(b"flag")) == b"flag"
        True
    """
    text = "".join(_text(data).split())
    table = {char: index for index, char in enumerate(_B91_ALPHABET)}
    out = bytearray()
    queue = 0
    bits = 0
    value = -1
    for char in text:
        try:
            digit = table[char]
        except KeyError as exc:
            raise ValueError(f"not a valid Base91 string: {char!r}") from exc
        if value < 0:
            value = digit
            continue
        value += digit * 91
        queue |= value << bits
        bits += 13 if (value & 8191) > 88 else 14
        while bits > 7:
            out.append(queue & 0xFF)
            queue >>= 8
            bits -= 8
        value = -1
    if value >= 0:
        queue |= value << bits
        out.append(queue & 0xFF)
    return bytes(out)


# ---------------------------------------------------------------------------
# Text transforms
# ---------------------------------------------------------------------------


def rot47(data: str | bytes) -> str:
    """Apply ROT47 to every printable ASCII character.

    ROT47 is its own inverse: applying it twice returns the original text.

    Example:
        >>> rot47(rot47("flag{rot47}"))
        'flag{rot47}'
    """
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    out: list[str] = []
    for char in text:
        code = ord(char)
        if 33 <= code <= 126:
            out.append(chr(33 + (code - 33 + 47) % 94))
        else:
            out.append(char)
    return "".join(out)


def binary_encode(data: str | bytes | bytearray | memoryview) -> str:
    """Render bytes as space-separated 8-bit groups."""
    return " ".join(f"{byte:08b}" for byte in to_bytes(data))


def binary_decode(data: str | bytes) -> bytes:
    """Decode a string of ``0``/``1`` digits, ignoring whitespace.

    A trailing partial group is left-padded with zeros, which is the usual CTF
    convention for 7-bit ASCII.

    Example:
        >>> binary_decode("01100110 01101100 01100001 01100111")
        b'flag'
    """
    text = _text(data)
    if not _BIN_RE.match(text):
        raise ValueError("binary input may only contain 0, 1 and whitespace")
    groups = text.split()
    if not groups:
        raise ValueError("binary input must not be empty")
    if len(groups) > 1:
        values = []
        for group in groups:
            if len(group) > 8:
                raise ValueError("binary groups must contain at most 8 bits")
            values.append(int(group, 2))
        return bytes(values)
    bits = groups[0]
    if len(bits) % 8:
        bits = bits.rjust((len(bits) + 7) // 8 * 8, "0")
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def octal_encode(data: str | bytes | bytearray | memoryview) -> str:
    """Render bytes as space-separated 3-digit octal groups."""
    return " ".join(f"{byte:03o}" for byte in to_bytes(data))


def octal_decode(data: str | bytes) -> bytes:
    """Decode whitespace-separated octal byte values (``0``-``377``).

    A continuous string whose length is a multiple of three is split into
    3-digit groups.

    Example:
        >>> octal_decode("146 154 141 147")
        b'flag'
    """
    text = _text(data).strip()
    if not text or any(char not in "01234567" and not char.isspace() for char in text):
        raise ValueError("not a valid octal byte string")
    tokens = text.split()
    if len(tokens) == 1 and len(tokens[0]) > 3:
        token = tokens[0]
        if len(token) % 3:
            raise ValueError("continuous octal input must have a multiple of 3 digits")
        tokens = [token[index : index + 3] for index in range(0, len(token), 3)]
    values = []
    for token in tokens:
        value = int(token, 8)
        if value > 255:
            raise ValueError(f"octal value out of byte range: {token}")
        values.append(value)
    return bytes(values)


def morse_encode(data: str | bytes) -> str:
    """Encode text as Morse code, separating words with ``/``."""
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    words = []
    for word in text.upper().split():
        letters = []
        for char in word:
            code = _MORSE_REVERSE.get(char)
            if code is None:
                raise ValueError(f"no Morse code for {char!r}")
            letters.append(code)
        words.append(" ".join(letters))
    return " / ".join(words)


def morse_decode(data: str | bytes) -> str:
    """Decode Morse code using spaces between letters and ``/`` between words.

    Example:
        >>> morse_decode("..-. .-.. .- --. / -.-. - ..-.")
        'FLAG CTF'
    """
    text = _text(data).strip()
    if not text or not _MORSE_RE.match(text):
        raise ValueError("not a valid Morse code string")
    words = re.split(r"\s*/\s*", text)
    out: list[str] = []
    for word in words:
        letters: list[str] = []
        for token in word.split():
            code = _MORSE.get(token)
            if code is None:
                raise ValueError(f"unknown Morse code: {token!r}")
            letters.append(code)
        out.append("".join(letters))
    return " ".join(out)


def url_encode(data: str | bytes, *, safe: str = "") -> str:
    """Percent-encode text or bytes for a URL query component.

    Example:
        >>> url_encode("flag{url}")
        'flag%7Burl%7D'
    """
    return quote(to_bytes(data), safe=safe)


def url_decode(data: str | bytes) -> str:
    """Decode percent-encoded URL text.

    Example:
        >>> url_decode("flag%7Burl%7D")
        'flag{url}'
    """
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    return unquote(text)


def html_decode(data: str | bytes) -> str:
    """Decode HTML entities such as ``&amp;`` and ``&#x66;``."""
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    return html.unescape(text)


# ---------------------------------------------------------------------------
# Compression and uuencode
# ---------------------------------------------------------------------------


def zlib_decompress(data: bytes | bytearray | memoryview) -> bytes:
    """Decompress a zlib stream."""
    return zlib.decompress(bytes(data))


def gzip_decompress(data: bytes | bytearray | memoryview) -> bytes:
    """Decompress a gzip stream."""
    return gzip.decompress(bytes(data))


def bz2_decompress(data: bytes | bytearray | memoryview) -> bytes:
    """Decompress a bzip2 stream."""
    return bz2.decompress(bytes(data))


def decompress(data: bytes | bytearray | memoryview) -> bytes:
    """Decompress a gzip, bzip2 or zlib stream based on its magic bytes.

    Example:
        >>> decompress(gzip.compress(b"flag")) == b"flag"
        True
    """
    raw = bytes(data)
    if raw.startswith(b"\x1f\x8b"):
        return gzip_decompress(raw)
    if raw.startswith(b"BZh"):
        return bz2_decompress(raw)
    if len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            return zlib_decompress(raw)
        except zlib.error as exc:
            raise ValueError(f"not a zlib stream: {exc}") from exc
    raise ValueError("unknown compressed stream")


def uu_decode(data: str | bytes) -> bytes:
    """Decode a uuencoded block, with or without the ``begin``/``end`` lines."""
    text = data.decode("ascii") if isinstance(data, bytes) else data
    lines = text.splitlines()
    if lines and lines[0].lower().startswith("begin "):
        lines = lines[1:]
    out = bytearray()
    for line in lines:
        stripped = line.rstrip("\r\n")
        if stripped in {"", "`", "end"}:
            if stripped == "end":
                break
            continue
        try:
            out.extend(binascii.a2b_uu(stripped))
        except binascii.Error as exc:
            raise ValueError(f"not a uuencoded line: {stripped!r}") from exc
    if not out:
        raise ValueError("uuencoded input produced no data")
    return bytes(out)


# ---------------------------------------------------------------------------
# Ranking
# ---------------------------------------------------------------------------

# A compact English corpus.  Quadgram frequencies are computed once at import;
# the table only needs to separate prose from random-looking bytes, so a small
# sample is enough and keeps the package dependency-free.
_CORPUS = """
the quick brown fox jumps over the lazy dog and then runs into the old house
where the people are waiting with all their things before the night comes down
over the quiet town and the first light of the new day appears in the sky above
the trees and the water below the bridge near the market square.  we should
always write down what we see and what we think about the world around us
because there is much to learn from the small details of daily life.  the
secret message is hidden in the text and the key is the password that you will
find when you read the words with care.  common letters appear in a certain
order and the structure of the language gives us a way to tell real words from
noise.  a simple cipher changes the letters but keeps the spaces and the shape
of the sentence so the reader can still see the pattern of the original text.
flag secret cipher attack defend decrypt encrypt message challenge answer
ferment wine grape cellar harvest barrel yeast sugar water time patience
""".lower()

_QUADGRAM_COUNTS = Counter(
    _CORPUS[index : index + 4] for index in range(len(_CORPUS) - 3)
)
_QUADGRAM_TOTAL = sum(_QUADGRAM_COUNTS.values())
_QUADGRAM_VOCAB = len(_QUADGRAM_COUNTS)


def _normalise_text(text: str) -> str:
    cleaned = "".join(
        char if char.isascii() and char.isalpha() else " " for char in text.lower()
    )
    return " ".join(cleaned.split())


def shannon_entropy(data: bytes | str) -> float:
    """Shannon entropy of ``data`` in bits per byte (0 to 8).

    Example:
        >>> abs(shannon_entropy(b"aaaa")) < 1e-12
        True
        >>> shannon_entropy(bytes(range(256))) > 7.9
        True
    """
    raw = to_bytes(data)
    if not raw:
        return 0.0
    counts = Counter(raw)
    total = len(raw)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def quadgram_score(data: bytes | str) -> float:
    """Average log-probability of the four-letter chunks in ``data``.

    Higher is more English-like.  The table is built from a small built-in
    corpus, so the score is best used to rank candidates, not as an absolute
    probability.

    Example:
        >>> quadgram_score("the quick brown fox") > quadgram_score("qxzjvbk")
        True
    """
    text = _normalise_text(
        data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    )
    if len(text) < 4:
        return -10.0
    denominator = _QUADGRAM_TOTAL + 0.05 * _QUADGRAM_VOCAB
    floor = math.log(0.05 / denominator)
    total = 0.0
    for index in range(len(text) - 3):
        count = _QUADGRAM_COUNTS.get(text[index : index + 4], 0)
        total += math.log((count + 0.05) / denominator) if count else floor
    return total / (len(text) - 3)


def text_score(data: bytes | str) -> float:
    """Heuristic quality score for decoded bytes.

    Combines quadgram statistics, printable ratio, entropy and a large bonus for
    anything that looks like a CTF flag.  Higher is better.

    Example:
        >>> text_score(b"the quick brown fox") > text_score(b"\\x00\\xff\\x01")
        True
    """
    raw = to_bytes(data)
    if not raw:
        return float("-inf")
    printable = printable_ratio(raw)
    if printable < 0.75:
        return -40.0 + printable - 0.5 * shannon_entropy(raw)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return -30.0 + printable - 0.5 * shannon_entropy(raw)
    score = quadgram_score(text) + 2.0 * printable
    score -= max(0.0, shannon_entropy(raw) - 5.0) * 0.8
    if _FLAG_RE.search(text):
        score += 50.0
    return score


@dataclass(frozen=True, slots=True)
class Decoded:
    """One plausible single-layer decoding of the input.

    Attributes:
        kind: Short decoder name such as ``"base64"`` or ``"gzip"``.
        value: Decoded bytes.
        score: :func:`text_score` of ``value``; higher is more promising.
    """

    kind: str
    value: bytes
    score: float

    def __iter__(self):
        """Allow ``kind, value = decoded`` unpacking."""
        yield self.kind
        yield self.value


def _looks_encoded(raw: bytes) -> bool:
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return False
    compact = "".join(text.split())
    if len(compact) < 4:
        return False
    return bool(
        _URL_RE.search(text)
        or _HTML_RE.search(text)
        or _B58_RE.match(compact)
        or _B62_RE.match(compact)
        or _B85_RE.match(compact)
        or _B91_RE.match(compact)
        or (len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact))
        or (len(compact) >= 8 and re.fullmatch(r"[A-Za-z2-7]+=*", compact))
        or re.fullmatch(r"[A-Za-z0-9+/_-]+=*", compact)
    )


def _plausible(raw: bytes) -> bool:
    return bool(raw) and (
        looks_like_text(raw, 0.85) or _looks_encoded(raw) or _looks_compressed(raw)
    )


def _looks_compressed(raw: bytes) -> bool:
    if raw.startswith((b"\x1f\x8b", b"BZh")):
        return True
    return len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA)


def _add(candidates: list[Decoded], kind: str, value: bytes, raw: bytes) -> None:
    if value and value != raw and _plausible(value):
        candidates.append(Decoded(kind, value, text_score(value)))


def decode_candidates(
    data: str | bytes | bytearray | memoryview,
) -> list[Decoded]:
    """Try every single-layer decoder and return plausible results, best first.

    The input is never modified; call :func:`auto_decode` to peel layers
    recursively.  Results are ranked by :func:`text_score`, so a candidate that
    produces a flag or readable English sorts ahead of random-looking bytes.

    Example:
        >>> decode_candidates("ZmxhZ3t4fQ==")[0].kind
        'base64'
        >>> decode_candidates("plain English text") == []
        True
    """
    raw = to_bytes(data)
    if not raw:
        return []
    candidates: list[Decoded] = []

    # Magic-number formats first: they are unambiguous.
    try:
        if _looks_compressed(raw):
            value = decompress(raw)
            if value:
                candidates.append(Decoded("compression", value, text_score(value)))
    except (ValueError, OSError, EOFError):
        pass

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return sorted(candidates, key=lambda item: item.score, reverse=True)

    stripped = text.strip()
    if not stripped:
        return sorted(candidates, key=lambda item: item.score, reverse=True)

    if stripped.lower().startswith("begin "):
        with contextlib.suppress(ValueError):
            _add(candidates, "uuencode", uu_decode(text), raw)

    if _URL_RE.search(stripped):
        decoded = unquote(stripped).encode("utf-8")
        _add(candidates, "url", decoded, raw)

    if _HTML_RE.search(stripped):
        _add(candidates, "html", html_decode(stripped).encode("utf-8"), raw)

    compact = "".join(stripped.split())
    if len(compact) >= 8 and _BIN_RE.match(stripped):
        with contextlib.suppress(ValueError):
            _add(candidates, "binary", binary_decode(stripped), raw)

    if len(stripped) >= 3 and _OCT_RE.match(stripped) and " " in stripped.strip():
        with contextlib.suppress(ValueError):
            _add(candidates, "octal", octal_decode(stripped), raw)

    if (
        len(stripped) >= 3
        and _MORSE_RE.match(stripped)
        and "." in stripped
        and "-" in stripped
    ):
        with contextlib.suppress(ValueError):
            _add(candidates, "morse", morse_decode(stripped).encode("utf-8"), raw)

    rotated = rot47(stripped)
    if rotated != stripped and text_score(rotated) > text_score(stripped) + 0.5:
        _add(candidates, "rot47", rotated.encode("utf-8"), raw)

    hex_body = compact[2:] if compact.lower().startswith("0x") else compact
    if (
        len(hex_body) >= 4
        and len(hex_body) % 2 == 0
        and re.fullmatch(r"[0-9a-fA-F]+", hex_body)
    ):
        with contextlib.suppress(ValueError):
            _add(candidates, "hex", bytes.fromhex(hex_body), raw)

    if len(compact) >= 8 and re.fullmatch(r"[A-Za-z2-7]+=*", compact):
        with contextlib.suppress(ValueError, binascii.Error):
            decoded = base64.b32decode(compact.upper() + "=" * ((-len(compact)) % 8))
            _add(candidates, "base32", decoded, raw)

    if len(compact) >= 4 and _B58_RE.match(compact):
        with contextlib.suppress(ValueError):
            _add(candidates, "base58", base58_decode(compact), raw)

    if len(compact) >= 4 and _B62_RE.match(compact):
        with contextlib.suppress(ValueError):
            _add(candidates, "base62", base62_decode(compact), raw)

    if len(compact) >= 2 and len(compact) % 5 != 1 and _B85_RE.match(compact):
        with contextlib.suppress(ValueError, binascii.Error):
            _add(candidates, "base85", base85_decode(compact), raw)

    if len(compact) >= 8 and _B91_RE.match(compact):
        with contextlib.suppress(ValueError):
            _add(candidates, "base91", base91_decode(compact), raw)

    if (
        len(compact) >= 4
        and len(compact) % 4 in (0, 2, 3)
        and re.fullmatch(r"[A-Za-z0-9+/_-]+=*", compact)
    ):
        with contextlib.suppress(ValueError, binascii.Error):
            padded = compact + "=" * ((-len(compact)) % 4)
            normalized = padded.replace("-", "+").replace("_", "/")
            decoded = base64.b64decode(normalized, validate=True)
            _add(candidates, "base64", decoded, raw)

    candidates.sort(key=lambda item: item.score, reverse=True)
    return candidates


def auto_decode(
    data: str | bytes | bytearray | memoryview, *, max_depth: int = 10
) -> tuple[bytes, list[str]]:
    """Peel encoding layers until no decoder improves the result.

    Returns:
        ``(decoded_bytes, steps)`` where ``steps`` names the decoders in the
        order they were applied (outermost first).  Decoding stops early when a
        flag is recovered.

    Example:
        >>> auto_decode(base58_encode(base91_encode(b"flag{layers}")))
        (b'flag{layers}', ['base58', 'base91'])
    """
    current = to_bytes(data)
    steps: list[str] = []
    for _ in range(max_depth):
        candidates = decode_candidates(current)
        if not candidates:
            break
        best = candidates[0]
        if best.value == current:
            break
        steps.append(best.kind)
        current = best.value
        if _FLAG_RE.search(current.decode("utf-8", "replace")):
            break
    return current, steps
