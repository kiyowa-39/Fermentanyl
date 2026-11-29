"""Hash identification, Merkle-Damgard length extension and cracking helpers.

The length-extension code implements the MD5, SHA-1 and SHA-256 compression
functions directly because Python's ``hashlib`` objects do not let you resume a
hash from an arbitrary internal state.  Everything else (dictionary lookups,
brute force, digest calculation) uses ``hashlib``.
"""

from __future__ import annotations

import hashlib
import math
import multiprocessing
import os
import struct
import sys
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .errors import AttackNotApplicable
from .numtheory import iroot
from .utils import from_hex, to_bytes

__all__ = [
    "brute_force_attack",
    "brute_force_hash",
    "crack_hash",
    "crc32",
    "crc32_forge",
    "dictionary_attack",
    "hash_data",
    "identify_hash",
    "length_extension",
    "md5_length_extension",
    "sha1_length_extension",
    "sha256_length_extension",
    "sha512_length_extension",
]

_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF
_MD5_SHIFTS = (
    [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
)
_MD5_K = [int(abs(math.sin(i + 1)) * (1 << 32)) & _MASK32 for i in range(64)]

_SHA1_K = (0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6)
_SHA256_K = (
    0x428A2F98,
    0x71374491,
    0xB5C0FBCF,
    0xE9B5DBA5,
    0x3956C25B,
    0x59F111F1,
    0x923F82A4,
    0xAB1C5ED5,
    0xD807AA98,
    0x12835B01,
    0x243185BE,
    0x550C7DC3,
    0x72BE5D74,
    0x80DEB1FE,
    0x9BDC06A7,
    0xC19BF174,
    0xE49B69C1,
    0xEFBE4786,
    0x0FC19DC6,
    0x240CA1CC,
    0x2DE92C6F,
    0x4A7484AA,
    0x5CB0A9DC,
    0x76F988DA,
    0x983E5152,
    0xA831C66D,
    0xB00327C8,
    0xBF597FC7,
    0xC6E00BF3,
    0xD5A79147,
    0x06CA6351,
    0x14292967,
    0x27B70A85,
    0x2E1B2138,
    0x4D2C6DFC,
    0x53380D13,
    0x650A7354,
    0x766A0ABB,
    0x81C2C92E,
    0x92722C85,
    0xA2BFE8A1,
    0xA81A664B,
    0xC24B8B70,
    0xC76C51A3,
    0xD192E819,
    0xD6990624,
    0xF40E3585,
    0x106AA070,
    0x19A4C116,
    0x1E376C08,
    0x2748774C,
    0x34B0BCB5,
    0x391C0CB3,
    0x4ED8AA4A,
    0x5B9CCA4F,
    0x682E6FF3,
    0x748F82EE,
    0x78A5636F,
    0x84C87814,
    0x8CC70208,
    0x90BEFFFA,
    0xA4506CEB,
    0xBEF9A3F7,
    0xC67178F2,
)


def _first_primes(count: int) -> list[int]:
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % prime for prime in primes if prime * prime <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


# SHA-512 round constants are the fractional parts of the cube roots of the
# first 80 primes.  Computing them from an integer cube root keeps the source
# compact and avoids a transcription error in 80 long literals.
_SHA512_K = tuple(iroot(prime << 192, 3)[0] & _MASK64 for prime in _first_primes(80))
_SHA512_IV = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)

_HASH_LENGTHS = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "Whirlpool", "BLAKE2b-512"],
}


def _rotl32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & _MASK32


def _rotr32(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & _MASK32


def _md5_compress(
    state: tuple[int, int, int, int], block: bytes
) -> tuple[int, int, int, int]:
    words = struct.unpack("<16I", block)
    a, b, c, d = state
    for i in range(64):
        if i < 16:
            f = (b & c) | (~b & d)
            g = i
        elif i < 32:
            f = (d & b) | (~d & c)
            g = (5 * i + 1) % 16
        elif i < 48:
            f = b ^ c ^ d
            g = (3 * i + 5) % 16
        else:
            f = c ^ (b | (~d & _MASK32))
            g = (7 * i) % 16
        f = (f + a + _MD5_K[i] + words[g]) & _MASK32
        a, d, c, b = d, c, b, (b + _rotl32(f, _MD5_SHIFTS[i])) & _MASK32
    return (
        (state[0] + a) & _MASK32,
        (state[1] + b) & _MASK32,
        (state[2] + c) & _MASK32,
        (state[3] + d) & _MASK32,
    )


def _sha1_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    words = list(struct.unpack(">16I", block)) + [0] * 64
    for i in range(16, 80):
        words[i] = _rotl32(
            words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1
        )

    a, b, c, d, e = state
    for i in range(80):
        if i < 20:
            f = (b & c) | (~b & d)
            k = _SHA1_K[0]
        elif i < 40:
            f = b ^ c ^ d
            k = _SHA1_K[1]
        elif i < 60:
            f = (b & c) | (b & d) | (c & d)
            k = _SHA1_K[2]
        else:
            f = b ^ c ^ d
            k = _SHA1_K[3]
        temp = (_rotl32(a, 5) + (f & _MASK32) + e + k + words[i]) & _MASK32
        e, d, c, b, a = d, c, _rotl32(b, 30), a, temp
    return tuple((x + y) & _MASK32 for x, y in zip(state, (a, b, c, d, e), strict=True))


def _sha256_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    words = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = (
            _rotr32(words[i - 15], 7)
            ^ _rotr32(words[i - 15], 18)
            ^ (words[i - 15] >> 3)
        )
        s1 = (
            _rotr32(words[i - 2], 17) ^ _rotr32(words[i - 2], 19) ^ (words[i - 2] >> 10)
        )
        words[i] = (words[i - 16] + s0 + words[i - 7] + s1) & _MASK32

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
        ch = (e & f) ^ (~e & g)
        temp1 = (h + s1 + (ch & _MASK32) + _SHA256_K[i] + words[i]) & _MASK32
        s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & _MASK32
        h, g, f, e, d, c, b, a = (
            g,
            f,
            e,
            (d + temp1) & _MASK32,
            c,
            b,
            a,
            (temp1 + temp2) & _MASK32,
        )
    return tuple(
        (x + y) & _MASK32 for x, y in zip(state, (a, b, c, d, e, f, g, h), strict=True)
    )


def _rotr64(value: int, count: int) -> int:
    return ((value >> count) | (value << (64 - count))) & _MASK64


def _sha512_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    words = list(struct.unpack(">16Q", block)) + [0] * 64
    for i in range(16, 80):
        s0 = (
            _rotr64(words[i - 15], 1) ^ _rotr64(words[i - 15], 8) ^ (words[i - 15] >> 7)
        )
        s1 = _rotr64(words[i - 2], 19) ^ _rotr64(words[i - 2], 61) ^ (words[i - 2] >> 6)
        words[i] = (words[i - 16] + s0 + words[i - 7] + s1) & _MASK64

    a, b, c, d, e, f, g, h = state
    for i in range(80):
        s1 = _rotr64(e, 14) ^ _rotr64(e, 18) ^ _rotr64(e, 41)
        choice = (e & f) ^ (~e & g)
        temp1 = (h + s1 + (choice & _MASK64) + _SHA512_K[i] + words[i]) & _MASK64
        s0 = _rotr64(a, 28) ^ _rotr64(a, 34) ^ _rotr64(a, 39)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + majority) & _MASK64
        h, g, f, e, d, c, b, a = (
            g,
            f,
            e,
            (d + temp1) & _MASK64,
            c,
            b,
            a,
            (temp1 + temp2) & _MASK64,
        )
    return tuple(
        (x + y) & _MASK64 for x, y in zip(state, (a, b, c, d, e, f, g, h), strict=True)
    )


def _md_pad(message_length: int, *, little_endian: bool) -> bytes:
    """Merkle-Damgard padding for a message of ``message_length`` bytes."""
    bit_length = (message_length * 8) & 0xFFFFFFFFFFFFFFFF
    zeros = (56 - (message_length + 1) % 64) % 64
    endian = "little" if little_endian else "big"
    return b"\x80" + b"\x00" * zeros + bit_length.to_bytes(8, endian)


def _sha512_pad(message_length: int) -> bytes:
    """Merkle-Damgard padding for SHA-512's 128-byte blocks."""
    bit_length = (message_length * 8) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
    zeros = (112 - (message_length + 1) % 128) % 128
    return b"\x80" + b"\x00" * zeros + bit_length.to_bytes(16, "big")


def _normalise_algorithm(algorithm: str) -> str:
    name = algorithm.lower().replace("-", "").replace("_", "")
    aliases = {
        "sha": "sha1",
        "sha1": "sha1",
        "md5": "md5",
        "sha256": "sha256",
        "sha512": "sha512",
    }
    if name not in aliases:
        raise ValueError("length extension supports md5, sha1, sha256 and sha512")
    return aliases[name]


def _digest_to_bytes(digest: str | bytes, expected: int) -> bytes:
    if isinstance(digest, str):
        raw = from_hex(digest)
    else:
        raw = to_bytes(digest)
        if len(raw) != expected:
            try:
                parsed = from_hex(raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                parsed = b""
            if len(parsed) == expected:
                raw = parsed
    if len(raw) != expected:
        raise ValueError(f"digest must be {expected} bytes, got {len(raw)}")
    return raw


def _resume(
    algorithm: str,
    digest: str | bytes,
    data: bytes,
    processed_length: int,
) -> str:
    alg = _normalise_algorithm(algorithm)
    if alg == "md5":
        raw = _digest_to_bytes(digest, 16)
        state = struct.unpack("<4I", raw)
        endian = "little"
        compress = _md5_compress
        padded = data + _md_pad(processed_length + len(data), little_endian=True)
        block_size = 64
        word_size = 4
    elif alg == "sha1":
        raw = _digest_to_bytes(digest, 20)
        state = struct.unpack(">5I", raw)
        endian = "big"
        compress = _sha1_compress
        padded = data + _md_pad(processed_length + len(data), little_endian=False)
        block_size = 64
        word_size = 4
    elif alg == "sha256":
        raw = _digest_to_bytes(digest, 32)
        state = struct.unpack(">8I", raw)
        endian = "big"
        compress = _sha256_compress
        padded = data + _md_pad(processed_length + len(data), little_endian=False)
        block_size = 64
        word_size = 4
    else:
        raw = _digest_to_bytes(digest, 64)
        state = struct.unpack(">8Q", raw)
        endian = "big"
        compress = _sha512_compress
        padded = data + _sha512_pad(processed_length + len(data))
        block_size = 128
        word_size = 8

    for offset in range(0, len(padded), block_size):
        state = compress(state, padded[offset : offset + block_size])
    return b"".join(word.to_bytes(word_size, endian) for word in state).hex()


def identify_hash(digest: str | bytes) -> list[str]:
    """Guess common hash algorithms from a digest's shape.

    This is intentionally heuristic: a 32-character hex string could be MD5,
    NTLM, or something application-specific.  The return value lists likely
    algorithms in rough order of popularity.

    Args:
        digest: Hex digest text or raw digest bytes.

    Returns:
        Candidate algorithm names, or an empty list if nothing matches.

    Example:
        >>> identify_hash("5d41402abc4b2a76b9719d911017c592")
        ['MD5', 'NTLM', 'MD4']
    """
    if isinstance(digest, bytes):
        raw_candidates = list(_HASH_LENGTHS.get(len(digest) * 2, []))
        try:
            text = digest.decode("ascii").strip()
        except UnicodeDecodeError:
            return raw_candidates
        if not text:
            return raw_candidates
        lowered_text = text.lower()
        lowered_text = lowered_text.removeprefix("0x")
        is_hex_text = len(lowered_text) in _HASH_LENGTHS and all(
            ch in "0123456789abcdef" for ch in lowered_text
        )
        is_crypt = text.startswith(("$", "{"))
        if not (is_hex_text or is_crypt):
            return raw_candidates
        if is_hex_text:
            text_candidates = list(_HASH_LENGTHS[len(lowered_text)])
            # A 32- or 64-byte value can be either a raw digest or a hex digest
            # of half its length.  Return both interpretations.
            if len(digest) in (16, 20, 28, 32, 48, 64):
                return list(dict.fromkeys(raw_candidates + text_candidates))
            return text_candidates
    else:
        text = digest
    text = text.strip()
    if not text:
        return []

    lowered = text.lower()
    if lowered.startswith(("$2a$", "$2b$", "$2y$")):
        return ["bcrypt"]
    if lowered.startswith("$argon2"):
        return ["Argon2"]
    if lowered.startswith("$6$"):
        return ["SHA-512 crypt"]
    if lowered.startswith("$5$"):
        return ["SHA-256 crypt"]
    if lowered.startswith("$1$"):
        return ["MD5 crypt"]
    if lowered.startswith("$y$"):
        return ["yescrypt"]
    if lowered.startswith("{ssha}"):
        return ["SSHA"]

    lowered = lowered.removeprefix("0x")
    if len(lowered) == 13 and all(
        ch in "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        for ch in text
    ):
        return ["DES crypt"]
    if not all(ch in "0123456789abcdef" for ch in lowered):
        return []
    return list(_HASH_LENGTHS.get(len(lowered), []))


def hash_data(
    data: bytes | str,
    algorithm: str = "sha256",
    *,
    encoding: str = "utf-8",
) -> str:
    """Hash data and return a lowercase hexadecimal digest.

    Example:
        >>> hash_data(b"hello")
        '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
    """
    return hashlib.new(algorithm, to_bytes(data, encoding=encoding)).hexdigest()


def length_extension(
    message: bytes | str,
    digest: str | bytes,
    append: bytes | str,
    secret_length: int,
    *,
    algorithm: str = "sha256",
) -> tuple[bytes, str]:
    """Perform a Merkle-Damgard length-extension attack.

    Given ``digest = H(secret || message)`` and a guess for ``len(secret)``,
    compute ``H(secret || message || glue_padding || append)`` without knowing
    the secret.  The returned message already includes the glue padding, so it
    can be sent directly to a vulnerable verifier.

    Args:
        message: Original message that was hashed after the secret.
        digest: Original digest as hex text or raw bytes.
        append: Data to append after the glue padding.
        secret_length: Guessed length of the secret prefix in bytes.
        algorithm: ``"md5"``, ``"sha1"``, ``"sha256"`` or ``"sha512"``.

    Returns:
        ``(forged_message, forged_hex_digest)``.

    Raises:
        ValueError: for an unsupported algorithm, malformed digest, or negative
            secret length.

    Example:
        >>> import hashlib
        >>> secret = b"key"
        >>> old = hashlib.sha256(secret + b"user=guest").hexdigest()
        >>> forged, new = length_extension(b"user=guest", old, b"&admin=1", len(secret))
        >>> hashlib.sha256(secret + forged).hexdigest() == new
        True
    """
    if secret_length < 0:
        raise ValueError("secret_length must be non-negative")
    alg = _normalise_algorithm(algorithm)
    message_bytes = to_bytes(message)
    append_bytes = to_bytes(append)
    if alg == "sha512":
        glue = _sha512_pad(secret_length + len(message_bytes))
    else:
        glue = _md_pad(
            secret_length + len(message_bytes),
            little_endian=alg == "md5",
        )
    processed = secret_length + len(message_bytes) + len(glue)
    forged_message = message_bytes + glue + append_bytes
    forged_digest = _resume(alg, digest, append_bytes, processed)
    return forged_message, forged_digest


def md5_length_extension(
    message: bytes | str,
    digest: str | bytes,
    append: bytes | str,
    secret_length: int,
) -> tuple[bytes, str]:
    """MD5 convenience wrapper around :func:`length_extension`."""
    return length_extension(message, digest, append, secret_length, algorithm="md5")


def sha1_length_extension(
    message: bytes | str,
    digest: str | bytes,
    append: bytes | str,
    secret_length: int,
) -> tuple[bytes, str]:
    """SHA-1 convenience wrapper around :func:`length_extension`."""
    return length_extension(message, digest, append, secret_length, algorithm="sha1")


def sha256_length_extension(
    message: bytes | str,
    digest: str | bytes,
    append: bytes | str,
    secret_length: int,
) -> tuple[bytes, str]:
    """SHA-256 convenience wrapper around :func:`length_extension`."""
    return length_extension(message, digest, append, secret_length, algorithm="sha256")


def sha512_length_extension(
    message: bytes | str,
    digest: str | bytes,
    append: bytes | str,
    secret_length: int,
) -> tuple[bytes, str]:
    """SHA-512 convenience wrapper around :func:`length_extension`."""
    return length_extension(message, digest, append, secret_length, algorithm="sha512")


def _digest_hex(target: str | bytes, algorithm: str) -> str:
    if isinstance(target, str):
        return from_hex(target).hex()

    raw = to_bytes(target)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.hex()
    compact = "".join(text.split())
    try:
        return from_hex(compact).hex()
    except ValueError:
        return raw.hex()


def _check_candidate(word: bytes, target: str, algorithm: str) -> bool:
    return hashlib.new(algorithm, word).hexdigest() == target


def _crack_chunk(args: tuple[list[bytes], str, str]) -> bytes | None:
    words, target, algorithm = args
    for word in words:
        if _check_candidate(word, target, algorithm):
            return word
    return None


def _process_pool(workers: int) -> ProcessPoolExecutor:
    # Fork lets a library call work from a plain script or notebook without the
    # usual ``if __name__ == "__main__"`` guard.  Windows still needs spawn.
    context = None
    if sys.platform != "win32":
        try:
            context = multiprocessing.get_context("fork")
        except ValueError:
            context = None
    return ProcessPoolExecutor(max_workers=workers, mp_context=context)


def _iter_wordlist(
    wordlist: str | os.PathLike[str] | Iterable[bytes | str],
    encoding: str,
) -> Iterator[bytes]:
    if isinstance(wordlist, (str, os.PathLike)):
        path = Path(wordlist)
        with path.open("rb") as handle:
            for line in handle:
                word = line.rstrip(b"\r\n")
                if word:
                    yield word
        return

    for item in wordlist:
        word = item if isinstance(item, bytes) else str(item).encode(encoding)
        if word:
            yield word


def crack_hash(
    target: str | bytes,
    wordlist: str | os.PathLike[str] | Iterable[bytes | str],
    algorithm: str = "sha256",
    *,
    workers: int | None = None,
    encoding: str = "utf-8",
    chunk_size: int = 2048,
) -> bytes | None:
    """Dictionary-attack a hash.

    Args:
        target: Hexadecimal digest or raw digest bytes.
        wordlist: Path to a newline-delimited wordlist, or an iterable of words.
        algorithm: Any name accepted by :func:`hashlib.new`.
        workers: Process count.  ``None`` uses up to eight CPUs for large
            wordlists; ``1`` runs in-process (handy in tests and notebooks).
        encoding: Encoding used for string words.
        chunk_size: Candidates per worker task.

    Returns:
        The matching word as bytes, or ``None`` if nothing matched.

    Example:
        >>> target = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        >>> crack_hash(target, ["wine", "hello"], workers=1)
        b'hello'
    """
    target_hex = _digest_hex(target, algorithm)
    try:
        hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"unknown hash algorithm: {algorithm}") from exc
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    candidates = list(_iter_wordlist(wordlist, encoding))
    if not candidates:
        return None

    if workers is None:
        workers = min(os.cpu_count() or 1, 8)
    workers = max(1, workers)
    # Process startup costs more than it saves for tiny inputs.
    if workers == 1 or len(candidates) < 4096:
        for word in candidates:
            if _check_candidate(word, target_hex, algorithm):
                return word
        return None

    batches = [
        (candidates[i : i + chunk_size], target_hex, algorithm)
        for i in range(0, len(candidates), chunk_size)
    ]
    with _process_pool(workers) as pool:
        for found in pool.map(_crack_chunk, batches):
            if found is not None:
                return found
    return None


# Friendly aliases for CTF scripts.
dictionary_attack = crack_hash


def _candidate_count(alphabet: bytes, min_length: int, max_length: int) -> int:
    base = len(alphabet)
    return sum(base**length for length in range(min_length, max_length + 1))


def _candidate_at(
    index: int, alphabet: bytes, min_length: int, max_length: int
) -> bytes:
    base = len(alphabet)
    for length in range(min_length, max_length + 1):
        block = base**length
        if index < block:
            digits = bytearray(length)
            value = index
            for pos in range(length - 1, -1, -1):
                digits[pos] = alphabet[value % base]
                value //= base
            return bytes(digits)
        index -= block
    raise IndexError("candidate index out of range")


def _brute_chunk(args: tuple[bytes, int, int, int, int, str, str]) -> bytes | None:
    alphabet, start, count, min_length, max_length, target, algorithm = args
    for index in range(start, start + count):
        word = _candidate_at(index, alphabet, min_length, max_length)
        if _check_candidate(word, target, algorithm):
            return word
    return None


def brute_force_hash(
    target: str | bytes,
    alphabet: str | bytes,
    max_length: int,
    *,
    min_length: int = 1,
    algorithm: str = "sha256",
    workers: int | None = None,
    encoding: str = "utf-8",
    chunk_size: int = 4096,
) -> bytes | None:
    """Brute-force a short password from a character alphabet.

    Args:
        target: Hexadecimal digest or raw digest bytes.
        alphabet: Characters to try, for example ``"abc123"``.
        max_length: Maximum candidate length.
        min_length: Minimum candidate length (default 1).
        algorithm: Hash algorithm name.
        workers: Process count.  ``None`` uses up to eight CPUs.
        encoding: Encoding used to turn the alphabet string into bytes.
        chunk_size: Candidates per worker task.

    Returns:
        The matching candidate as bytes, or ``None``.

    Example:
        >>> target = hash_data(b"wine")
        >>> brute_force_hash(target, "abcdefghijklmnopqrstuvwxyz", 4, workers=1)
        b'wine'
    """
    target_hex = _digest_hex(target, algorithm)
    try:
        hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"unknown hash algorithm: {algorithm}") from exc
    if min_length < 1:
        raise ValueError("min_length must be at least 1")
    if max_length < min_length:
        raise ValueError("max_length must be >= min_length")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    raw_alphabet = to_bytes(alphabet, encoding=encoding)
    if not raw_alphabet:
        raise ValueError("alphabet must not be empty")
    if len(set(raw_alphabet)) != len(raw_alphabet):
        raise ValueError("alphabet contains duplicate bytes")

    total = _candidate_count(raw_alphabet, min_length, max_length)
    if workers is None:
        workers = min(os.cpu_count() or 1, 8)
    workers = max(1, workers)

    if workers == 1 or total < 4096:
        for index in range(total):
            word = _candidate_at(index, raw_alphabet, min_length, max_length)
            if _check_candidate(word, target_hex, algorithm):
                return word
        return None

    batches = [
        (
            raw_alphabet,
            start,
            min(chunk_size, total - start),
            min_length,
            max_length,
            target_hex,
            algorithm,
        )
        for start in range(0, total, chunk_size)
    ]
    with _process_pool(workers) as pool:
        for found in pool.map(_brute_chunk, batches):
            if found is not None:
                return found
    return None


brute_force_attack = brute_force_hash


def crc32(data: bytes | str, *, initial: int = 0) -> int:
    """Compute the standard CRC-32 (IEEE 802.3) checksum.

    Args:
        data: Input bytes or text.
        initial: Previous CRC value, for chaining.

    Returns:
        The 32-bit checksum as an integer.

    Example:
        >>> hex(crc32(b"123456789"))
        '0xcbf43926'
    """
    crc = initial ^ _MASK32
    for byte in to_bytes(data):
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc ^ _MASK32


def crc32_forge(
    message: bytes | str,
    target_crc: int,
    *,
    original_crc: int | None = None,
) -> bytes:
    """Append four bytes to ``message`` so its CRC-32 becomes ``target_crc``.

    CRC is affine over GF(2), so the four-byte suffix is found by solving a
    32x32 linear system.  This is useful for challenges that check a CRC instead
    of a cryptographic MAC.

    Args:
        message: Original message.
        target_crc: Desired CRC-32 value.
        original_crc: Optional expected CRC of ``message``; when supplied, the
            function verifies it first.

    Returns:
        The four-byte suffix such that ``crc32(message + suffix) == target_crc``.

    Raises:
        ValueError: if ``original_crc`` does not match the message.
        AttackNotApplicable: if the linear system has no solution or the forged
            checksum fails verification.

    Example:
        >>> message = b"user=guest"
        >>> suffix = crc32_forge(message, 0x12345678)
        >>> crc32(message + suffix) == 0x12345678
        True
    """
    raw = to_bytes(message)
    target = int(target_crc) & _MASK32
    if original_crc is not None and crc32(raw) != int(original_crc) & _MASK32:
        raise ValueError("original_crc does not match the message")

    base = crc32(raw + b"\x00" * 4)
    basis: dict[int, tuple[int, int]] = {}
    for bit in range(32):
        delta = crc32(raw + (1 << bit).to_bytes(4, "big")) ^ base
        vector, combination = delta, 1 << bit
        while vector:
            pivot = vector.bit_length() - 1
            if pivot in basis:
                other, other_combination = basis[pivot]
                vector ^= other
                combination ^= other_combination
            else:
                basis[pivot] = (vector, combination)
                break

    vector, combination = target ^ base, 0
    while vector:
        pivot = vector.bit_length() - 1
        if pivot not in basis:
            raise AttackNotApplicable(
                "CRC-32 forging failed: the target is not reachable with four bytes"
            )
        other, other_combination = basis[pivot]
        vector ^= other
        combination ^= other_combination

    suffix = combination.to_bytes(4, "big")
    if crc32(raw + suffix) != target:
        raise AttackNotApplicable("CRC-32 forging failed verification")
    return suffix
