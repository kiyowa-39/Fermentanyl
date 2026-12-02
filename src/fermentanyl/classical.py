"""Classical ciphers (Caesar, Vigenere, substitution) and encoding chain helpers."""

from __future__ import annotations

import base64
import math
import random
import string
from collections import Counter
from urllib.parse import quote, unquote

from .errors import AttackNotApplicable
from .utils import english_score, from_hex, to_bytes

__all__ = [
    "adfgvx_decrypt",
    "adfgvx_encrypt",
    "adfgvx_square",
    "affine_bruteforce",
    "affine_decrypt",
    "affine_encrypt",
    "atbash",
    "auto_decode",
    "autokey_decrypt",
    "autokey_encrypt",
    "b16_decode",
    "b16_encode",
    "b32_decode",
    "b32_encode",
    "b64_decode",
    "b64_encode",
    "bacon_decode",
    "bacon_encode",
    "beaufort_break",
    "beaufort_decrypt",
    "beaufort_encrypt",
    "bifid_decrypt",
    "bifid_encrypt",
    "caesar_bruteforce",
    "caesar_decrypt",
    "caesar_encrypt",
    "columnar_transposition_decrypt",
    "columnar_transposition_encrypt",
    "hill_decrypt",
    "hill_encrypt",
    "hill_recover_key",
    "playfair_decrypt",
    "playfair_encrypt",
    "polybius_decode",
    "polybius_encode",
    "polybius_square",
    "rail_fence_bruteforce",
    "rail_fence_decrypt",
    "rail_fence_encrypt",
    "substitution_break",
    "substitution_decrypt",
    "substitution_encrypt",
    "url_decode",
    "url_encode",
    "vigenere_break",
    "vigenere_decrypt",
    "vigenere_encrypt",
]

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
_ENGLISH_ORDER = "etaoinshrdlcumwfgypbvkjxqz"

_BIGRAMS = (
    "th",
    "he",
    "in",
    "er",
    "an",
    "re",
    "on",
    "at",
    "en",
    "nd",
    "ti",
    "es",
    "or",
    "te",
    "of",
    "ed",
    "is",
    "it",
    "al",
    "ar",
    "st",
    "to",
    "nt",
    "ng",
    "se",
    "ha",
    "as",
    "ou",
    "io",
    "le",
    "ve",
    "co",
    "me",
    "de",
    "hi",
    "ri",
    "ro",
    "ic",
    "ne",
    "ea",
    "ra",
    "ce",
    "li",
    "ch",
    "ll",
    "be",
    "ma",
    "si",
    "om",
    "ur",
    "ca",
    "el",
    "ta",
    "la",
    "ns",
    "di",
    "fo",
    "ho",
    "pe",
    "ec",
    "pr",
    "no",
    "ct",
    "us",
    "ac",
    "ot",
    "il",
    "tr",
    "ly",
    "nc",
    "et",
    "ut",
    "ss",
    "so",
    "rs",
    "un",
    "lo",
    "wa",
    "ge",
    "ie",
    "wh",
    "ee",
    "wi",
    "em",
    "ad",
    "ol",
    "rt",
    "po",
    "we",
    "na",
    "ul",
    "ni",
    "ts",
    "mo",
    "ow",
    "pa",
    "im",
    "mi",
    "ai",
    "sh",
    "ir",
    "su",
    "id",
    "os",
    "iv",
    "ia",
    "am",
    "fi",
    "ci",
    "vi",
    "pl",
    "ig",
    "tu",
    "ev",
    "ld",
    "ry",
    "mp",
    "fe",
    "bl",
    "ag",
    "ay",
    "ke",
    "fr",
    "bu",
    "gh",
    "op",
    "qu",
    "ck",
    "aw",
    "wn",
)
_BIGRAM_WEIGHTS: dict[str, float] = {
    bg: max(0.5, 3.0 - idx * 0.02) for idx, bg in enumerate(_BIGRAMS)
}
_TRIGRAMS = (
    "the",
    "and",
    "ing",
    "her",
    "hat",
    "his",
    "tha",
    "ere",
    "for",
    "ent",
    "ion",
    "ter",
    "was",
    "you",
    "ith",
    "ver",
    "all",
    "wit",
    "thi",
    "tio",
    "not",
    "are",
    "but",
    "had",
    "has",
    "one",
    "our",
    "out",
    "day",
    "get",
    "use",
    "man",
    "new",
    "now",
    "old",
    "see",
    "two",
    "way",
    "who",
    "its",
    "let",
    "put",
    "say",
    "she",
    "too",
)
_COMMON_WORDS = {
    "a",
    "i",
    "an",
    "as",
    "at",
    "be",
    "by",
    "do",
    "go",
    "he",
    "if",
    "in",
    "is",
    "it",
    "me",
    "my",
    "no",
    "of",
    "on",
    "or",
    "so",
    "to",
    "up",
    "us",
    "we",
    "all",
    "and",
    "are",
    "but",
    "can",
    "did",
    "for",
    "get",
    "had",
    "has",
    "her",
    "him",
    "his",
    "how",
    "man",
    "new",
    "not",
    "now",
    "old",
    "one",
    "our",
    "out",
    "see",
    "she",
    "the",
    "too",
    "two",
    "use",
    "was",
    "way",
    "who",
    "why",
    "you",
    "from",
    "have",
    "here",
    "into",
    "just",
    "like",
    "make",
    "more",
    "most",
    "only",
    "over",
    "said",
    "some",
    "such",
    "take",
    "than",
    "that",
    "them",
    "then",
    "they",
    "this",
    "time",
    "very",
    "want",
    "were",
    "what",
    "when",
    "will",
    "with",
    "work",
    "your",
    "about",
    "after",
    "could",
    "first",
    "other",
    "their",
    "there",
    "these",
    "thing",
    "things",
    "think",
    "those",
    "which",
    "would",
    "people",
    "should",
    "through",
    "before",
    "above",
    "below",
    "between",
    "under",
    "again",
    "still",
    "where",
    "while",
    "light",
    "night",
    "house",
    "water",
    "world",
    "great",
    "small",
    "place",
    "right",
    "every",
    "never",
    "found",
    "years",
    "comes",
    "attack",
    "dawn",
    "grapes",
    "wine",
    "fermenting",
    "secret",
    "message",
}

_IMPOSSIBLE_BIGRAMS = (
    "qj",
    "qz",
    "qx",
    "qk",
    "qb",
    "qf",
    "qg",
    "qm",
    "qp",
    "qt",
    "qv",
    "qw",
    "jq",
    "jx",
    "jz",
    "zx",
    "xz",
    "xk",
    "vq",
    "vk",
    "vx",
    "vz",
    "bq",
    "fq",
)


def caesar_encrypt(text: str, shift: int) -> str:
    """Shift ASCII letters in ``text`` forward by ``shift`` positions.

    Example:
        >>> caesar_encrypt("Hello, World!", 3)
        'Khoor, Zruog!'
    """
    shift %= 26
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def caesar_decrypt(text: str, shift: int) -> str:
    """Reverse a Caesar shift."""
    return caesar_encrypt(text, -shift)


def caesar_bruteforce(ciphertext: str, *, top: int = 5) -> list[tuple[int, str, float]]:
    """Try all 26 Caesar shifts and rank candidates by English score.

    Returns:
        ``(shift, plaintext, score)`` tuples sorted best first.

    Example:
        >>> ct = caesar_encrypt("attack at dawn with the grapes", 13)
        >>> caesar_bruteforce(ct)[0][0]
        13
    """
    if not ciphertext:
        raise ValueError("ciphertext must not be empty")
    candidates = []
    for shift in range(26):
        plain = caesar_decrypt(ciphertext, shift)
        candidates.append((shift, plain, english_score(plain)))
    candidates.sort(key=lambda item: item[2], reverse=True)
    return candidates[: max(1, top)]


def _vigenere_shifts(key: str) -> list[int]:
    shifts = [ord(ch.lower()) - 97 for ch in key if ch.isascii() and ch.isalpha()]
    if not shifts:
        raise ValueError("Vigenere key must contain at least one ASCII letter")
    return shifts


def vigenere_encrypt(text: str, key: str) -> str:
    """Encrypt ``text`` with a repeating alphabetic Vigenere ``key``.

    Non-alphabetic characters are left untouched and do not advance the key.

    Example:
        >>> vigenere_encrypt("Attack at dawn!", "LEMON")
        'Lxfopv ef rnhr!'
    """
    shifts = _vigenere_shifts(key)
    out: list[str] = []
    idx = 0
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shifts[idx % len(shifts)]) % 26 + 97))
            idx += 1
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shifts[idx % len(shifts)]) % 26 + 65))
            idx += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_decrypt(text: str, key: str) -> str:
    """Decrypt Vigenere ciphertext using ``key``."""
    shifts = [(-s) % 26 for s in _vigenere_shifts(key)]
    out: list[str] = []
    idx = 0
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shifts[idx % len(shifts)]) % 26 + 97))
            idx += 1
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shifts[idx % len(shifts)]) % 26 + 65))
            idx += 1
        else:
            out.append(ch)
    return "".join(out)


def _index_of_coincidence(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def _letter_log_likelihood(letters: str) -> float:
    if not letters:
        return float("-inf")
    return sum(math.log(_ENGLISH_FREQ[ch] / 100.0) for ch in letters)


def _minimal_str_period(key: str) -> str:
    for period in range(1, len(key) + 1):
        if len(key) % period == 0 and key == key[:period] * (len(key) // period):
            return key[:period]
    return key


def vigenere_break(
    ciphertext: str,
    *,
    min_key_len: int = 1,
    max_key_len: int = 20,
    top: int = 5,
) -> list[tuple[str, str, float]]:
    """Break a Vigenere cipher using Index of Coincidence and frequency analysis.

    Returns:
        ``(key, plaintext, score)`` tuples sorted by descending English score.

    Example:
        >>> msg = "the quick brown fox jumps over the lazy dog near the river bank"
        >>> ct = vigenere_encrypt(msg, "wine")
        >>> vigenere_break(ct)[0][0]
        'wine'
    """
    letters = "".join(ch.lower() for ch in ciphertext if ch.isascii() and ch.isalpha())
    if len(letters) < 4:
        raise ValueError("ciphertext needs at least 4 letters for Vigenere analysis")

    hi = min(max_key_len, max(1, len(letters) // 5))
    lo = max(1, min(min_key_len, hi))

    # English text has IoC ~0.0667 vs random ~0.0385.
    ioc_ranked: list[tuple[float, int]] = []
    for klen in range(lo, hi + 1):
        columns = [letters[i::klen] for i in range(klen)]
        avg_ioc = sum(_index_of_coincidence(col) for col in columns) / klen
        ioc_ranked.append((abs(avg_ioc - 0.0667), klen))
    ioc_ranked.sort()

    candidate_lengths = [klen for _, klen in ioc_ranked[: min(10, len(ioc_ranked))]]
    seen_keys: set[str] = set()
    results: list[tuple[str, str, float]] = []

    for klen in candidate_lengths:
        key_chars: list[str] = []
        for col_idx in range(klen):
            col = letters[col_idx::klen]
            best_shift = max(
                range(26),
                key=lambda s: _letter_log_likelihood(
                    "".join(chr((ord(ch) - 97 - s) % 26 + 97) for ch in col)
                ),
            )
            key_chars.append(chr(97 + best_shift))
        key_list = key_chars[:]
        # Refine each key character using full-text English scoring, which
        # handles short columns better than per-column frequency alone.
        for _ in range(2):
            changed = False
            for pos in range(klen):
                best_ch = key_list[pos]
                best_score = english_score(
                    vigenere_decrypt(ciphertext, "".join(key_list))
                )
                for candidate_ord in range(97, 123):
                    ch = chr(candidate_ord)
                    if ch == best_ch:
                        continue
                    key_list[pos] = ch
                    score = english_score(
                        vigenere_decrypt(ciphertext, "".join(key_list))
                    )
                    if score > best_score:
                        best_score = score
                        best_ch = ch
                        changed = True
                key_list[pos] = best_ch
            if not changed:
                break
        key = _minimal_str_period("".join(key_list))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        plain = vigenere_decrypt(ciphertext, key)
        results.append((key, plain, english_score(plain)))

    results.sort(key=lambda item: item[2], reverse=True)
    return results[: max(1, top)]


def _normalize_sub_key(key: str | dict[str, str]) -> dict[str, str]:
    if isinstance(key, str):
        cleaned = key.lower()
        if len(cleaned) != 26 or set(cleaned) != set(string.ascii_lowercase):
            raise ValueError(
                "substitution key string must be a 26-letter permutation of a-z"
            )
        return dict(zip(string.ascii_lowercase, cleaned, strict=True))
    mapping = {k.lower(): v.lower() for k, v in key.items()}
    if set(mapping.keys()) != set(string.ascii_lowercase) or set(
        mapping.values()
    ) != set(string.ascii_lowercase):
        raise ValueError("substitution mapping must be a bijection on a-z")
    return mapping


def substitution_encrypt(text: str, key: str | dict[str, str]) -> str:
    """Encrypt ``text`` with a monoalphabetic substitution ``key``.

    ``key`` may be a 26-character permutation of ``a-z`` (mapping ``a -> key[0]``,
    ``b -> key[1]``, ...) or a ``dict`` mapping plaintext letters to ciphertext
    letters.
    """
    mapping = _normalize_sub_key(key)
    out: list[str] = []
    for ch in text:
        low = ch.lower()
        if low in mapping:
            sub = mapping[low]
            out.append(sub.upper() if ch.isupper() else sub)
        else:
            out.append(ch)
    return "".join(out)


def substitution_decrypt(ciphertext: str, key: str | dict[str, str]) -> str:
    """Decrypt a monoalphabetic substitution cipher given the encryption ``key``."""
    mapping = _normalize_sub_key(key)
    inverse = {v: k for k, v in mapping.items()}
    return substitution_encrypt(ciphertext, inverse)


def _substitution_score(text: str) -> float:
    letters = [ch for ch in text if "a" <= ch <= "z"]
    if not letters:
        return float("-inf")
    n = len(letters)
    letter_ll = sum(math.log(_ENGLISH_FREQ[ch] / 100.0) for ch in letters) / n
    bigram_score = 0.0
    for i in range(len(text) - 1):
        bg = text[i : i + 2]
        w = _BIGRAM_WEIGHTS.get(bg)
        if w is not None:
            bigram_score += w
        elif bg in _IMPOSSIBLE_BIGRAMS:
            bigram_score -= 4.0
    trigram_hits = sum(text.count(triple) for triple in _TRIGRAMS)
    word_hits = sum(
        len(w) for w in text.split() if w.strip(".,!?;:'\"") in _COMMON_WORDS
    )
    bad_q = text.count("q") - text.count("qu")
    return (
        letter_ll * 2.0
        + 2.5 * bigram_score / max(1, len(text)) * 10.0
        + 10.0 * trigram_hits / max(1, len(text)) * 10.0
        + 30.0 * word_hits / max(1, n)
        - 3.0 * bad_q
        + english_score(text)
    )


def substitution_break(
    ciphertext: str,
    *,
    restarts: int = 16,
    steps: int = 1500,
    seed: int | None = 0,
) -> tuple[str, str, float]:
    """Break a monoalphabetic substitution cipher.

    Uses frequency seeding followed by simulated annealing.

    Returns:
        ``(encryption_key, plaintext, score)`` where ``encryption_key`` is a
        26-letter string accepted by :func:`substitution_decrypt`.

    Example:
        >>> sample = (
        ...     "the quick brown fox jumps over the lazy dog and then runs into the "
        ...     "old house where the people are waiting with all their things before "
        ...     "the night comes down over the quiet town and the first light of the "
        ...     "new day appears in the sky above the trees and the water"
        ... )
        >>> key = "qwertyuiopasdfghjklzxcvbnm"
        >>> ct = substitution_encrypt(sample, key)
        >>> _, plain, _ = substitution_break(ct)
        >>> plain == sample
        True

    Simulated annealing is chaotic, so a short ciphertext can converge to a
    different local maximum.  The longer sample above gives the annealer enough
    signal to recover the plaintext exactly.
    """
    lowered = ciphertext.lower()
    cipher_letters = [ch for ch in lowered if "a" <= ch <= "z"]
    if not cipher_letters:
        raise ValueError("ciphertext contains no ASCII letters")

    freq_counts = Counter(cipher_letters)
    ranked_cipher = [ch for ch, _ in freq_counts.most_common()]
    for ch in string.ascii_lowercase:
        if ch not in ranked_cipher:
            ranked_cipher.append(ch)
    base_dec = dict(zip(ranked_cipher, _ENGLISH_ORDER, strict=True))

    rng = random.Random(seed)
    alphabet = list(string.ascii_lowercase)
    best_dec = dict(base_dec)
    best_plain = lowered.translate(str.maketrans(best_dec))
    best_score = _substitution_score(best_plain)

    for restart in range(max(1, restarts)):
        dec = dict(base_dec)
        if restart > 0:
            for _ in range(rng.randint(3, 14)):
                a, b = rng.sample(alphabet, 2)
                dec[a], dec[b] = dec[b], dec[a]

        cur_plain = lowered.translate(str.maketrans(dec))
        cur_score = _substitution_score(cur_plain)

        for step in range(steps):
            a, b = rng.sample(alphabet, 2)
            dec[a], dec[b] = dec[b], dec[a]
            cand_plain = lowered.translate(str.maketrans(dec))
            cand_score = _substitution_score(cand_plain)
            temp = max(0.01, 0.45 * (1.0 - step / steps))
            delta = cand_score - cur_score
            if delta >= 0 or (
                step < steps * 0.65 and rng.random() < math.exp(delta / temp)
            ):
                cur_score = cand_score
                if cur_score > best_score:
                    best_score = cur_score
                    best_dec = dict(dec)
            else:
                dec[a], dec[b] = dec[b], dec[a]

    # Deterministic all-pairs polish on the best mapping found.
    improved = True
    while improved:
        improved = False
        for i in range(26):
            for j in range(i + 1, 26):
                a, b = alphabet[i], alphabet[j]
                best_dec[a], best_dec[b] = best_dec[b], best_dec[a]
                cand_score = _substitution_score(
                    lowered.translate(str.maketrans(best_dec))
                )
                if cand_score > best_score:
                    best_score = cand_score
                    improved = True
                else:
                    best_dec[a], best_dec[b] = best_dec[b], best_dec[a]

    enc_map = {plain: cipher for cipher, plain in best_dec.items()}
    enc_key = "".join(enc_map[ch] for ch in string.ascii_lowercase)
    plaintext = substitution_decrypt(ciphertext, enc_key)
    return enc_key, plaintext, english_score(plaintext)


def affine_encrypt(text: str, a: int, b: int) -> str:
    """Encrypt ASCII letters with the affine cipher ``a*x + b (mod 26)``.

    ``a`` must be coprime to 26 so the mapping is invertible.  Case is
    preserved and non-letters are copied unchanged.

    Example:
        >>> affine_encrypt("hello", 5, 8)
        'rclla'
    """
    if math.gcd(a, 26) != 1:
        raise ValueError("a must be coprime to 26")
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((a * (ord(ch) - 97) + b) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((a * (ord(ch) - 65) + b) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def affine_decrypt(text: str, a: int, b: int) -> str:
    """Decrypt text produced by :func:`affine_encrypt`."""
    if math.gcd(a, 26) != 1:
        raise ValueError("a must be coprime to 26")
    inverse = pow(a, -1, 26)
    return affine_encrypt(text, inverse, -inverse * b)


def affine_bruteforce(
    ciphertext: str,
    *,
    top: int = 5,
) -> list[tuple[int, int, str, float]]:
    """Try all invertible affine keys and rank candidates by English score.

    Returns:
        ``(a, b, plaintext, score)`` tuples sorted best first.
    """
    candidates: list[tuple[int, int, str, float]] = []
    for a in range(26):
        if math.gcd(a, 26) != 1:
            continue
        for b in range(26):
            plaintext = affine_decrypt(ciphertext, a, b)
            candidates.append((a, b, plaintext, english_score(plaintext)))
    candidates.sort(key=lambda item: item[3], reverse=True)
    return candidates[: max(1, top)]


def atbash(text: str) -> str:
    """Apply the Atbash substitution (``a <-> z``, ``b <-> y``, ...).

    Example:
        >>> atbash("Hello, World!")
        'Svool, Dliow!'
    """
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr(219 - ord(ch)))
        elif "A" <= ch <= "Z":
            out.append(chr(155 - ord(ch)))
        else:
            out.append(ch)
    return "".join(out)


def _rail_pattern(length: int, rails: int) -> list[int]:
    if rails < 2:
        raise ValueError("rail fence needs at least two rails")
    pattern: list[int] = []
    rail = 0
    direction = 1
    for _ in range(length):
        pattern.append(rail)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    return pattern


def rail_fence_encrypt(text: str, rails: int) -> str:
    """Encrypt ``text`` with the zig-zag rail fence cipher.

    Example:
        >>> rail_fence_encrypt("WEAREDISCOVEREDFLEEATONCE", 3)
        'WECRLTEERDSOEEFEAOCAIVDEN'
    """
    pattern = _rail_pattern(len(text), rails)
    rows: list[list[str]] = [[] for _ in range(rails)]
    for ch, rail in zip(text, pattern, strict=True):
        rows[rail].append(ch)
    return "".join("".join(row) for row in rows)


def rail_fence_decrypt(ciphertext: str, rails: int) -> str:
    """Decrypt a rail fence ciphertext."""
    pattern = _rail_pattern(len(ciphertext), rails)
    counts = [0] * rails
    for rail in pattern:
        counts[rail] += 1

    rows: list[list[str]] = []
    offset = 0
    for count in counts:
        rows.append(list(ciphertext[offset : offset + count]))
        offset += count

    positions = [0] * rails
    out: list[str] = []
    for rail in pattern:
        out.append(rows[rail][positions[rail]])
        positions[rail] += 1
    return "".join(out)


def rail_fence_bruteforce(
    ciphertext: str,
    *,
    max_rails: int = 10,
    top: int = 5,
) -> list[tuple[int, str, float]]:
    """Try rail counts from 2 to ``max_rails`` and rank by English score.

    Returns:
        ``(rails, plaintext, score)`` tuples sorted best first.
    """
    if max_rails < 2:
        raise ValueError("max_rails must be at least 2")
    candidates: list[tuple[int, str, float]] = []
    for rails in range(2, max_rails + 1):
        plaintext = rail_fence_decrypt(ciphertext, rails)
        candidates.append((rails, plaintext, english_score(plaintext)))
    candidates.sort(key=lambda item: item[2], reverse=True)
    return candidates[: max(1, top)]


_PLAYFAIR_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


def _playfair_square(key: str) -> list[list[str]]:
    seen: set[str] = set()
    letters: list[str] = []
    for ch in key.upper() + _PLAYFAIR_ALPHABET:
        if not "A" <= ch <= "Z":
            continue
        if ch == "J":
            ch = "I"
        if ch not in seen:
            seen.add(ch)
            letters.append(ch)
    return [letters[index : index + 5] for index in range(0, 25, 5)]


def _playfair_positions(square: list[list[str]]) -> dict[str, tuple[int, int]]:
    return {
        square[row][column]: (row, column) for row in range(5) for column in range(5)
    }


def _playfair_pairs(text: str) -> list[tuple[str, str]]:
    letters = ["I" if ch == "J" else ch for ch in text.upper() if "A" <= ch <= "Z"]
    pairs: list[tuple[str, str]] = []
    index = 0
    while index < len(letters):
        first = letters[index]
        if index + 1 < len(letters):
            second = letters[index + 1]
            if first == second:
                filler = "X" if first != "X" else "Q"
                pairs.append((first, filler))
                index += 1
            else:
                pairs.append((first, second))
                index += 2
        else:
            filler = "X" if first != "X" else "Q"
            pairs.append((first, filler))
            index += 1
    return pairs


def playfair_encrypt(text: str, key: str) -> str:
    """Encrypt ``text`` with the Playfair digraph cipher.

    ``J`` is merged with ``I``, repeated letters in a pair get an ``X`` filler,
    and a trailing odd letter is padded.  Non-letters are discarded.
    """
    square = _playfair_square(key)
    positions = _playfair_positions(square)
    out: list[str] = []
    for pair in _playfair_pairs(text):
        first, second = pair
        row1, column1 = positions[first]
        row2, column2 = positions[second]
        if row1 == row2:
            out.append(square[row1][(column1 + 1) % 5])
            out.append(square[row2][(column2 + 1) % 5])
        elif column1 == column2:
            out.append(square[(row1 + 1) % 5][column1])
            out.append(square[(row2 + 1) % 5][column2])
        else:
            out.append(square[row1][column2])
            out.append(square[row2][column1])
    return "".join(out)


def playfair_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt a Playfair ciphertext (padding is not removed)."""
    square = _playfair_square(key)
    positions = _playfair_positions(square)
    letters = [ch for ch in ciphertext.upper() if "A" <= ch <= "Z"]
    if len(letters) % 2:
        raise ValueError("Playfair ciphertext must contain an even number of letters")

    out: list[str] = []
    for index in range(0, len(letters), 2):
        first, second = letters[index], letters[index + 1]
        row1, column1 = positions[first]
        row2, column2 = positions[second]
        if row1 == row2:
            out.append(square[row1][(column1 - 1) % 5])
            out.append(square[row2][(column2 - 1) % 5])
        elif column1 == column2:
            out.append(square[(row1 - 1) % 5][column1])
            out.append(square[(row2 - 1) % 5][column2])
        else:
            out.append(square[row1][column2])
            out.append(square[row2][column1])
    return "".join(out)


def bacon_encode(text: str, *, variant: str = "ab") -> str:
    """Encode letters as five-symbol Bacon groups.

    Args:
        text: Text to encode.  Non-letters are copied unchanged.
        variant: ``"ab"`` for A/B symbols or ``"01"`` for binary digits.

    Example:
        >>> bacon_encode("HI", variant="01")
        '0011101000'
    """
    if variant == "ab":
        zero, one = "A", "B"
    elif variant == "01":
        zero, one = "0", "1"
    else:
        raise ValueError('variant must be "ab" or "01"')
    out: list[str] = []
    for ch in text.upper():
        if "A" <= ch <= "Z":
            bits = format(ord(ch) - 65, "05b")
            out.append("".join(one if bit == "1" else zero for bit in bits))
        else:
            out.append(ch)
    return "".join(out)


def bacon_decode(data: str | bytes, *, variant: str = "ab") -> str:
    """Decode five-symbol Bacon groups, ignoring other characters.

    Example:
        >>> bacon_decode("AABBB ABAAA", variant="ab")
        'HI'
    """
    text = data.decode("ascii") if isinstance(data, bytes) else data
    if variant == "ab":
        zero, one = "A", "B"
        cleaned = "".join(
            "0" if ch.upper() == zero else "1" if ch.upper() == one else ""
            for ch in text
        )
    elif variant == "01":
        cleaned = "".join(ch for ch in text if ch in "01")
    else:
        raise ValueError('variant must be "ab" or "01"')

    out: list[str] = []
    for index in range(0, len(cleaned) - 4, 5):
        value = int(cleaned[index : index + 5], 2)
        if value < 26:
            out.append(chr(65 + value))
    return "".join(out)


_POLYBIUS_5 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
_POLYBIUS_6 = string.ascii_uppercase + string.digits
_ADFGVX_LABELS = "ADFGVX"


def _polybius_base(size: int) -> str:
    if size == 5:
        return _POLYBIUS_5
    if size == 6:
        return _POLYBIUS_6
    raise ValueError("Polybius square size must be 5 or 6")


def _polybius_normalize(text: str, size: int) -> str:
    letters: list[str] = []
    for ch in text.upper():
        if size == 5 and ch == "J":
            ch = "I"
        if ch in _polybius_base(size):
            letters.append(ch)
    return "".join(letters)


def polybius_square(key: str = "", *, size: int = 5) -> list[list[str]]:
    """Build a keyed Polybius square.

    Args:
        key: Optional keyword used to permute the square.
        size: ``5`` for the classic A-Z square (``J`` merged with ``I``) or
            ``6`` for the A-Z plus digits square used by ADFGVX.

    Returns:
        ``size`` rows of ``size`` characters.

    Example:
        >>> polybius_square()[0]
        ['A', 'B', 'C', 'D', 'E']
        >>> polybius_square("WINE")[0][:5]
        ['W', 'I', 'N', 'E', 'A']
    """
    base = _polybius_base(size)
    seen: set[str] = set()
    letters: list[str] = []
    for ch in key.upper():
        if size == 5 and ch == "J":
            ch = "I"
        if ch in base and ch not in seen:
            seen.add(ch)
            letters.append(ch)
    for ch in base:
        if ch not in seen:
            seen.add(ch)
            letters.append(ch)
    return [letters[index : index + size] for index in range(0, size * size, size)]


def polybius_encode(
    text: str,
    *,
    key: str = "",
    size: int = 5,
    separator: str = "",
) -> str:
    """Encode letters as Polybius row/column digits.

    Non-alphabet characters are discarded.  With the default ``size=5`` the
    square merges ``J`` into ``I``.

    Example:
        >>> polybius_encode("HELLO")
        '2315313134'
        >>> polybius_encode("HI", separator=" ")
        '23 24'
    """
    square = polybius_square(key, size=size)
    positions = {
        square[row][column]: (row + 1, column + 1)
        for row in range(size)
        for column in range(size)
    }
    encoded: list[str] = []
    for ch in _polybius_normalize(text, size):
        row, column = positions[ch]
        encoded.append(f"{row}{column}")
    return separator.join(encoded)


def polybius_decode(
    data: str | bytes,
    *,
    key: str = "",
    size: int = 5,
    separator: str = "",
) -> str:
    """Decode Polybius coordinate digits back to letters.

    Example:
        >>> polybius_decode("2315313134")
        'HELLO'
        >>> polybius_decode("23 24", separator=" ")
        'HI'
    """
    text = data.decode("ascii") if isinstance(data, bytes) else data
    if separator:
        digits = "".join(text.split(separator)).replace(" ", "")
    else:
        digits = "".join(ch for ch in text if ch.strip())
    valid = "".join(str(index) for index in range(1, size + 1))
    digits = "".join(ch for ch in digits if ch in valid)
    if len(digits) % 2:
        raise ValueError("Polybius input must contain an even number of digits")
    square = polybius_square(key, size=size)
    out: list[str] = []
    for index in range(0, len(digits), 2):
        row = int(digits[index]) - 1
        column = int(digits[index + 1]) - 1
        if not (0 <= row < size and 0 <= column < size):
            raise ValueError("Polybius coordinates are out of range")
        out.append(square[row][column])
    return "".join(out)


def _hill_matrix(key: str | list[int] | list[list[int]]) -> list[list[int]]:
    if isinstance(key, str):
        raise TypeError("Hill key must be a matrix or a flat sequence of integers")
    if key and isinstance(key[0], int):
        flat = [int(value) for value in key]  # type: ignore[arg-type]
        size = math.isqrt(len(flat))
        if size * size != len(flat):
            raise ValueError("a flat Hill key must have a square number of entries")
        rows = [flat[index : index + size] for index in range(0, len(flat), size)]
    else:
        rows = [[int(value) for value in row] for row in key]  # type: ignore[arg-type]
    if not rows or any(len(row) != len(rows) for row in rows):
        raise ValueError("Hill key must be a non-empty square matrix")
    return rows


def _matrix_determinant(matrix: list[list[int]]) -> int:
    size = len(matrix)
    if size == 1:
        return matrix[0][0]
    if size == 2:
        return matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]
    determinant = 0
    for column in range(size):
        minor = [row[:column] + row[column + 1 :] for row in matrix[1:]]
        determinant += (-1) ** column * matrix[0][column] * _matrix_determinant(minor)
    return determinant


def _matrix_inverse_mod(matrix: list[list[int]], modulus: int) -> list[list[int]]:
    size = len(matrix)
    augmented = [
        [value % modulus for value in row] + [1 if i == j else 0 for j in range(size)]
        for i, row in enumerate(matrix)
    ]
    for column in range(size):
        pivot = next(
            (row for row in range(column, size) if augmented[row][column] % modulus),
            None,
        )
        if pivot is None:
            raise AttackNotApplicable("Hill key matrix is singular modulo 26")
        augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        inverse = pow(augmented[column][column], -1, modulus)
        augmented[column] = [(value * inverse) % modulus for value in augmented[column]]
        for row in range(size):
            if row == column:
                continue
            factor = augmented[row][column] % modulus
            if factor:
                augmented[row] = [
                    (left - factor * right) % modulus
                    for left, right in zip(
                        augmented[row], augmented[column], strict=True
                    )
                ]
    return [row[size:] for row in augmented]


def _hill_clean(text: str) -> str:
    letters = [ch.upper() for ch in text if ch.isascii() and ch.isalpha()]
    if not letters:
        raise ValueError("text must contain at least one ASCII letter")
    return "".join(letters)


def _hill_blocks(letters: str, size: int, *, pad: bool) -> list[list[int]]:
    if pad and len(letters) % size:
        letters += "X" * (size - len(letters) % size)
    blocks = [
        [ord(ch) - 65 for ch in letters[index : index + size]]
        for index in range(0, len(letters) - size + 1, size)
    ]
    if pad and not blocks:
        raise ValueError("text is too short for the Hill block size")
    return blocks


def _hill_apply(matrix: list[list[int]], block: list[int]) -> list[int]:
    return [
        sum(value * letter for value, letter in zip(row, block, strict=True)) % 26
        for row in matrix
    ]


def hill_encrypt(text: str, key: str | list[int] | list[list[int]]) -> str:
    """Encrypt ``text`` with the Hill cipher over the 26-letter alphabet.

    Non-letters are discarded, the remaining letters are uppercased and the
    final block is padded with ``X``.  The key must be a square matrix whose
    determinant is coprime to 26.

    Example:
        >>> hill_encrypt("HELP", [[3, 3], [2, 5]])
        'HIAT'
        >>> hill_decrypt("HIAT", [[3, 3], [2, 5]])
        'HELP'
    """
    matrix = _hill_matrix(key)
    size = len(matrix)
    determinant = _matrix_determinant(matrix) % 26
    if math.gcd(determinant, 26) != 1:
        raise ValueError("Hill key determinant must be coprime to 26")
    letters = _hill_clean(text)
    blocks = _hill_blocks(letters, size, pad=True)
    return "".join(
        chr(value + 65) for block in blocks for value in _hill_apply(matrix, block)
    )


def hill_decrypt(ciphertext: str, key: str | list[int] | list[list[int]]) -> str:
    """Decrypt a Hill ciphertext (padding is left in place).

    Example:
        >>> hill_decrypt("HIAT", [[3, 3], [2, 5]])
        'HELP'
    """
    matrix = _hill_matrix(key)
    size = len(matrix)
    inverse = _matrix_inverse_mod(matrix, 26)
    letters = _hill_clean(ciphertext)
    blocks = _hill_blocks(letters, size, pad=False)
    if len(letters) % size:
        raise ValueError("Hill ciphertext length must be a multiple of the key size")
    return "".join(
        chr(value + 65) for block in blocks for value in _hill_apply(inverse, block)
    )


def hill_recover_key(
    known_plaintext: str,
    known_ciphertext: str,
    size: int,
) -> list[list[int]]:
    """Recover a Hill matrix from a known-plaintext pair.

    At least ``size * size`` letters of plaintext and ciphertext are required.
    The recovered key is checked against every complete block before it is
    returned.

    Example:
        >>> key = hill_recover_key("HELP", "HIAT", 2)
        >>> key
        [[3, 3], [2, 5]]
        >>> hill_encrypt("HELP", key)
        'HIAT'
    """
    if size < 1:
        raise ValueError("Hill key size must be positive")
    plain = _hill_clean(known_plaintext)
    cipher = _hill_clean(known_ciphertext)
    needed = size * size
    if len(plain) < needed or len(cipher) < needed:
        raise ValueError(f"need at least {needed} letters of known plaintext")
    plain_blocks = _hill_blocks(plain, size, pad=False)[:size]
    cipher_blocks = _hill_blocks(cipher, size, pad=False)[:size]
    plain_matrix = [
        [plain_blocks[column][row] for column in range(size)] for row in range(size)
    ]
    cipher_matrix = [
        [cipher_blocks[column][row] for column in range(size)] for row in range(size)
    ]
    if math.gcd(_matrix_determinant(plain_matrix) % 26, 26) != 1:
        raise AttackNotApplicable(
            "the known-plaintext block matrix is singular modulo 26; "
            "supply a different plaintext"
        )
    inverse = _matrix_inverse_mod(plain_matrix, 26)
    key = [
        [
            sum(left * right for left, right in zip(row, column, strict=True)) % 26
            for column in zip(*inverse, strict=True)
        ]
        for row in cipher_matrix
    ]
    plain_blocks = _hill_blocks(plain, size, pad=False)
    cipher_blocks = _hill_blocks(cipher, size, pad=False)
    for plain_block, cipher_block in zip(plain_blocks, cipher_blocks, strict=False):
        if _hill_apply(key, plain_block) != cipher_block:
            raise AttackNotApplicable(
                "the recovered Hill key does not reproduce the data"
            )
    return key


def _autokey_primer(key: str) -> list[int]:
    return _vigenere_shifts(key)


def autokey_encrypt(text: str, key: str) -> str:
    """Encrypt with the Vigenere autokey cipher.

    The primer ``key`` is followed by the plaintext itself as the keystream.
    Non-letters are copied unchanged and do not advance the keystream.

    Example:
        >>> autokey_encrypt("ATTACKATDAWN", "QUEENLY")
        'QNXEPVYTWTWP'
        >>> autokey_decrypt("QNXEPVYTWTWP", "QUEENLY")
        'ATTACKATDAWN'
    """
    primer = _autokey_primer(key)
    out: list[str] = []
    plain_shifts: list[int] = []
    index = 0
    for ch in text:
        if "a" <= ch <= "z" or "A" <= ch <= "Z":
            if index < len(primer):
                shift = primer[index]
            else:
                shift = plain_shifts[index - len(primer)]
            plain = ord(ch.lower()) - 97
            plain_shifts.append(plain)
            encrypted = (plain + shift) % 26
            base = 97 if ch.islower() else 65
            out.append(chr(base + encrypted))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


def autokey_decrypt(text: str, key: str) -> str:
    """Decrypt a Vigenere autokey ciphertext.

    Example:
        >>> autokey_decrypt("QNXEPVYTWTWP", "QUEENLY")
        'ATTACKATDAWN'
    """
    primer = _autokey_primer(key)
    out: list[str] = []
    plain_shifts: list[int] = []
    index = 0
    for ch in text:
        if "a" <= ch <= "z" or "A" <= ch <= "Z":
            if index < len(primer):
                shift = primer[index]
            else:
                shift = plain_shifts[index - len(primer)]
            cipher = ord(ch.lower()) - 97
            plain = (cipher - shift) % 26
            plain_shifts.append(plain)
            base = 97 if ch.islower() else 65
            out.append(chr(base + plain))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


def beaufort_encrypt(text: str, key: str) -> str:
    """Encrypt with the Beaufort cipher ``C = K - P (mod 26)``.

    The Beaufort cipher is reciprocal, so :func:`beaufort_decrypt` uses the same
    arithmetic.  Case is preserved and non-letters do not advance the key.

    Example:
        >>> ciphertext = beaufort_encrypt("FORTIFICATION", "FORT")
        >>> beaufort_decrypt(ciphertext, "FORT")
        'FORTIFICATION'
    """
    shifts = _vigenere_shifts(key)
    out: list[str] = []
    index = 0
    for ch in text:
        if "a" <= ch <= "z" or "A" <= ch <= "Z":
            plain = ord(ch.lower()) - 97
            encrypted = (shifts[index % len(shifts)] - plain) % 26
            base = 97 if ch.islower() else 65
            out.append(chr(base + encrypted))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


def beaufort_decrypt(text: str, key: str) -> str:
    """Decrypt a Beaufort ciphertext (identical to :func:`beaufort_encrypt`)."""
    return beaufort_encrypt(text, key)


def beaufort_break(
    ciphertext: str,
    *,
    min_key_len: int = 1,
    max_key_len: int = 20,
    top: int = 5,
) -> list[tuple[str, str, float]]:
    """Break a repeating-key Beaufort cipher with frequency analysis.

    Returns:
        ``(key, plaintext, score)`` tuples sorted by descending English score.

    Example:
        >>> message = "the quick brown fox jumps over the lazy dog near the river"
        >>> ct = beaufort_encrypt(message, "wine")
        >>> beaufort_break(ct)[0][0]
        'wine'
    """
    letters = "".join(ch.lower() for ch in ciphertext if ch.isascii() and ch.isalpha())
    if len(letters) < 4:
        raise ValueError("ciphertext needs at least 4 letters for Beaufort analysis")
    hi = min(max_key_len, max(1, len(letters) // 5))
    lo = max(1, min(min_key_len, hi))

    ranked: list[tuple[float, int]] = []
    for klen in range(lo, hi + 1):
        columns = [letters[index::klen] for index in range(klen)]
        average = sum(_index_of_coincidence(column) for column in columns) / klen
        ranked.append((abs(average - 0.0667), klen))
    ranked.sort()

    results: list[tuple[str, str, float]] = []
    seen: set[str] = set()
    for _, klen in ranked[: min(10, len(ranked))]:
        key_chars: list[str] = []
        for column_index in range(klen):
            column = letters[column_index::klen]
            best_shift = max(
                range(26),
                key=lambda shift: _letter_log_likelihood(
                    "".join(chr((shift - (ord(ch) - 97)) % 26 + 97) for ch in column)
                ),
            )
            key_chars.append(chr(97 + best_shift))
        key_list = key_chars[:]
        for _ in range(2):
            changed = False
            for position in range(klen):
                best_ch = key_list[position]
                best_score = english_score(
                    beaufort_decrypt(ciphertext, "".join(key_list))
                )
                for code in range(97, 123):
                    ch = chr(code)
                    if ch == best_ch:
                        continue
                    key_list[position] = ch
                    score = english_score(
                        beaufort_decrypt(ciphertext, "".join(key_list))
                    )
                    if score > best_score:
                        best_score = score
                        best_ch = ch
                        changed = True
                key_list[position] = best_ch
            if not changed:
                break
        key = _minimal_str_period("".join(key_list))
        if key in seen:
            continue
        seen.add(key)
        plain = beaufort_decrypt(ciphertext, key)
        results.append((key, plain, english_score(plain)))
    results.sort(key=lambda item: item[2], reverse=True)
    return results[: max(1, top)]


def _bifid_square(key: str = "") -> tuple[list[list[str]], dict[str, tuple[int, int]]]:
    square = polybius_square(key)
    positions = {
        square[row][column]: (row, column) for row in range(5) for column in range(5)
    }
    return square, positions


def bifid_encrypt(text: str, key: str = "") -> str:
    """Encrypt ``text`` with the Bifid cipher.

    The default 5x5 Polybius square merges ``J`` into ``I``.  Non-letters are
    discarded.

    Example:
        >>> ciphertext = bifid_encrypt("DEFENDTHEEASTWALL", "WINE")
        >>> bifid_decrypt(ciphertext, "WINE")
        'DEFENDTHEEASTWALL'
    """
    square, positions = _bifid_square(key)
    letters = _polybius_normalize(text, 5)
    if not letters:
        raise ValueError("text must contain at least one letter")
    coordinates = [positions[ch] for ch in letters]
    combined = [row for row, _ in coordinates] + [column for _, column in coordinates]
    if len(combined) % 2:
        combined.append(0)
    return "".join(
        square[combined[index]][combined[index + 1]]
        for index in range(0, len(combined), 2)
    )


def bifid_decrypt(ciphertext: str, key: str = "") -> str:
    """Decrypt a Bifid ciphertext.

    Example:
        >>> bifid_decrypt(bifid_encrypt("DEFENDTHEEASTWALL", "WINE"), "WINE")
        'DEFENDTHEEASTWALL'
    """
    square, positions = _bifid_square(key)
    letters = _polybius_normalize(ciphertext, 5)
    if not letters:
        raise ValueError("ciphertext must contain at least one letter")
    coordinates = [positions[ch] for ch in letters]
    combined = [value for pair in coordinates for value in pair]
    half = len(combined) // 2
    rows, columns = combined[:half], combined[half : half * 2]
    return "".join(
        square[row][column] for row, column in zip(rows, columns, strict=True)
    )


def _column_order(key: str) -> list[int]:
    if not key:
        raise ValueError("transposition key must not be empty")
    return sorted(range(len(key)), key=lambda index: (key[index].upper(), index))


def columnar_transposition_encrypt(text: str, key: str) -> str:
    """Encrypt with a simple columnar transposition.

    The text is written row-wise under ``key`` and read out column by column in
    alphabetical key order.  Ragged final rows are handled without padding, so
    decryption restores the exact input length.

    Example:
        >>> columnar_transposition_encrypt("HELLOWORLD", "KEY")
        'EORHLODLWL'
        >>> columnar_transposition_decrypt("EORHLODLWL", "KEY")
        'HELLOWORLD'
    """
    if not text:
        raise ValueError("text must not be empty")
    columns = len(key)
    order = _column_order(key)
    rows = [text[index : index + columns] for index in range(0, len(text), columns)]
    return "".join(
        "".join(row[column] for row in rows if column < len(row)) for column in order
    )


def columnar_transposition_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt a columnar transposition ciphertext.

    Example:
        >>> columnar_transposition_decrypt("EORHLODLWL", "KEY")
        'HELLOWORLD'
    """
    if not ciphertext:
        raise ValueError("ciphertext must not be empty")
    columns = len(key)
    order = _column_order(key)
    full_rows, remainder = divmod(len(ciphertext), columns)
    lengths = [
        full_rows + (1 if column < remainder else 0) for column in range(columns)
    ]
    pieces: list[list[str]] = [[] for _ in range(columns)]
    offset = 0
    for column in order:
        count = lengths[column]
        pieces[column] = list(ciphertext[offset : offset + count])
        offset += count
    out: list[str] = []
    for row in range(full_rows + (1 if remainder else 0)):
        out.extend(
            pieces[column][row]
            for column in range(columns)
            if row < len(pieces[column])
        )
    return "".join(out)


def adfgvx_square(key: str = "") -> list[list[str]]:
    """Build the 6x6 ADFGVX square (letters and digits).

    Example:
        >>> adfgvx_square()[5][5]
        '9'
    """
    return polybius_square(key, size=6)


def adfgvx_encrypt(text: str, square_key: str, transposition_key: str) -> str:
    """Encrypt with ADFGVX (Polybius substitution plus columnar transposition).

    The plaintext is uppercased and restricted to ``A-Z`` and ``0-9``.  The
    first key permutes the 6x6 square, the second drives the transposition.

    Example:
        >>> ct = adfgvx_encrypt("ATTACKATDAWN", "WINE", "KEY")
        >>> adfgvx_decrypt(ct, "WINE", "KEY")
        'ATTACKATDAWN'
    """
    square = adfgvx_square(square_key)
    positions = {
        square[row][column]: _ADFGVX_LABELS[row] + _ADFGVX_LABELS[column]
        for row in range(6)
        for column in range(6)
    }
    symbols = [positions[ch] for ch in text.upper() if ch in positions]
    if not symbols:
        raise ValueError("ADFGVX plaintext must contain A-Z or 0-9")
    return columnar_transposition_encrypt("".join(symbols), transposition_key)


def adfgvx_decrypt(ciphertext: str, square_key: str, transposition_key: str) -> str:
    """Decrypt an ADFGVX ciphertext.

    Example:
        >>> adfgvx_decrypt(adfgvx_encrypt("HELLO123", "WINE", "KEY"), "WINE", "KEY")
        'HELLO123'
    """
    labels = columnar_transposition_decrypt(ciphertext, transposition_key)
    labels = "".join(ch.upper() for ch in labels if ch.upper() in _ADFGVX_LABELS)
    if len(labels) % 2:
        raise ValueError("ADFGVX ciphertext must contain an even number of labels")
    square = adfgvx_square(square_key)
    out: list[str] = []
    for index in range(0, len(labels), 2):
        row = _ADFGVX_LABELS.index(labels[index])
        column = _ADFGVX_LABELS.index(labels[index + 1])
        out.append(square[row][column])
    return "".join(out)


def b64_encode(data: bytes | str, *, urlsafe: bool = False) -> str:
    """Encode ``data`` as Base64."""
    raw = to_bytes(data)
    fn = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    return fn(raw).decode("ascii")


def b64_decode(data: str | bytes, *, urlsafe: bool = False) -> bytes:
    """Decode Base64, automatically fixing missing ``=`` padding."""
    raw = data.encode("ascii") if isinstance(data, str) else bytes(data)
    cleaned = b"".join(raw.split())
    pad = (-len(cleaned)) % 4
    cleaned += b"=" * pad
    if urlsafe or b"-" in cleaned or b"_" in cleaned:
        return base64.urlsafe_b64decode(cleaned)
    return base64.b64decode(cleaned, validate=True)


def b32_encode(data: bytes | str) -> str:
    """Encode ``data`` as Base32."""
    return base64.b32encode(to_bytes(data)).decode("ascii")


def b32_decode(data: str | bytes) -> bytes:
    """Decode Base32 (case-insensitive, auto-pads missing ``=``)."""
    text = data.decode("ascii") if isinstance(data, bytes) else data
    cleaned = "".join(text.split()).upper()
    pad = (-len(cleaned)) % 8
    cleaned += "=" * pad
    return base64.b32decode(cleaned)


def b16_encode(data: bytes | str) -> str:
    """Encode ``data`` as lowercase hexadecimal."""
    return to_bytes(data).hex()


def b16_decode(data: str | bytes) -> bytes:
    """Decode hexadecimal / Base16 tolerantly."""
    return from_hex(data)


def url_encode(data: str | bytes, *, safe: str = "") -> str:
    """Percent-encode a string or bytes for URLs."""
    return quote(to_bytes(data), safe=safe)


def url_decode(data: str | bytes) -> str:
    """Decode percent-encoded URL text."""
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    return unquote(text)


def auto_decode(data: str | bytes, *, max_depth: int = 10) -> tuple[bytes, list[str]]:
    """Repeatedly peel off common encoding and compression layers.

    URL/HTML, binary, octal, Morse, ROT47, hex, Base32/58/62/85/91, Base64,
    uuencode, gzip, bzip2 and zlib are all attempted, and the most English-like
    plausible result wins each layer.  Decoding stops early when a flag appears.

    Returns:
        ``(decoded_bytes, steps)`` where ``steps`` lists the encoding names in
        the order they were decoded (outermost first).

    Example:
        >>> encoded = b64_encode(b16_encode(b"flag{onion}"))
        >>> auto_decode(encoded)
        (b'flag{onion}', ['base64', 'hex'])
    """
    from .decoders import auto_decode as _auto_decode

    return _auto_decode(data, max_depth=max_depth)
