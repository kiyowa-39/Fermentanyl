"""DES and Triple-DES helpers plus the classic meet-in-the-middle weakness.

DES has a 64-bit block and a 56-bit effective key.  Its small key space is the
textbook demo for meet-in-the-middle: double DES is not twice as strong as DES
because ``E_k2(E_k1(P))`` can be split at the intermediate value.  Triple DES
avoids that specific attack, but two-key schedules, degenerate keys and weak
keys still reduce its security.
"""

from __future__ import annotations

from collections.abc import Iterable

from Crypto.Cipher import DES, DES3

from .errors import AttackNotApplicable
from .utils import to_bytes

__all__ = [
    "DES_SEMIWEAK_KEYS",
    "DES_WEAK_KEYS",
    "des3_decrypt_block",
    "des3_effective_bits",
    "des3_effective_key",
    "des3_encrypt_block",
    "des3_is_degenerate",
    "des3_key_components",
    "des_decrypt_block",
    "des_ecb_decrypt",
    "des_ecb_encrypt",
    "des_encrypt_block",
    "des_is_semiweak_key",
    "des_is_weak_key",
    "des_key_parity",
    "double_des_mitm",
    "triple_des_mitm_known_middle",
]

DES_WEAK_KEYS = (
    bytes.fromhex("0101010101010101"),
    bytes.fromhex("fefefefefefefefe"),
    bytes.fromhex("1f1f1f1f0e0e0e0e"),
    bytes.fromhex("e0e0e0e0f1f1f1f1"),
)
"""The four DES weak keys; each is its own inverse."""

DES_SEMIWEAK_KEYS = (
    bytes.fromhex("01fe01fe01fe01fe"),
    bytes.fromhex("fe01fe01fe01fe01"),
    bytes.fromhex("1fe01fe01fe01fe0"),
    bytes.fromhex("e01fe01fe01fe01f"),
    bytes.fromhex("01e001e001e001e0"),
    bytes.fromhex("e001e001e001e001"),
    bytes.fromhex("1ffe1ffe1ffe1ffe"),
    bytes.fromhex("fe1ffe1ffe1ffe1f"),
    bytes.fromhex("011f011f011f011f"),
    bytes.fromhex("1f011f011f011f01"),
    bytes.fromhex("e0fee0fee0fee0fe"),
    bytes.fromhex("fee0fee0fee0fee0"),
)
"""The twelve DES semi-weak keys; they pair up into six involutions."""


def _des_key(key: bytes | str | int) -> bytes:
    if isinstance(key, int):
        if not 0 <= key < 1 << 64:
            raise ValueError("integer DES key must fit in 64 bits")
        raw = key.to_bytes(8, "big")
    else:
        raw = to_bytes(key)
    if len(raw) != 8:
        raise ValueError(f"DES key must be 8 bytes, got {len(raw)}")
    return raw


def _block(data: bytes | str) -> bytes:
    raw = to_bytes(data)
    if len(raw) != 8:
        raise ValueError(f"DES operates on 8-byte blocks, got {len(raw)}")
    return raw


def des_key_parity(key: bytes | str | int) -> bytes:
    """Return ``key`` with the DES odd-parity bits normalized.

    Example:
        >>> des_key_parity(b"\\x00" * 8).hex()
        '0101010101010101'
    """
    normalized = bytearray()
    for value in _des_key(key):
        value &= 0xFE
        if value.bit_count() % 2 == 0:
            value |= 1
        normalized.append(value)
    return bytes(normalized)


def des_is_weak_key(key: bytes | str | int) -> bool:
    """Is ``key`` one of the four DES weak keys?

    Example:
        >>> des_is_weak_key(bytes.fromhex("0101010101010101"))
        True
        >>> des_is_weak_key(b"12345678")
        False
    """
    return _des_key(key) in DES_WEAK_KEYS


def des_is_semiweak_key(key: bytes | str | int) -> bool:
    """Is ``key`` one of the twelve DES semi-weak keys?"""
    return _des_key(key) in DES_SEMIWEAK_KEYS


def des_encrypt_block(block: bytes | str, key: bytes | str | int) -> bytes:
    """Encrypt one 8-byte block with DES-ECB.

    Example:
        >>> des_encrypt_block(
        ...     bytes.fromhex("0123456789abcdef"),
        ...     bytes.fromhex("133457799bbcdff1"),
        ... ).hex()
        '85e813540f0ab405'
    """
    return DES.new(_des_key(key), DES.MODE_ECB).encrypt(_block(block))


def des_decrypt_block(block: bytes | str, key: bytes | str | int) -> bytes:
    """Decrypt one 8-byte block with DES-ECB."""
    return DES.new(_des_key(key), DES.MODE_ECB).decrypt(_block(block))


def des_ecb_encrypt(
    plaintext: bytes | str,
    key: bytes | str | int,
    *,
    pad: bool = True,
) -> bytes:
    """Encrypt arbitrary data with DES-ECB.

    With ``pad=True`` the input is PKCS#7-padded to a multiple of eight bytes.
    """
    raw = to_bytes(plaintext)
    if pad:
        padding = 8 - len(raw) % 8
        raw += bytes([padding]) * padding
    if len(raw) % 8:
        raise ValueError("DES-ECB input must be a multiple of 8 bytes")
    cipher = DES.new(_des_key(key), DES.MODE_ECB)
    return cipher.encrypt(raw)


def des_ecb_decrypt(
    ciphertext: bytes | str,
    key: bytes | str | int,
    *,
    unpad: bool = True,
) -> bytes:
    """Decrypt DES-ECB data, optionally removing PKCS#7 padding."""
    raw = to_bytes(ciphertext)
    if len(raw) % 8:
        raise ValueError("DES-ECB ciphertext must be a multiple of 8 bytes")
    plaintext = DES.new(_des_key(key), DES.MODE_ECB).decrypt(raw)
    if not unpad:
        return plaintext
    if not plaintext:
        raise ValueError("cannot unpad empty plaintext")
    padding = plaintext[-1]
    if not 1 <= padding <= 8 or plaintext[-padding:] != bytes([padding]) * padding:
        raise ValueError("invalid PKCS#7 padding")
    return plaintext[:-padding]


def _des3_key(key: bytes | str) -> bytes:
    raw = to_bytes(key)
    if len(raw) not in (16, 24):
        raise ValueError(f"3DES key must be 16 or 24 bytes, got {len(raw)}")
    return raw


def des3_key_components(key: bytes | str) -> tuple[bytes, ...]:
    """Split a 3DES key into its two or three 8-byte components.

    Example:
        >>> len(des3_key_components(b"K" * 16))
        2
        >>> len(des3_key_components(b"K" * 24))
        3
    """
    raw = _des3_key(key)
    return tuple(raw[index : index + 8] for index in range(0, len(raw), 8))


def des3_effective_key(key: bytes | str) -> bytes:
    """Return the key schedule actually used by :func:`des3_encrypt_block`.

    A 16-byte key is expanded to ``K1 || K2 || K1``.  A 24-byte key whose outer
    halves match is also a two-key schedule.
    """
    components = des3_key_components(key)
    if len(components) == 2:
        return components[0] + components[1] + components[0]
    if components[0] == components[2]:
        return components[0] + components[1] + components[0]
    return components[0] + components[1] + components[2]


def _des3_schedule(key: bytes | str) -> tuple[bytes, bytes, bytes]:
    components = des3_key_components(des3_effective_key(key))
    return components[0], components[1], components[2]


def des3_is_degenerate(key: bytes | str) -> bool:
    """Does this 3DES schedule collapse to single DES?

    Adjacent equal components (``K1 == K2`` or ``K2 == K3``) cancel in EDE
    mode, so the schedule degenerates even when the third component differs.
    """
    first, middle, last = _des3_schedule(key)
    return first == middle or middle == last


def des3_effective_bits(key: bytes | str) -> int:
    """Approximate security level of a 3DES key schedule.

    Returns ``56`` when the schedule degenerates to DES, ``112`` for two-key
    3DES and ``168`` for a three-key schedule.

    Example:
        >>> des3_effective_bits(b"A" * 8 + b"B" * 8)
        112
        >>> des3_effective_bits(b"K" * 24)
        56
    """
    first, middle, last = _des3_schedule(key)
    if first == middle or middle == last:
        return 56
    if first == last:
        return 112
    return 168


def des3_encrypt_block(block: bytes | str, key: bytes | str) -> bytes:
    """Encrypt one 8-byte block with Triple-DES in EDE mode.

    PyCryptodome rejects degenerate keys; use :func:`des3_is_degenerate` to
    explain that case to a user.
    """
    return DES3.new(_des3_key(key), DES3.MODE_ECB).encrypt(_block(block))


def des3_decrypt_block(block: bytes | str, key: bytes | str) -> bytes:
    """Decrypt one 8-byte block with Triple-DES in EDE mode."""
    return DES3.new(_des3_key(key), DES3.MODE_ECB).decrypt(_block(block))


def _key_candidates(keys: Iterable[bytes | str | int]) -> list[bytes]:
    candidates = [_des_key(key) for key in keys]
    if not candidates:
        raise ValueError("at least one candidate key is required")
    return candidates


def double_des_mitm(
    plaintext: bytes | str,
    ciphertext: bytes | str,
    keys: Iterable[bytes | str | int],
) -> tuple[bytes, bytes]:
    """Recover a double-DES key pair with a meet-in-the-middle search.

    Double DES computes ``C = E_k2(E_k1(P))``.  Encrypting the known plaintext
    with every candidate ``k1`` gives a table of intermediates; decrypting the
    ciphertext with every candidate ``k2`` finds a match in one pass instead of
    trying all pairs.

    Args:
        plaintext: One known 8-byte plaintext block.
        ciphertext: The corresponding 8-byte ciphertext block.
        keys: Candidate DES keys, as 8-byte values, 64-bit integers or strings.

    Returns:
        ``(k1, k2)`` verified against the supplied block.

    Raises:
        ValueError: for malformed blocks or an empty candidate set.
        AttackNotApplicable: when no candidate pair explains the ciphertext.

    Example:
        >>> keys = [b"00000001", b"00000002", b"00000003"]
        >>> block = b"12345678"
        >>> ct = des_encrypt_block(des_encrypt_block(block, keys[1]), keys[2])
        >>> k1, k2 = double_des_mitm(block, ct, keys)
        >>> des_encrypt_block(des_encrypt_block(block, k1), k2) == ct
        True
    """
    block = _block(plaintext)
    target = _block(ciphertext)
    candidates = _key_candidates(keys)

    forward: dict[bytes, bytes] = {}
    for key in candidates:
        intermediate = des_encrypt_block(block, key)
        forward.setdefault(intermediate, key)

    for key in candidates:
        intermediate = des_decrypt_block(target, key)
        first = forward.get(intermediate)
        if first is not None and (
            des_encrypt_block(des_encrypt_block(block, first), key) == target
        ):
            return first, key
    raise AttackNotApplicable("no double-DES key pair in the candidate set")


def triple_des_mitm_known_middle(
    plaintext: bytes | str,
    ciphertext: bytes | str,
    keys: Iterable[bytes | str | int],
    *,
    middle_key: bytes | str | int,
) -> tuple[bytes, bytes]:
    """Recover the outer keys of three-key 3DES when the middle key leaks.

    With ``C = E_k3(D_k2(E_k1(P)))`` and known ``k2``, encrypt ``P`` with every
    candidate ``k1`` and compare against ``D_k2(D_k3(C))`` for every candidate
    ``k3``.  This is the same meet-in-the-middle table, applied to the outer
    halves of the schedule.

    Returns:
        ``(k1, k3)`` such that ``k1 || middle_key || k3`` encrypts the block.

    Raises:
        ValueError: for malformed blocks/keys or an empty candidate set.
        AttackNotApplicable: when no candidate pair explains the ciphertext.

    Example:
        >>> keys = [b"00000001", b"00000002", b"00000003"]
        >>> k2 = b"middle!!"
        >>> block = b"12345678"
        >>> ct = des3_encrypt_block(block, keys[1] + k2 + keys[2])
        >>> triple_des_mitm_known_middle(block, ct, keys, middle_key=k2) == (
        ...     keys[1],
        ...     keys[2],
        ... )
        True
    """
    block = _block(plaintext)
    target = _block(ciphertext)
    middle = _des_key(middle_key)
    candidates = _key_candidates(keys)

    forward: dict[bytes, bytes] = {}
    for key in candidates:
        forward.setdefault(des_encrypt_block(block, key), key)

    for key in candidates:
        # E_k2(D_k3(C)) == E_k1(P)
        intermediate = des_decrypt_block(target, key)
        intermediate = des_encrypt_block(intermediate, middle)
        first = forward.get(intermediate)
        if first is not None:
            schedule = first + middle + key
            if (
                des3_encrypt_block(block, schedule) == target
                and des3_effective_bits(schedule) == 168
            ):
                return first, key
    raise AttackNotApplicable("no 3DES outer-key pair in the candidate set")
