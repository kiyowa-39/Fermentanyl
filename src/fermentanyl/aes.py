"""AES block-cipher wrappers, PKCS#7 utilities and oracle attacks."""

from __future__ import annotations

import os
from collections.abc import Callable

from Crypto.Cipher import AES

from .errors import AttackNotApplicable, OracleError
from .utils import chunks, to_bytes, xor_bytes

__all__ = [
    "cbc_bit_flip",
    "cbc_bit_flip_iv",
    "cbc_decrypt",
    "cbc_encrypt",
    "cbc_padding_oracle",
    "ctr_decrypt",
    "ctr_encrypt",
    "ctr_forge",
    "ctr_keystream",
    "ctr_nonce_reuse",
    "ctr_recover",
    "detect_ecb",
    "ecb_byte_at_a_time",
    "ecb_decrypt",
    "ecb_encrypt",
    "ecb_repeated_blocks",
    "gcm_decrypt",
    "gcm_encrypt",
    "gcm_nonce_reuse",
    "is_pkcs7_padded",
    "pkcs7_pad",
    "pkcs7_unpad",
    "rc4",
    "rc4_keystream",
]

_VALID_KEY_SIZES = (16, 24, 32)


def _check_key(key: bytes | str) -> bytes:
    raw = to_bytes(key)
    if len(raw) not in _VALID_KEY_SIZES:
        raise ValueError(f"AES key must be 16, 24 or 32 bytes, got {len(raw)}")
    return raw


def pkcs7_pad(data: bytes | str, block_size: int = 16) -> bytes:
    """Apply PKCS#7 padding to ``data``.

    Example:
        >>> padded = pkcs7_pad(b"YELLOW SUBMARINE", 16)
        >>> len(padded), padded[:16]
        (32, b'YELLOW SUBMARINE')
    """
    if not 1 <= block_size <= 255:
        raise ValueError("block_size must be between 1 and 255")
    raw = to_bytes(data)
    pad_len = block_size - (len(raw) % block_size)
    return raw + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Validate and strip PKCS#7 padding from ``data``.

    Raises:
        ValueError: if the length or trailing padding bytes are invalid.

    Example:
        >>> pkcs7_unpad(b"hi\\x02\\x02", block_size=4)
        b'hi'
    """
    if not 1 <= block_size <= 255:
        raise ValueError("block_size must be between 1 and 255")
    raw = to_bytes(data)
    if not raw or len(raw) % block_size != 0:
        raise ValueError("padded data length must be a non-zero multiple of block_size")
    pad_len = raw[-1]
    if not 1 <= pad_len <= block_size:
        raise ValueError(f"invalid PKCS#7 padding byte: {pad_len}")
    if raw[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS#7 padding")
    return raw[:-pad_len]


def is_pkcs7_padded(data: bytes, block_size: int = 16) -> bool:
    """Return ``True`` if ``data`` has valid PKCS#7 padding."""
    try:
        pkcs7_unpad(data, block_size=block_size)
        return True
    except ValueError:
        return False


def ecb_encrypt(plaintext: bytes | str, key: bytes | str, *, pad: bool = True) -> bytes:
    """Encrypt with AES-ECB (PKCS#7 padded by default).

    Example:
        >>> ct = ecb_encrypt(b"secret", b"0" * 16)
        >>> ecb_decrypt(ct, b"0" * 16)
        b'secret'
    """
    raw_key = _check_key(key)
    data = pkcs7_pad(plaintext, 16) if pad else to_bytes(plaintext)
    if len(data) % 16 != 0:
        raise ValueError("unpadded ECB plaintext length must be a multiple of 16")
    return AES.new(raw_key, AES.MODE_ECB).encrypt(data)


def ecb_decrypt(ciphertext: bytes, key: bytes | str, *, unpad: bool = True) -> bytes:
    """Decrypt AES-ECB ciphertext (stripping PKCS#7 padding by default)."""
    raw_key = _check_key(key)
    raw_ct = to_bytes(ciphertext)
    if not raw_ct or len(raw_ct) % 16 != 0:
        raise ValueError("AES-ECB ciphertext length must be a non-zero multiple of 16")
    plaintext = AES.new(raw_key, AES.MODE_ECB).decrypt(raw_ct)
    return pkcs7_unpad(plaintext, 16) if unpad else plaintext


def cbc_encrypt(
    plaintext: bytes | str,
    key: bytes | str,
    iv: bytes | None = None,
    *,
    pad: bool = True,
) -> bytes:
    """Encrypt with AES-CBC.

    When ``iv`` is omitted, a random 16-byte IV is generated and prepended to the
    returned ciphertext (``iv || ct``).  When ``iv`` is given explicitly, only the
    raw ciphertext is returned.

    Example:
        >>> key = b"0" * 16
        >>> cbc_decrypt(cbc_encrypt(b"hello", key), key)
        b'hello'
    """
    raw_key = _check_key(key)
    prepend = iv is None
    raw_iv = os.urandom(16) if iv is None else to_bytes(iv)
    if len(raw_iv) != 16:
        raise ValueError(f"AES-CBC IV must be 16 bytes, got {len(raw_iv)}")
    data = pkcs7_pad(plaintext, 16) if pad else to_bytes(plaintext)
    if len(data) % 16 != 0:
        raise ValueError("unpadded CBC plaintext length must be a multiple of 16")
    ct = AES.new(raw_key, AES.MODE_CBC, iv=raw_iv).encrypt(data)
    return raw_iv + ct if prepend else ct


def cbc_decrypt(
    ciphertext: bytes,
    key: bytes | str,
    iv: bytes | None = None,
    *,
    unpad: bool = True,
) -> bytes:
    """Decrypt AES-CBC ciphertext.

    When ``iv`` is omitted, the first 16 bytes of ``ciphertext`` are used as the
    IV (matching :func:`cbc_encrypt`).
    """
    raw_key = _check_key(key)
    raw_ct = to_bytes(ciphertext)
    if iv is None:
        if len(raw_ct) < 32 or len(raw_ct) % 16 != 0:
            raise ValueError(
                "ciphertext with prepended IV must be at least 32 bytes "
                "and a multiple of 16"
            )
        raw_iv, body = raw_ct[:16], raw_ct[16:]
    else:
        raw_iv = to_bytes(iv)
        if len(raw_iv) != 16:
            raise ValueError(f"AES-CBC IV must be 16 bytes, got {len(raw_iv)}")
        if not raw_ct or len(raw_ct) % 16 != 0:
            raise ValueError(
                "AES-CBC ciphertext length must be a non-zero multiple of 16"
            )
        body = raw_ct
    plaintext = AES.new(raw_key, AES.MODE_CBC, iv=raw_iv).decrypt(body)
    return pkcs7_unpad(plaintext, 16) if unpad else plaintext


def ctr_encrypt(
    plaintext: bytes | str,
    key: bytes | str,
    nonce: bytes | None = None,
) -> bytes:
    """Encrypt with AES-CTR.

    When ``nonce`` is omitted, a random 8-byte nonce is generated and prepended
    (``nonce || ct``).  When ``nonce`` is given explicitly, only the raw
    ciphertext is returned.
    """
    raw_key = _check_key(key)
    prepend = nonce is None
    raw_nonce = os.urandom(8) if nonce is None else to_bytes(nonce)
    if not 0 <= len(raw_nonce) <= 15:
        raise ValueError("AES-CTR nonce must be between 0 and 15 bytes")
    ct = AES.new(raw_key, AES.MODE_CTR, nonce=raw_nonce).encrypt(to_bytes(plaintext))
    return raw_nonce + ct if prepend else ct


def ctr_decrypt(
    ciphertext: bytes,
    key: bytes | str,
    nonce: bytes | None = None,
) -> bytes:
    """Decrypt AES-CTR ciphertext.

    When ``nonce`` is omitted, the first 8 bytes of ``ciphertext`` are used as
    the nonce (matching :func:`ctr_encrypt`).
    """
    raw_key = _check_key(key)
    raw_ct = to_bytes(ciphertext)
    if nonce is None:
        if len(raw_ct) < 8:
            raise ValueError("ciphertext with prepended nonce must be at least 8 bytes")
        raw_nonce, body = raw_ct[:8], raw_ct[8:]
    else:
        raw_nonce = to_bytes(nonce)
        if not 0 <= len(raw_nonce) <= 15:
            raise ValueError("AES-CTR nonce must be between 0 and 15 bytes")
        body = raw_ct
    return AES.new(raw_key, AES.MODE_CTR, nonce=raw_nonce).decrypt(body)


def ctr_keystream(ciphertext: bytes, known_plaintext: bytes | str) -> bytes:
    """Recover the AES-CTR keystream from a known plaintext/ciphertext pair.

    Args:
        ciphertext: Ciphertext bytes encrypted with the target nonce.
        known_plaintext: The corresponding plaintext.

    Returns:
        ``keystream`` such that ``ciphertext == plaintext XOR keystream``.

    Raises:
        ValueError: if the lengths differ.

    Example:
        >>> key, nonce = b"0" * 16, b"1" * 8
        >>> ct = ctr_encrypt(b"hello", key, nonce)
        >>> ctr_keystream(ct, b"hello") == ctr_encrypt(b"\\x00" * 5, key, nonce)
        True
    """
    raw_ciphertext = to_bytes(ciphertext)
    raw_plaintext = to_bytes(known_plaintext)
    if len(raw_ciphertext) != len(raw_plaintext):
        raise ValueError("ciphertext and known plaintext must have the same length")
    return xor_bytes(raw_ciphertext, raw_plaintext)


def ctr_nonce_reuse(ciphertext1: bytes, ciphertext2: bytes) -> bytes:
    """XOR two AES-CTR ciphertexts that reused a nonce.

    With the same nonce the keystream cancels, so the result is the XOR of the
    two plaintexts.  Use :func:`ctr_recover` when one plaintext is known.

    Raises:
        ValueError: if the ciphertext lengths differ.

    Example:
        >>> key, nonce = b"0" * 16, b"1" * 8
        >>> c1 = ctr_encrypt(b"hello", key, nonce)
        >>> c2 = ctr_encrypt(b"world", key, nonce)
        >>> ctr_nonce_reuse(c1, c2) == bytes(a ^ b for a, b in zip(b"hello", b"world"))
        True
    """
    left, right = to_bytes(ciphertext1), to_bytes(ciphertext2)
    if len(left) != len(right):
        raise ValueError("ciphertexts must have the same length")
    return xor_bytes(left, right)


def ctr_recover(
    ciphertext1: bytes,
    ciphertext2: bytes,
    known_plaintext: bytes | str,
) -> bytes:
    """Recover the other plaintext from a CTR nonce-reuse pair.

    ``known_plaintext`` may belong to either ciphertext; the XOR operation is
    symmetric, so the result is the plaintext for the other one.

    Raises:
        ValueError: if the known plaintext length does not match the ciphertexts.

    Example:
        >>> key, nonce = b"0" * 16, b"1" * 8
        >>> c1 = ctr_encrypt(b"hello", key, nonce)
        >>> c2 = ctr_encrypt(b"world", key, nonce)
        >>> ctr_recover(c1, c2, b"hello")
        b'world'
    """
    combined = ctr_nonce_reuse(ciphertext1, ciphertext2)
    known = to_bytes(known_plaintext)
    if len(known) != len(combined):
        raise ValueError("known plaintext must match the ciphertext length")
    return xor_bytes(combined, known)


def ctr_forge(
    ciphertext: bytes,
    known_plaintext: bytes | str,
    target_plaintext: bytes | str,
) -> bytes:
    """Rewrite a CTR ciphertext so it decrypts to ``target_plaintext``.

    This is the CTR bit-flipping attack: ``C' = C XOR known XOR target``.  Both
    plaintexts must be the same length as the ciphertext.

    Example:
        >>> key, nonce = b"0" * 16, b"1" * 8
        >>> ct = ctr_encrypt(b"role=guest", key, nonce)
        >>> forged = ctr_forge(ct, b"role=guest", b"role=admin")
        >>> ctr_decrypt(forged, key, nonce)
        b'role=admin'
    """
    raw_ciphertext = to_bytes(ciphertext)
    known = to_bytes(known_plaintext)
    target = to_bytes(target_plaintext)
    if not (len(raw_ciphertext) == len(known) == len(target)):
        raise ValueError("ciphertext and both plaintexts must have the same length")
    return xor_bytes(raw_ciphertext, xor_bytes(known, target))


def gcm_encrypt(
    plaintext: bytes | str,
    key: bytes | str,
    nonce: bytes | None = None,
    *,
    aad: bytes | str = b"",
) -> tuple[bytes, bytes, bytes]:
    """Encrypt and authenticate with AES-GCM.

    Returns:
        ``(nonce, ciphertext, tag)``.  ``nonce`` defaults to 12 random bytes.
    """
    raw_key = _check_key(key)
    raw_nonce = os.urandom(12) if nonce is None else to_bytes(nonce)
    cipher = AES.new(raw_key, AES.MODE_GCM, nonce=raw_nonce)
    if aad:
        cipher.update(to_bytes(aad))
    ct, tag = cipher.encrypt_and_digest(to_bytes(plaintext))
    return raw_nonce, ct, tag


def gcm_decrypt(
    ciphertext: bytes,
    key: bytes | str,
    nonce: bytes,
    tag: bytes,
    *,
    aad: bytes | str = b"",
) -> bytes:
    """Decrypt and verify AES-GCM ciphertext.

    Raises:
        ValueError: if authentication tag verification fails.
    """
    raw_key = _check_key(key)
    cipher = AES.new(raw_key, AES.MODE_GCM, nonce=to_bytes(nonce))
    if aad:
        cipher.update(to_bytes(aad))
    return cipher.decrypt_and_verify(to_bytes(ciphertext), to_bytes(tag))


def gcm_nonce_reuse(
    ciphertext1: bytes,
    ciphertext2: bytes,
    *,
    known_plaintext: bytes | str | None = None,
) -> bytes:
    """Recover plaintext XOR (and optionally one plaintext) from reused GCM nonces.

    GCM encrypts with CTR mode, so two messages under the same nonce share a
    keystream.  This helper returns ``plaintext1 XOR plaintext2``; when
    ``known_plaintext`` is supplied it returns the other plaintext instead.

    This covers the practical plaintext-recovery part of nonce reuse.  It does
    not recover the GHASH authentication key ``H`` or forge tags; that requires
    polynomial root finding over GF(2**128).

    Raises:
        ValueError: if the ciphertext lengths differ or the known plaintext has
            the wrong length.

    Example:
        >>> key, nonce = b"0" * 16, b"1" * 12
        >>> _, c1, _ = gcm_encrypt(b"hello", key, nonce)
        >>> _, c2, _ = gcm_encrypt(b"world", key, nonce)
        >>> gcm_nonce_reuse(c1, c2) == bytes(a ^ b for a, b in zip(b"hello", b"world"))
        True
    """
    combined = ctr_nonce_reuse(ciphertext1, ciphertext2)
    if known_plaintext is None:
        return combined
    known = to_bytes(known_plaintext)
    if len(known) != len(combined):
        raise ValueError("known plaintext must match the ciphertext length")
    return xor_bytes(combined, known)


def rc4_keystream(key: bytes | str, length: int) -> bytes:
    """Generate ``length`` bytes of the RC4 keystream for ``key``.

    Raises:
        ValueError: if the key is empty or ``length`` is negative.

    Example:
        >>> rc4_keystream(b"Key", 3).hex()
        'eb9f77'
    """
    raw_key = to_bytes(key)
    if not raw_key:
        raise ValueError("RC4 key must not be empty")
    if length < 0:
        raise ValueError("length must be non-negative")

    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + raw_key[i % len(raw_key)]) % 256
        state[i], state[j] = state[j], state[i]

    output = bytearray()
    i = j = 0
    for _ in range(length):
        i = (i + 1) % 256
        j = (j + state[i]) % 256
        state[i], state[j] = state[j], state[i]
        output.append(state[(state[i] + state[j]) % 256])
    return bytes(output)


def rc4(key: bytes | str, data: bytes | str) -> bytes:
    """Encrypt or decrypt ``data`` with RC4 (the operation is symmetric).

    Example:
        >>> rc4(b"Key", b"Plaintext").hex()
        'bbf316e8d940af0ad3'
    """
    raw_data = to_bytes(data)
    return xor_bytes(raw_data, rc4_keystream(key, len(raw_data)))


def ecb_repeated_blocks(ciphertext: bytes | str, block_size: int = 16) -> int:
    """Count repeated ``block_size``-byte blocks in ``ciphertext``."""
    raw = to_bytes(ciphertext)
    blocks = [block for block in chunks(raw, block_size) if len(block) == block_size]
    return len(blocks) - len(set(blocks))


def detect_ecb(ciphertext: bytes | str, block_size: int = 16) -> bool:
    """Return ``True`` if ``ciphertext`` contains any repeated block (ECB indicator).

    Example:
        >>> detect_ecb(ecb_encrypt(b"A" * 64, b"0" * 16))
        True
    """
    return ecb_repeated_blocks(ciphertext, block_size=block_size) > 0


def cbc_padding_oracle(
    ciphertext: bytes,
    check_padding: Callable[[bytes], bool],
    *,
    iv: bytes | None = None,
    block_size: int = 16,
    unpad: bool = True,
) -> bytes:
    """Decrypt CBC ciphertext using a PKCS#7 padding oracle callback.

    Args:
        ciphertext: Ciphertext bytes.  If ``iv`` is ``None``, the first
            ``block_size`` bytes of ``ciphertext`` are treated as the IV and
            ``check_padding`` receives ``forged_prev_block + target_block``.
        check_padding: Callable taking a 2-block (or ``iv``-prefixed) ciphertext
            and returning ``True`` when decryption has valid PKCS#7 padding.
        iv: Optional explicit IV.  When given, ``ciphertext`` must contain at
            least one block and ``iv`` is prepended to the ciphertext when
            recovering the first block.
        block_size: Cipher block size in bytes (16 for AES).
        unpad: Strip PKCS#7 padding from the recovered plaintext.

    Raises:
        OracleError: if the oracle fails to accept any byte at some position.

    Example:
        >>> key = b"0" * 16
        >>> ct = cbc_encrypt(b"secret message", key)
        >>> oracle = lambda data: is_pkcs7_padded(cbc_decrypt(data, key, unpad=False))
        >>> cbc_padding_oracle(ct, oracle)
        b'secret message'
    """
    raw_ct = to_bytes(ciphertext)
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    if iv is not None:
        raw_iv = to_bytes(iv)
        if len(raw_iv) != block_size:
            raise ValueError(f"IV length must equal block_size ({block_size})")
        data = raw_iv + raw_ct
    else:
        data = raw_ct

    if len(data) < 2 * block_size or len(data) % block_size != 0:
        raise ValueError(
            "ciphertext (including IV) must be at least 2 blocks "
            f"and a multiple of {block_size}"
        )

    blocks = chunks(data, block_size)
    plaintext_blocks: list[bytes] = []

    for block_idx in range(1, len(blocks)):
        prev_block = blocks[block_idx - 1]
        target_block = blocks[block_idx]
        intermediate = bytearray(block_size)
        forged = bytearray(block_size)

        for pad_len in range(1, block_size + 1):
            pos = block_size - pad_len
            for idx in range(pos + 1, block_size):
                forged[idx] = intermediate[idx] ^ pad_len

            found: int | None = None
            for guess in range(256):
                forged[pos] = guess
                if not check_padding(bytes(forged) + target_block):
                    continue
                if pad_len == 1 and block_size > 1:
                    # Guard against an accidental 0x02 0x02 / 0x03 0x03 0x03 suffix
                    # when probing the final byte.
                    probe = bytearray(forged)
                    probe[pos - 1] ^= 1
                    if not check_padding(bytes(probe) + target_block):
                        continue
                found = guess
                break

            if found is None:
                raise OracleError(
                    f"padding oracle failed at block {block_idx}, byte {pos}"
                )
            intermediate[pos] = found ^ pad_len

        plaintext_blocks.append(
            bytes(intermediate[i] ^ prev_block[i] for i in range(block_size))
        )

    recovered = b"".join(plaintext_blocks)
    return pkcs7_unpad(recovered, block_size) if unpad else recovered


def _detect_ecb_block_size(encrypt: Callable[[bytes], bytes]) -> int:
    base_len = len(encrypt(b""))
    for size in range(1, 65):
        ct_len = len(encrypt(b"A" * size))
        if ct_len > base_len:
            return ct_len - base_len
    raise AttackNotApplicable("could not determine block size from encryption oracle")


def _detect_ecb_prefix(
    encrypt: Callable[[bytes], bytes], block_size: int
) -> tuple[int, int]:
    """Return ``(prefix_pad, start_block)`` aligning the attacker input to a block."""
    # Probing with two distinct marker bytes prevents a prefix ending in repeated
    # marker bytes from causing a false block match.
    for pad_len in range(block_size):
        ct1 = encrypt(b"A" * pad_len + b"B" * (2 * block_size))
        ct2 = encrypt(b"A" * pad_len + b"C" * (2 * block_size))
        b1 = chunks(ct1, block_size)
        b2 = chunks(ct2, block_size)
        limit = min(len(b1), len(b2)) - 1
        for idx in range(limit):
            if b1[idx] == b1[idx + 1] and b2[idx] == b2[idx + 1]:
                return pad_len, idx
    raise AttackNotApplicable("could not align ECB prefix; is the prefix random?")


def ecb_byte_at_a_time(
    encrypt: Callable[[bytes], bytes],
    *,
    block_size: int | None = None,
    max_secret_len: int = 4096,
) -> bytes:
    """Recover an appended secret from an ``encrypt(payload) -> bytes`` ECB oracle.

    Supports oracles of the form ``AES_ECB(fixed_prefix || payload || secret)``
    (including an empty prefix).  Automatically determines the block size,
    verifies ECB mode, detects any fixed prefix alignment, and recovers the
    secret byte by byte.

    Raises:
        AttackNotApplicable: if the oracle does not use ECB or the prefix varies.
        OracleError: if a byte cannot be matched against the oracle output.

    Example:
        >>> key = b"0" * 16
        >>> oracle = lambda p: ecb_encrypt(b"pre:" + p + b"flag{ecb}", key)
        >>> ecb_byte_at_a_time(oracle)
        b'flag{ecb}'
    """
    bsize = block_size if block_size is not None else _detect_ecb_block_size(encrypt)
    if not detect_ecb(encrypt(b"A" * (bsize * 4)), block_size=bsize):
        raise AttackNotApplicable("oracle does not appear to be using ECB mode")

    prefix_pad, start_block = _detect_ecb_prefix(encrypt, bsize)
    prefix_bytes = b"A" * prefix_pad

    base_len = len(encrypt(prefix_bytes))
    secret_len: int | None = None
    for extra in range(1, bsize + 1):
        new_len = len(encrypt(prefix_bytes + b"A" * extra))
        if new_len > base_len:
            secret_len = (base_len - start_block * bsize) - extra
            break
    if secret_len is None or secret_len < 0:
        raise OracleError("failed to determine secret length from ECB oracle")
    secret_len = min(secret_len, max_secret_len)

    recovered = bytearray()
    for idx in range(secret_len):
        block_index = start_block + (idx // bsize)
        pad_len = bsize - 1 - (idx % bsize)
        pad = prefix_bytes + b"A" * pad_len

        target_ct = encrypt(pad)
        target_block = target_ct[block_index * bsize : (block_index + 1) * bsize]

        # Build the probe prefix ending with the last (bsize - 1) known bytes.
        window = (b"A" * (bsize - 1) + bytes(recovered))[-(bsize - 1) :]
        probe_base = prefix_bytes + window
        probe_block_offset = start_block * bsize

        matched: int | None = None
        for byte in range(256):
            ct = encrypt(probe_base + bytes([byte]))
            if ct[probe_block_offset : probe_block_offset + bsize] == target_block:
                matched = byte
                break
        if matched is None:
            raise OracleError(f"ECB byte-at-a-time failed to match byte at index {idx}")
        recovered.append(matched)

    return bytes(recovered)


def cbc_bit_flip(
    ciphertext: bytes,
    offset: int,
    known: bytes | str,
    target: bytes | str,
    *,
    iv: bytes | None = None,
    block_size: int = 16,
) -> bytes:
    """Flip CBC ciphertext bits so plaintext at ``offset`` changes to ``target``.

    ``known`` is the plaintext currently at that offset.  When ``iv`` is
    ``None``, ``ciphertext`` is assumed to have the IV prepended
    (``iv || C_1 || ...``), so ``offset`` can target any plaintext byte including
    block 0.  When ``iv`` is separate, ``offset`` must be at least ``block_size``
    (use :func:`cbc_bit_flip_iv` to modify block 0).

    Example:
        >>> key = b"0" * 16
        >>> ct = cbc_encrypt(b"role=user;id=001", key)
        >>> forged = cbc_bit_flip(ct, 5, b"user", b"admn")
        >>> cbc_decrypt(forged, key)
        b'role=admn;id=001'
    """
    raw_known = to_bytes(known)
    raw_target = to_bytes(target)
    if len(raw_known) != len(raw_target):
        raise ValueError("known and target must have the same length")
    if offset < 0:
        raise ValueError("offset must be non-negative")

    buf = bytearray(to_bytes(ciphertext))
    if iv is None:
        if offset + len(raw_target) > len(buf) - block_size:
            raise ValueError("target slice exceeds ciphertext length")
        edit_at = offset
    else:
        if offset < block_size:
            raise ValueError(
                "offset < block_size requires modifying the IV; "
                "use cbc_bit_flip_iv instead"
            )
        if offset + len(raw_target) > len(buf):
            raise ValueError("target slice exceeds ciphertext length")
        edit_at = offset - block_size

    for i, (k_byte, t_byte) in enumerate(zip(raw_known, raw_target, strict=True)):
        buf[edit_at + i] ^= k_byte ^ t_byte
    return bytes(buf)


def cbc_bit_flip_iv(
    iv: bytes,
    ciphertext: bytes,
    offset: int,
    known: bytes | str,
    target: bytes | str,
    *,
    block_size: int = 16,
) -> tuple[bytes, bytes]:
    """Like :func:`cbc_bit_flip`, returning ``(new_iv, new_ciphertext)``.

    Works for any ``offset >= 0``, including block 0 where the IV itself must be
    XORed.
    """
    raw_iv = to_bytes(iv)
    raw_ct = to_bytes(ciphertext)
    if len(raw_iv) != block_size:
        raise ValueError(f"IV length must equal block_size ({block_size})")
    combined = cbc_bit_flip(
        raw_iv + raw_ct,
        offset,
        known,
        target,
        iv=None,
        block_size=block_size,
    )
    return combined[:block_size], combined[block_size:]
