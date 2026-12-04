"""AES block-cipher wrappers, PKCS#7 utilities and oracle attacks."""

from __future__ import annotations

import hmac
import os
from collections.abc import Callable, Sequence

from Crypto.Cipher import AES

from .errors import AttackNotApplicable, MissingDependencyError, OracleError
from .utils import chunks, to_bytes, xor_bytes

__all__ = [
    "cbc_bit_flip",
    "cbc_bit_flip_iv",
    "cbc_decrypt",
    "cbc_encrypt",
    "cbc_mac",
    "cbc_mac_length_extension",
    "cbc_padding_oracle",
    "chacha20_poly1305_decrypt",
    "chacha20_poly1305_encrypt",
    "chacha20_poly1305_forge_tag",
    "chacha20_poly1305_mac_data",
    "chacha20_poly1305_nonce_reuse",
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
    "gcm_forge_tag",
    "gcm_nonce_reuse",
    "gcm_recover_hash_key",
    "is_pkcs7_padded",
    "many_time_pad_crib_drag",
    "pkcs7_pad",
    "pkcs7_unpad",
    "poly1305",
    "poly1305_verify",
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

    This covers the practical plaintext-recovery part of nonce reuse.  To
    recover the GHASH authentication key and forge tags, see
    :func:`gcm_recover_hash_key` and :func:`gcm_forge_tag`.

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


# ---------------------------------------------------------------------------
# AES-GCM "forbidden attack" (nonce reuse) via Galois field root finding
# ---------------------------------------------------------------------------

_GCM_REDUCTION = "x^128 + x^7 + x^2 + x + 1"
_GCM_FIELD_CACHE: dict[str, object] = {}


def _gcm_field():
    """Return ``(galois, GF(2**128))``, importing galois lazily."""
    try:
        import galois
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise MissingDependencyError(
            "GCM tag forgery needs galois; install it with "
            '`pip install "fermentanyl[gcm]"`'
        ) from exc
    if "field" not in _GCM_FIELD_CACHE:
        _GCM_FIELD_CACHE["field"] = galois.GF(2**128, irreducible_poly=_GCM_REDUCTION)
    return galois, _GCM_FIELD_CACHE["field"]


def _bit_reverse_128(value: int) -> int:
    result = 0
    for _ in range(128):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


def _gcm_block_to_field(field, block: bytes):
    return field(_bit_reverse_128(int.from_bytes(block, "big")))


def _gcm_field_to_block(field_value) -> bytes:
    return _bit_reverse_128(int(field_value)).to_bytes(16, "big")


def _gcm_blocks(aad: bytes, ciphertext: bytes) -> list[bytes]:
    blocks = [aad[i : i + 16].ljust(16, b"\x00") for i in range(0, len(aad), 16)]
    blocks += [
        ciphertext[i : i + 16].ljust(16, b"\x00") for i in range(0, len(ciphertext), 16)
    ]
    blocks.append(
        (8 * len(aad)).to_bytes(8, "big") + (8 * len(ciphertext)).to_bytes(8, "big")
    )
    return blocks


def _gcm_ghash(field, hash_key, aad: bytes, ciphertext: bytes):
    value = field(0)
    for block in _gcm_blocks(aad, ciphertext):
        value = (value + _gcm_block_to_field(field, block)) * hash_key
    return value


def _gcm_polynomial(field, aad: bytes, ciphertext: bytes) -> list:
    blocks = _gcm_blocks(aad, ciphertext)
    count = len(blocks)
    coefficients = [field(0) for _ in range(count + 1)]
    for index, block in enumerate(blocks):
        coefficients[count - index] = _gcm_block_to_field(field, block)
    return coefficients


def _gcm_split(galois, field, polynomial) -> list:
    degree = polynomial.degree
    if degree <= 0:
        return []
    if degree == 1:
        return [polynomial.coefficients(order="asc")[0]]
    for _ in range(64):
        delta = field(int.from_bytes(os.urandom(16), "big"))
        term = galois.Poly([delta], field=field) % polynomial
        total = term
        for _ in range(127):
            term = term * term % polynomial
            total = (total + term) % polynomial
        factor = galois.gcd(polynomial, total)
        if 0 < factor.degree < degree:
            quotient, remainder = divmod(polynomial, factor)
            if int(remainder) != 0:  # pragma: no cover - galois guarantees this
                continue
            return _gcm_split(galois, field, factor) + _gcm_split(
                galois, field, quotient
            )
    raise AttackNotApplicable("could not split the GCM polynomial")  # pragma: no cover


def _gcm_roots(galois, field, polynomial) -> list:
    x = galois.Poly([1, 0], field=field)
    frobenius = x % polynomial
    for _ in range(128):
        frobenius = frobenius * frobenius % polynomial
    divisor = galois.gcd(polynomial, frobenius + x)
    return _gcm_split(galois, field, divisor)


def _normalise_gcm_records(
    records: Sequence[tuple[bytes, bytes, bytes]],
) -> list[tuple[bytes, bytes, bytes]]:
    normalised: list[tuple[bytes, bytes, bytes]] = []
    for record in records:
        if len(record) != 3:
            raise ValueError("each GCM record must be (aad, ciphertext, tag)")
        aad, ciphertext, tag = (to_bytes(part) for part in record)
        if len(tag) != 16:
            raise ValueError("GCM tags must be 16 bytes")
        normalised.append((aad, ciphertext, tag))
    if len(normalised) < 2:
        raise AttackNotApplicable(
            "the forbidden attack needs at least two messages under one nonce"
        )
    return normalised


def gcm_recover_hash_key(
    records: Sequence[tuple[bytes, bytes, bytes]],
) -> int:
    """Recover the GHASH key ``H`` from messages encrypted under one GCM nonce.

    Two records ``(aad, ciphertext, tag)`` give
    ``P1(H) + P2(H) = tag1 + tag2`` because the CTR keystream mask cancels.
    The roots of that polynomial over ``GF(2**128)`` are the candidates; the
    function verifies the correct one against both records.

    Args:
        records: At least two ``(aad, ciphertext, tag)`` triples produced with
            the same key and nonce.

    Returns:
        ``H`` as a big-endian integer, i.e. ``int.from_bytes(H, "big")``.

    Raises:
        MissingDependencyError: if galois is not installed.
        AttackNotApplicable: if no candidate satisfies both records.

    Note:
        Requires galois (``pip install "fermentanyl[gcm]"``).  A few seconds are
        normal for the polynomial root finding; the degree grows with the number
        of blocks in the messages.
    """
    galois, field = _gcm_field()
    normalised = _normalise_gcm_records(records)
    first_aad, first_ct, first_tag = normalised[0]
    second_aad, second_ct, second_tag = normalised[1]

    left = _gcm_polynomial(field, first_aad, first_ct)
    right = _gcm_polynomial(field, second_aad, second_ct)
    width = max(len(left), len(right))
    coefficients = [field(0) for _ in range(width)]
    for index, value in enumerate(left):
        coefficients[index] = coefficients[index] + value
    for index, value in enumerate(right):
        coefficients[index] = coefficients[index] + value
    tag_delta = int.from_bytes(first_tag, "big") ^ int.from_bytes(second_tag, "big")
    coefficients[0] = coefficients[0] + _gcm_block_to_field(
        field, tag_delta.to_bytes(16, "big")
    )

    polynomial = galois.Poly(list(reversed(coefficients)), field=field)
    if polynomial.degree < 1:
        raise AttackNotApplicable("the two records are identical")
    for candidate in _gcm_roots(galois, field, polynomial):
        hash_key = field(candidate)
        mask_first = _gcm_ghash(field, hash_key, first_aad, first_ct) + (
            _gcm_block_to_field(field, first_tag)
        )
        mask_second = _gcm_ghash(field, hash_key, second_aad, second_ct) + (
            _gcm_block_to_field(field, second_tag)
        )
        if mask_first == mask_second:
            return int.from_bytes(_gcm_field_to_block(hash_key), "big")
    raise AttackNotApplicable("no root of the GCM polynomial verified")


def gcm_forge_tag(
    records: Sequence[tuple[bytes, bytes, bytes]],
    ciphertext: bytes | str,
    *,
    aad: bytes | str = b"",
) -> bytes:
    """Forge a GCM tag for arbitrary data after nonce reuse.

    Args:
        records: At least two ``(aad, ciphertext, tag)`` triples sharing a
            nonce.
        ciphertext: Ciphertext bytes to authenticate (already encrypted with
            the reused keystream, or chosen by the attacker).
        aad: Additional authenticated data for the forged message.

    Returns:
        The 16-byte tag that verifies under the reused nonce.

    Raises:
        MissingDependencyError: if galois is not installed.

    Note:
        Requires galois (``pip install "fermentanyl[gcm]"``).  Ciphertext bytes
        can be produced with :func:`ctr_nonce_reuse` against a known plaintext.
    """
    _, field = _gcm_field()
    hash_key_int = gcm_recover_hash_key(records)
    hash_key = _gcm_block_to_field(field, hash_key_int.to_bytes(16, "big"))
    normalised = _normalise_gcm_records(records)
    first_aad, first_ct, first_tag = normalised[0]
    mask = _gcm_ghash(field, hash_key, first_aad, first_ct) + (
        _gcm_block_to_field(field, first_tag)
    )
    forged = _gcm_ghash(field, hash_key, to_bytes(aad), to_bytes(ciphertext)) + mask
    return _gcm_field_to_block(forged)


def poly1305(key: bytes | str, message: bytes | str) -> bytes:
    """Compute a Poly1305 one-time MAC (RFC 8439).

    Args:
        key: 32 bytes: ``r`` (clamped) followed by ``s``, both little-endian.
        message: Arbitrary-length message.

    Returns:
        The 16-byte tag (little-endian).

    Example:
        >>> key = bytes.fromhex(
        ...     "85d6be7857556d337f4452fe42d506a8"
        ...     "0103808afb0db2fd4abff6af4149f51b"
        ... )
        >>> poly1305(key, b"Cryptographic Forum Research Group").hex()
        'a8061dc1305136c6c22b8baf0c0127a9'
    """
    raw_key = to_bytes(key)
    if len(raw_key) != 32:
        raise ValueError("Poly1305 keys must be 32 bytes")
    r = int.from_bytes(raw_key[:16], "little")
    r &= 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(raw_key[16:], "little")
    prime = (1 << 130) - 5
    accumulator = 0
    data = to_bytes(message)
    for offset in range(0, len(data), 16):
        block = data[offset : offset + 16]
        number = int.from_bytes(block + b"\x01", "little")
        accumulator = (accumulator + number) * r % prime
    return ((accumulator + s) % (1 << 128)).to_bytes(16, "little")


def poly1305_verify(key: bytes | str, message: bytes | str, tag: bytes | str) -> bool:
    """Verify a Poly1305 tag in constant time.

    Args:
        key: 32-byte one-time key (``r`` then ``s``).
        message: Message that was authenticated.
        tag: Candidate 16-byte tag.

    Returns:
        ``True`` when the tag matches.

    Example:
        >>> key = bytes(range(32))
        >>> poly1305_verify(key, b"grapes", poly1305(key, b"grapes"))
        True
        >>> poly1305_verify(key, b"grapes", b"\\x00" * 16)
        False
    """
    expected = poly1305(key, message)
    candidate = to_bytes(tag)
    return len(candidate) == len(expected) and hmac.compare_digest(expected, candidate)


def chacha20_poly1305_encrypt(
    plaintext: bytes | str,
    key: bytes | str,
    nonce: bytes | str,
    *,
    aad: bytes | str = b"",
) -> tuple[bytes, bytes]:
    """Encrypt and authenticate with ChaCha20-Poly1305 (RFC 8439).

    Returns:
        ``(ciphertext, tag)``.
    """
    from Crypto.Cipher import ChaCha20_Poly1305

    cipher = ChaCha20_Poly1305.new(key=to_bytes(key), nonce=to_bytes(nonce))
    if aad:
        cipher.update(to_bytes(aad))
    return cipher.encrypt_and_digest(to_bytes(plaintext))


def chacha20_poly1305_decrypt(
    ciphertext: bytes | str,
    tag: bytes | str,
    key: bytes | str,
    nonce: bytes | str,
    *,
    aad: bytes | str = b"",
) -> bytes:
    """Decrypt and verify ChaCha20-Poly1305 data.

    Raises:
        ValueError: if the tag does not verify.
    """
    from Crypto.Cipher import ChaCha20_Poly1305

    cipher = ChaCha20_Poly1305.new(key=to_bytes(key), nonce=to_bytes(nonce))
    if aad:
        cipher.update(to_bytes(aad))
    return cipher.decrypt_and_verify(to_bytes(ciphertext), to_bytes(tag))


def chacha20_poly1305_nonce_reuse(
    ciphertext1: bytes | str,
    ciphertext2: bytes | str,
    *,
    known_plaintext: bytes | str | None = None,
) -> bytes:
    """Exploit a reused ChaCha20-Poly1305 nonce.

    Reusing a nonce reuses both the ChaCha20 keystream and the Poly1305 one-time
    key.  This helper recovers ``plaintext1 XOR plaintext2`` (the keystream
    cancels), or one plaintext when the other is known.

    Raises:
        ValueError: if the lengths differ or the known plaintext has the wrong
            length.

    Example:
        >>> key, nonce = b"k" * 32, b"n" * 12
        >>> c1, _ = chacha20_poly1305_encrypt(b"attack at dawn", key, nonce)
        >>> c2, _ = chacha20_poly1305_encrypt(b"defend at dusk", key, nonce)
        >>> xor_bytes(c1, c2) == chacha20_poly1305_nonce_reuse(c1, c2)
        True
    """
    combined = ctr_nonce_reuse(to_bytes(ciphertext1), to_bytes(ciphertext2))
    if known_plaintext is None:
        return combined
    known = to_bytes(known_plaintext)
    if len(known) != len(combined):
        raise ValueError("known plaintext must match the ciphertext length")
    return xor_bytes(combined, known)


def _pad16(data: bytes) -> bytes:
    """Pad ``data`` with zero bytes to a multiple of 16."""
    return data + b"\x00" * (-len(data) % 16)


def chacha20_poly1305_mac_data(aad: bytes | str, ciphertext: bytes | str) -> bytes:
    """Build the exact Poly1305 input used by ChaCha20-Poly1305 (RFC 8439).

    The authenticated data is ``aad || pad16(aad) || ciphertext ||
    pad16(ciphertext) || le64(len(aad)) || le64(len(ciphertext))``.  This helper
    is useful when a challenge leaks the one-time Poly1305 key: feed the result
    to :func:`poly1305` (or use :func:`chacha20_poly1305_forge_tag`) instead of
    rebuilding the framing by hand.

    Example:
        >>> data = chacha20_poly1305_mac_data(b"hdr", b"hello")
        >>> data[:16]
        b'hdr\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00'
        >>> data[16:32]
        b'hello\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00'
    """
    raw_aad = to_bytes(aad)
    raw_ciphertext = to_bytes(ciphertext)
    return (
        _pad16(raw_aad)
        + _pad16(raw_ciphertext)
        + len(raw_aad).to_bytes(8, "little")
        + len(raw_ciphertext).to_bytes(8, "little")
    )


def chacha20_poly1305_forge_tag(
    ciphertext: bytes | str,
    poly1305_key: bytes | str,
    *,
    aad: bytes | str = b"",
) -> bytes:
    """Forge a ChaCha20-Poly1305 tag when the one-time Poly1305 key is known.

    In a nonce-reuse challenge the first 32 bytes of the ChaCha20 block-zero
    keystream authenticate every message.  If those bytes leak (or are recovered
    by another weakness), this helper produces a valid tag for arbitrary
    ciphertext and associated data, so a tampered message is accepted by a
    verifier that reuses the nonce.

    Args:
        ciphertext: Ciphertext to authenticate.
        poly1305_key: 32-byte one-time key (``r || s``).
        aad: Associated data that the verifier will supply.

    Returns:
        The 16-byte tag.

    Raises:
        ValueError: if the key is not 32 bytes (from :func:`poly1305`).

    Example:
        >>> key, nonce = b"k" * 32, b"n" * 12
        >>> ciphertext, _ = chacha20_poly1305_encrypt(b"hello", key, nonce)
        >>> one_time_key = bytes(range(32))
        >>> forged = chacha20_poly1305_forge_tag(ciphertext, one_time_key)
        >>> poly1305_verify(
        ...     one_time_key,
        ...     chacha20_poly1305_mac_data(b"", ciphertext),
        ...     forged,
        ... )
        True
    """
    return poly1305(
        poly1305_key,
        chacha20_poly1305_mac_data(aad, ciphertext),
    )


def many_time_pad_crib_drag(
    ciphertexts: Sequence[bytes | str],
    crib: bytes | str,
    *,
    reference: int = 0,
    top: int = 5,
) -> list[tuple[int, tuple[bytes, ...]]]:
    """Drag a known plaintext fragment across many XOR-encrypted messages.

    Each ciphertext is assumed to be ``plaintext XOR keystream`` with the *same*
    keystream (a reused one-time pad).  For every offset in the reference
    message the crib is treated as the true plaintext, the implied keystream is
    computed, and every other message is decrypted at that offset.  Candidates
    are ranked by :func:`fermentanyl.utils.english_score`; a wrong offset
    decrypts to noise in the other messages.

    Args:
        ciphertexts: Two or more ciphertexts encrypted with the same pad.
        crib: Known or guessed plaintext fragment.
        reference: Index of the ciphertext the crib is aligned against.
        top: Number of candidates to return.

    Returns:
        ``(offset, fragments)`` pairs, best first, where ``fragments`` holds the
        decrypted window for every ciphertext (the reference entry equals the
        crib).

    Raises:
        ValueError: if fewer than two ciphertexts are given, the crib is empty,
            or ``reference`` is out of range.

    Example:
        >>> pad = bytes((7 * i + 3) % 251 for i in range(40))
        >>> messages = [
        ...     b"the secret meeting is at noon today",
        ...     b"our agent waits near the old bridge",
        ...     b"bring the package to the north gate",
        ... ]
        >>> ciphertexts = [xor_bytes(message, pad) for message in messages]
        >>> offset, fragments = many_time_pad_crib_drag(
        ...     ciphertexts, b"secret meeting", top=1
        ... )[0]
        >>> offset, fragments[1]
        (4, b'agent waits ne')
    """
    from .utils import english_score

    raw = [to_bytes(ciphertext) for ciphertext in ciphertexts]
    if len(raw) < 2:
        raise ValueError("crib dragging needs at least two ciphertexts")
    if not 0 <= reference < len(raw):
        raise ValueError("reference index is out of range")
    needle = to_bytes(crib)
    if not needle:
        raise ValueError("crib must not be empty")
    window = len(needle)
    source = raw[reference]
    candidates: list[tuple[float, int, tuple[bytes, ...]]] = []
    for offset in range(len(source) - window + 1):
        keystream = xor_bytes(source[offset : offset + window], needle)
        if any(offset + window > len(other) for other in raw):
            continue
        fragments = tuple(
            xor_bytes(other[offset : offset + window], keystream) for other in raw
        )
        score = sum(english_score(fragment) for fragment in fragments)
        candidates.append((score, offset, fragments))
    candidates.sort(key=lambda item: item[0], reverse=True)
    return [(offset, fragments) for _, offset, fragments in candidates[:top]]


def cbc_mac(
    key: bytes | str,
    message: bytes | str,
    *,
    iv: bytes | str | None = None,
) -> bytes:
    """Compute a raw CBC-MAC (no length padding).

    The message must be a multiple of 16 bytes and the IV defaults to zeros.

    Example:
        >>> cbc_mac(b"0" * 16, b"x" * 16) == cbc_mac(b"0" * 16, b"x" * 16)
        True
    """
    raw_key = _check_key(key)
    data = to_bytes(message)
    if not data or len(data) % 16:
        raise ValueError("CBC-MAC messages must be a non-empty multiple of 16 bytes")
    raw_iv = b"\x00" * 16 if iv is None else to_bytes(iv)
    if len(raw_iv) != 16:
        raise ValueError("CBC-MAC IV must be 16 bytes")
    return AES.new(raw_key, AES.MODE_CBC, iv=raw_iv).encrypt(data)[-16:]


def cbc_mac_length_extension(mac: bytes | str, block: bytes | str) -> bytes:
    """Forge a CBC-MAC extension for a fixed-length, unpadded MAC.

    If ``t = CBC-MAC(m)`` for a single block ``m``, then appending
    ``t XOR block`` to ``m`` produces a two-block message whose CBC-MAC equals
    ``CBC-MAC(block)``.  An attacker who can obtain the MAC of ``block`` can
    therefore authenticate any message of the form ``m || extension``.

    Args:
        mac: The known MAC of the prefix message.
        block: The target single block whose MAC should be transplanted.

    Returns:
        The 16-byte extension to append to the prefix message.

    Example:
        >>> key = b"0" * 16
        >>> prefix, block = b"user=guest______", b"user=admin______"
        >>> extension = cbc_mac_length_extension(cbc_mac(key, prefix), block)
        >>> cbc_mac(key, prefix + extension) == cbc_mac(key, block)
        True
    """
    raw_mac = to_bytes(mac)
    raw_block = to_bytes(block)
    if len(raw_mac) != 16 or len(raw_block) != 16:
        raise ValueError("MAC and block must both be 16 bytes")
    return xor_bytes(raw_mac, raw_block)
