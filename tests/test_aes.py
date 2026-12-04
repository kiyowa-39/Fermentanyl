import sys

import pytest
from Crypto.Cipher import AES

from fermentanyl import aes
from fermentanyl.errors import (
    AttackNotApplicable,
    MissingDependencyError,
    OracleError,
)
from fermentanyl.utils import xor_bytes


def test_pkcs7_padding():
    padded = aes.pkcs7_pad(b"YELLOW SUBMARINE", 16)
    assert len(padded) == 32
    assert padded.endswith(b"\x10" * 16)
    assert aes.pkcs7_unpad(padded, 16) == b"YELLOW SUBMARINE"
    assert aes.is_pkcs7_padded(padded, 16)

    assert not aes.is_pkcs7_padded(b"", 16)
    assert not aes.is_pkcs7_padded(b"short", 16)
    assert not aes.is_pkcs7_padded(b"A" * 15 + b"\x00", 16)
    assert not aes.is_pkcs7_padded(b"A" * 14 + b"\x01\x02", 16)
    with pytest.raises(ValueError):
        aes.pkcs7_unpad(b"A" * 14 + b"\x01\x02", 16)


def test_ecb_cbc_ctr_gcm_roundtrip():
    key = b"0123456789abcdef"
    msg = b"fermentanyl block cipher test payload"

    ecb_ct = aes.ecb_encrypt(msg, key)
    assert aes.ecb_decrypt(ecb_ct, key) == msg

    cbc_ct = aes.cbc_encrypt(msg, key)
    assert aes.cbc_decrypt(cbc_ct, key) == msg

    iv = b"a" * 16
    cbc_raw = aes.cbc_encrypt(msg, key, iv=iv)
    assert aes.cbc_decrypt(cbc_raw, key, iv=iv) == msg

    ctr_ct = aes.ctr_encrypt(msg, key)
    assert aes.ctr_decrypt(ctr_ct, key) == msg

    nonce, gcm_ct, tag = aes.gcm_encrypt(msg, key, aad=b"header")
    assert aes.gcm_decrypt(gcm_ct, key, nonce, tag, aad=b"header") == msg
    with pytest.raises(ValueError):
        aes.gcm_decrypt(gcm_ct, key, nonce, b"\x00" * 16, aad=b"header")

    with pytest.raises(ValueError):
        aes.ecb_encrypt(msg, b"shortkey")


def test_detect_ecb():
    key = b"0123456789abcdef"
    repeated = b"A" * 64
    assert aes.detect_ecb(aes.ecb_encrypt(repeated, key))
    assert aes.ecb_repeated_blocks(aes.ecb_encrypt(repeated, key)) >= 3
    assert not aes.detect_ecb(aes.cbc_encrypt(repeated, key))


def test_cbc_padding_oracle_prepended_and_explicit_iv():
    key = b"k" * 16
    plaintext = b"flag{padding_oracle_is_classic}"
    ct = aes.cbc_encrypt(plaintext, key)

    def oracle(data: bytes) -> bool:
        try:
            aes.cbc_decrypt(data, key, unpad=True)
            return True
        except ValueError:
            return False

    assert aes.cbc_padding_oracle(ct, oracle) == plaintext

    iv = b"1" * 16
    raw_ct = aes.cbc_encrypt(plaintext, key, iv=iv)
    assert aes.cbc_padding_oracle(raw_ct, oracle, iv=iv) == plaintext


def test_cbc_padding_oracle_false_positive_and_broken_oracle():
    key = b"z" * 16
    # Craft a block whose second-to-last plaintext byte is 0x02 so a naive
    # padding oracle gets fooled by ...0x02 0x02 on the last byte.
    plaintext = b"A" * 14 + b"\x02" + b"X"
    iv = b"\x00" * 16
    ct = aes.cbc_encrypt(plaintext, key, iv=iv, pad=False)

    def oracle(data: bytes) -> bool:
        dec = aes.cbc_decrypt(data, key, unpad=False)
        return aes.is_pkcs7_padded(dec, 16)

    assert aes.cbc_padding_oracle(ct, oracle, iv=iv, unpad=False) == plaintext

    with pytest.raises(OracleError):
        aes.cbc_padding_oracle(ct, lambda _: False, iv=iv)


def test_ecb_byte_at_a_time_no_prefix_and_with_prefix():
    key = b"e" * 16
    secret = b"flag{ecb_byte_by_byte_works}"

    def oracle_plain(payload: bytes) -> bytes:
        return aes.ecb_encrypt(payload + secret, key)

    assert aes.ecb_byte_at_a_time(oracle_plain) == secret

    # Exact block-multiple secret with a 23-byte fixed prefix.
    exact_secret = b"0123456789abcdef"
    prefix = b"prefix_of_23_bytes_here"

    def oracle_prefixed(payload: bytes) -> bytes:
        return aes.ecb_encrypt(prefix + payload + exact_secret, key)

    assert aes.ecb_byte_at_a_time(oracle_prefixed) == exact_secret


def test_ecb_byte_at_a_time_rejects_cbc():
    key = b"c" * 16
    with pytest.raises(AttackNotApplicable, match="ECB"):
        aes.ecb_byte_at_a_time(lambda p: aes.cbc_encrypt(p + b"secret", key))


def test_cbc_bit_flip_and_bit_flip_iv():
    key = b"f" * 16
    plaintext = b"user=guest;role=user;ok=1"
    ct = aes.cbc_encrypt(plaintext, key)
    forged = aes.cbc_bit_flip(ct, 16, b"user", b"admn")
    decrypted = aes.cbc_decrypt(forged, key)
    # Block 0 is scrambled when flipping C_0, while block 1 cleanly flips.
    assert decrypted[16:] == b"admn;ok=1"

    iv = b"0" * 16
    raw_ct = aes.cbc_encrypt(plaintext, key, iv=iv)
    new_iv, new_ct = aes.cbc_bit_flip_iv(iv, raw_ct, 5, b"guest", b"admin")
    assert aes.cbc_decrypt(new_ct, key, iv=new_iv).startswith(b"user=admin")

    with pytest.raises(ValueError, match="cbc_bit_flip_iv"):
        aes.cbc_bit_flip(raw_ct, 5, b"guest", b"admin", iv=iv)


def test_ctr_nonce_reuse_and_forge():
    key, nonce = b"k" * 16, b"n" * 8
    c1 = aes.ctr_encrypt(b"hello", key, nonce)
    c2 = aes.ctr_encrypt(b"world", key, nonce)
    assert aes.ctr_nonce_reuse(c1, c2) == bytes(
        a ^ b for a, b in zip(b"hello", b"world", strict=True)
    )
    assert aes.ctr_recover(c1, c2, b"hello") == b"world"
    assert aes.ctr_recover(c1, c2, b"world") == b"hello"
    assert aes.ctr_keystream(c1, b"hello") == aes.ctr_encrypt(b"\x00" * 5, key, nonce)

    ct = aes.ctr_encrypt(b"role=guest", key, nonce)
    forged = aes.ctr_forge(ct, b"role=guest", b"role=admin")
    assert aes.ctr_decrypt(forged, key, nonce) == b"role=admin"

    with pytest.raises(ValueError):
        aes.ctr_nonce_reuse(c1, c2[:-1])
    with pytest.raises(ValueError):
        aes.ctr_recover(c1, c2, b"hi")
    with pytest.raises(ValueError):
        aes.ctr_forge(ct, b"role=guest", b"admin")


def test_rc4_known_vector_and_roundtrip():
    assert aes.rc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"
    assert aes.rc4(b"Key", aes.rc4(b"Key", b"attack at dawn")) == b"attack at dawn"
    assert len(aes.rc4_keystream(b"Key", 16)) == 16
    with pytest.raises(ValueError):
        aes.rc4(b"", b"data")
    with pytest.raises(ValueError):
        aes.rc4_keystream(b"Key", -1)


def test_gcm_nonce_reuse():
    key, nonce = b"g" * 16, b"n" * 12
    _, c1, _ = aes.gcm_encrypt(b"hello", key, nonce)
    _, c2, _ = aes.gcm_encrypt(b"world", key, nonce)
    assert aes.gcm_nonce_reuse(c1, c2) == bytes(
        a ^ b for a, b in zip(b"hello", b"world", strict=True)
    )
    assert aes.gcm_nonce_reuse(c1, c2, known_plaintext=b"hello") == b"world"
    with pytest.raises(ValueError):
        aes.gcm_nonce_reuse(c1, c2, known_plaintext=b"hi")


def test_poly1305_rfc_8439_vector():
    key = bytes.fromhex(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
    )
    tag = aes.poly1305(key, b"Cryptographic Forum Research Group")
    assert tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9"
    assert aes.poly1305(key, b"") == (
        int.from_bytes(key[16:], "little") % 2**128
    ).to_bytes(16, "little")
    with pytest.raises(ValueError):
        aes.poly1305(b"short", b"message")


def test_chacha20_poly1305_roundtrip_and_nonce_reuse():
    key, nonce = b"k" * 32, b"n" * 12
    message = b"attack at dawn"
    ciphertext, tag = aes.chacha20_poly1305_encrypt(message, key, nonce, aad=b"hdr")
    assert ciphertext != message
    assert (
        aes.chacha20_poly1305_decrypt(ciphertext, tag, key, nonce, aad=b"hdr")
        == message
    )
    with pytest.raises(ValueError):
        aes.chacha20_poly1305_decrypt(ciphertext, tag, key, nonce, aad=b"other")

    other, _ = aes.chacha20_poly1305_encrypt(b"defend at dusk", key, nonce)
    combined = aes.chacha20_poly1305_nonce_reuse(ciphertext, other)
    assert combined == xor_bytes(message, b"defend at dusk")
    assert (
        aes.chacha20_poly1305_nonce_reuse(ciphertext, other, known_plaintext=message)
        == b"defend at dusk"
    )
    with pytest.raises(ValueError):
        aes.chacha20_poly1305_nonce_reuse(ciphertext, b"short")


def test_chacha20_poly1305_mac_data_and_tag_forgery():
    key = bytes(range(32))
    aad = b"header"
    ciphertext = b"tampered payload"

    assert aes.poly1305_verify(key, b"grapes", aes.poly1305(key, b"grapes"))
    assert not aes.poly1305_verify(key, b"grapes", b"\x00" * 16)
    assert not aes.poly1305_verify(key, b"grapes", b"short")

    data = aes.chacha20_poly1305_mac_data(aad, ciphertext)
    assert data[:16] == aad + b"\x00" * 10
    assert data[16:32] == ciphertext[:16]
    assert data.endswith(
        len(aad).to_bytes(8, "little") + len(ciphertext).to_bytes(8, "little")
    )

    forged = aes.chacha20_poly1305_forge_tag(ciphertext, key, aad=aad)
    assert forged == aes.poly1305(key, data)
    assert aes.poly1305_verify(key, data, forged)

    with pytest.raises(ValueError):
        aes.chacha20_poly1305_forge_tag(ciphertext, b"short")


def test_many_time_pad_crib_drag():
    pad = bytes((7 * i + 3) % 251 for i in range(40))
    messages = [
        b"the secret meeting is at noon today",
        b"our agent waits near the old bridge",
        b"bring the package to the north gate",
    ]
    ciphertexts = [xor_bytes(message, pad) for message in messages]
    results = aes.many_time_pad_crib_drag(ciphertexts, b"secret meeting", top=3)
    offset, fragments = results[0]
    assert offset == 4
    assert fragments == (b"secret meeting", b"agent waits ne", b"g the package ")
    assert all(fragments[0] == b"secret meeting" for _, fragments in results)
    with pytest.raises(ValueError, match="at least two"):
        aes.many_time_pad_crib_drag([ciphertexts[0]], b"secret")
    with pytest.raises(ValueError, match="empty"):
        aes.many_time_pad_crib_drag(ciphertexts, b"")
    with pytest.raises(ValueError, match="out of range"):
        aes.many_time_pad_crib_drag(ciphertexts, b"secret", reference=9)


def test_cbc_mac_and_length_extension():
    key = b"0" * 16
    prefix, block = b"user=guest______", b"user=admin______"
    mac = aes.cbc_mac(key, prefix)
    assert mac == aes.cbc_mac(key, prefix)
    extension = aes.cbc_mac_length_extension(mac, block)
    forged = prefix + extension
    assert aes.cbc_mac(key, forged) == aes.cbc_mac(key, block)
    with pytest.raises(ValueError):
        aes.cbc_mac(key, b"not a block")
    with pytest.raises(ValueError):
        aes.cbc_mac_length_extension(b"short", block)


def test_gcm_forbidden_attack(monkeypatch):
    monkeypatch.setitem(sys.modules, "galois", None)
    with pytest.raises(MissingDependencyError, match=r"fermentanyl\[gcm\]"):
        aes.gcm_recover_hash_key([(b"", b"", b"\x00" * 16)] * 2)
    monkeypatch.undo()

    pytest.importorskip("galois")
    key, nonce = b"0123456789abcdef", b"123456789012"
    records = []
    for plaintext, aad in ((b"A" * 16, b"hdr"), (b"B" * 32, b"hdr")):
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        records.append((aad, ciphertext, tag))

    hash_key = aes.gcm_recover_hash_key(records)
    expected = int.from_bytes(AES.new(key, AES.MODE_ECB).encrypt(b"\x00" * 16), "big")
    assert hash_key == expected

    forged_ciphertext = b"Z" * 32
    forged_tag = aes.gcm_forge_tag(records, forged_ciphertext, aad=b"new")
    verifier = AES.new(key, AES.MODE_GCM, nonce=nonce)
    verifier.update(b"new")
    assert len(verifier.decrypt_and_verify(forged_ciphertext, forged_tag)) == 32

    with pytest.raises(AttackNotApplicable, match="at least two"):
        aes.gcm_recover_hash_key(records[:1])
    with pytest.raises(ValueError, match="16 bytes"):
        aes.gcm_recover_hash_key([(b"", b"", b"short"), records[0]])
