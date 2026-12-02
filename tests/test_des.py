import pytest

from fermentanyl import des
from fermentanyl.errors import AttackNotApplicable

KNOWN_KEY = bytes.fromhex("133457799bbcdff1")
KNOWN_BLOCK = bytes.fromhex("0123456789abcdef")


def test_des_known_vector_and_ecb_roundtrip():
    ciphertext = des.des_encrypt_block(KNOWN_BLOCK, KNOWN_KEY)
    assert ciphertext.hex() == "85e813540f0ab405"
    assert des.des_decrypt_block(ciphertext, KNOWN_KEY) == KNOWN_BLOCK
    assert des.des_encrypt_block(KNOWN_BLOCK, int.from_bytes(KNOWN_KEY, "big")) == (
        ciphertext
    )

    message = b"fermenting grapes!"
    encrypted = des.des_ecb_encrypt(message, KNOWN_KEY)
    assert len(encrypted) % 8 == 0
    assert des.des_ecb_decrypt(encrypted, KNOWN_KEY) == message
    assert des.des_ecb_decrypt(encrypted, KNOWN_KEY, unpad=False).startswith(message)

    with pytest.raises(ValueError, match="8-byte"):
        des.des_encrypt_block(b"short", KNOWN_KEY)
    with pytest.raises(ValueError, match="multiple of 8"):
        des.des_ecb_encrypt(b"short", KNOWN_KEY, pad=False)
    with pytest.raises(ValueError, match="padding"):
        des.des_ecb_decrypt(b"\x00" * 8, KNOWN_KEY)


def test_des_parity_weak_and_semiweak_keys():
    assert des.des_key_parity(b"\x00" * 8) == bytes.fromhex("0101010101010101")
    assert des.des_is_weak_key(des.DES_WEAK_KEYS[0])
    assert not des.des_is_weak_key(KNOWN_KEY)
    assert des.des_is_semiweak_key(des.DES_SEMIWEAK_KEYS[0])
    assert len(des.DES_WEAK_KEYS) == 4
    assert len(des.DES_SEMIWEAK_KEYS) == 12

    weak = des.DES_WEAK_KEYS[0]
    assert des.des_decrypt_block(des.des_encrypt_block(KNOWN_BLOCK, weak), weak) == (
        KNOWN_BLOCK
    )


def test_triple_des_components_and_strength():
    two_key = b"A" * 8 + b"B" * 8
    three_key = b"12345678abcdefgh87654321"
    degenerate = b"K" * 24

    assert len(des.des3_key_components(two_key)) == 2
    assert len(des.des3_key_components(three_key)) == 3
    assert des.des3_effective_key(two_key) == b"A" * 8 + b"B" * 8 + b"A" * 8
    assert not des.des3_is_degenerate(two_key)
    assert des.des3_is_degenerate(degenerate)
    assert des.des3_effective_bits(two_key) == 112
    assert des.des3_effective_bits(three_key) == 168
    assert des.des3_effective_bits(degenerate) == 56
    adjacent = b"A" * 8 + b"A" * 8 + b"B" * 8
    assert des.des3_is_degenerate(adjacent)
    assert des.des3_effective_bits(adjacent) == 56

    block = b"12345678"
    encrypted = des.des3_encrypt_block(block, three_key)
    assert des.des3_decrypt_block(encrypted, three_key) == block
    with pytest.raises(ValueError):
        des.des3_encrypt_block(block, b"short")


def test_double_des_meet_in_the_middle():
    keys = [b"00000001", b"00000002", b"00000003", b"00000004"]
    block = b"12345678"
    ciphertext = des.des_encrypt_block(des.des_encrypt_block(block, keys[1]), keys[3])

    first, second = des.double_des_mitm(block, ciphertext, keys)
    assert des.des_encrypt_block(des.des_encrypt_block(block, first), second) == (
        ciphertext
    )

    with pytest.raises(AttackNotApplicable):
        des.double_des_mitm(block, ciphertext, [b"00000009"])
    with pytest.raises(ValueError, match="candidate"):
        des.double_des_mitm(block, ciphertext, [])
    with pytest.raises(ValueError, match="8-byte"):
        des.double_des_mitm(b"short", ciphertext, keys)


def test_triple_des_meet_in_the_middle_with_known_middle():
    keys = [b"00000001", b"00000002", b"00000003", b"00000004"]
    middle = b"middle!!"
    block = b"12345678"
    schedule = keys[1] + middle + keys[3]
    ciphertext = des.des3_encrypt_block(block, schedule)

    first, last = des.triple_des_mitm_known_middle(
        block, ciphertext, keys, middle_key=middle
    )
    assert first + middle + last == schedule
    assert des.des3_encrypt_block(block, first + middle + last) == ciphertext

    with pytest.raises(AttackNotApplicable):
        des.triple_des_mitm_known_middle(
            block, ciphertext, [b"00000009"], middle_key=middle
        )
