import pytest

from fermentanyl import utils


def test_to_bytes_accepts_common_types():
    assert utils.to_bytes("abc") == b"abc"
    assert utils.to_bytes(b"abc") == b"abc"
    assert utils.to_bytes(bytearray(b"abc")) == b"abc"
    assert utils.to_bytes(memoryview(b"abc")) == b"abc"
    assert utils.to_bytes([65, 66]) == b"AB"
    assert utils.to_bytes(None) == b""
    assert utils.to_bytes(0x1234) == b"\x12\x34"
    assert utils.to_bytes(5, length=4) == b"\x00\x00\x00\x05"


def test_to_bytes_hex_override():
    assert utils.to_bytes("ff", encoding="hex") == b"\xff"
    assert utils.to_bytes("0xde:ad be ef", encoding="base16") == b"\xde\xad\xbe\xef"
    assert utils.to_bytes("f", encoding="hex") == b"\x0f"


def test_to_bytes_negative_int_rejected():
    with pytest.raises(ValueError):
        utils.to_bytes(-1)


def test_to_int_roundtrip():
    assert utils.to_int(b"\x01\x00") == 256
    assert utils.to_int(256) == 256
    assert utils.to_int("0xff", encoding="hex") == 255
    assert utils.to_int("abc") == int.from_bytes(b"abc", "big")


def test_to_hex():
    assert utils.to_hex(b"\x00\xff") == "00ff"
    assert utils.to_hex(255) == "ff"
    assert utils.to_hex("ff", encoding="hex") == "ff"


def test_from_hex_tolerates_separators():
    assert utils.from_hex("0xde:ad be ef") == b"\xde\xad\xbe\xef"
    assert utils.from_hex("abc") == b"\x0a\xbc"
    with pytest.raises(ValueError):
        utils.from_hex("zz")


def test_xor_helpers():
    assert utils.xor_bytes(b"ABC", b"\x01") == b"@CB"
    assert utils.repeating_key_xor(b"abcabc", b"abc") == b"\x00\x00\x00\x00\x00\x00"
    assert utils.single_byte_xor(b"ABC", 1) == b"@CB"
    with pytest.raises(ValueError):
        utils.xor_bytes(b"a", b"")
    with pytest.raises(ValueError):
        utils.single_byte_xor(b"a", 256)


def test_hamming_distance():
    assert utils.hamming_distance(b"this is a test", b"wokka wokka!!!") == 37
    with pytest.raises(ValueError):
        utils.hamming_distance(b"a", b"ab")


def test_english_score_ranks_text():
    assert utils.english_score(
        b"the quick brown fox jumps over the lazy dog"
    ) > utils.english_score(b"\x00\x01\x02\x03")


def test_single_byte_xor_bruteforce_finds_key():
    plaintext = b"The quick brown fox jumps over the lazy dog and keeps running"
    candidates = utils.single_byte_xor_bruteforce(utils.single_byte_xor(plaintext, 42))
    assert candidates[0][0] == 42
    assert candidates[0][1] == plaintext
    assert utils.xor_bruteforce is utils.single_byte_xor_bruteforce


def test_break_repeating_key_xor():
    plaintext = (
        b"Attack at dawn. The grapes are ready and the wine is fermenting slowly. "
        b"Attack at dawn. The grapes are ready and the wine is fermenting slowly."
    )
    key = b"wine"
    results = utils.break_repeating_key_xor(utils.repeating_key_xor(plaintext, key))
    assert results[0][0] == key
    assert results[0][1] == plaintext


def test_break_repeating_key_xor_explicit_size():
    plaintext = b"the quick brown fox jumps over the lazy dog"
    key = b"key"
    results = utils.break_repeating_key_xor(
        utils.repeating_key_xor(plaintext, key), key_size=3
    )
    assert results[0][0] == key


def test_chunks():
    assert utils.chunks(b"abcdefgh", 3) == [b"abc", b"def", b"gh"]
    assert utils.chunks(b"", 4) == []
    with pytest.raises(ValueError):
        utils.chunks(b"abc", 0)


def test_text_heuristics():
    assert utils.printable_ratio(b"flag{hello}") == 1.0
    assert utils.printable_ratio(b"") == 0.0
    assert utils.looks_like_text(b"flag{hello}")
    assert not utils.looks_like_text(b"\x00\x01\x02\x03")
