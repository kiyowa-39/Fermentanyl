import pytest

from fermentanyl import classical as cl


def test_caesar_roundtrip_and_bruteforce():
    plain = "Attack at dawn, the grapes are fermenting in the cellar!"
    ct = cl.caesar_encrypt(plain, 17)
    assert cl.caesar_decrypt(ct, 17) == plain
    best_shift, best_plain, _ = cl.caesar_bruteforce(ct)[0]
    assert best_shift == 17
    assert best_plain == plain
    with pytest.raises(ValueError):
        cl.caesar_bruteforce("")


def test_vigenere_roundtrip_and_break():
    plain = (
        "The quick brown fox jumps over the lazy dog while the grapes are "
        "fermenting slowly in the cellar and the harvest moon rises."
    )
    ct = cl.vigenere_encrypt(plain, "WINE")
    assert cl.vigenere_decrypt(ct, "WINE") == plain
    best_key, best_plain, _ = cl.vigenere_break(ct)[0]
    assert best_key == "wine"
    assert best_plain == plain

    with pytest.raises(ValueError):
        cl.vigenere_encrypt("hello", "1234")
    with pytest.raises(ValueError):
        cl.vigenere_break("ab")


def test_substitution_roundtrip_and_break():
    plain = (
        "the quick brown fox jumps over the lazy dog and then runs into the "
        "old house where the people are waiting with all their things before "
        "the night comes down over the quiet town and the first light of the "
        "new day appears in the sky above the trees and the water"
    )
    key = "qwertyuiopasdfghjklzxcvbnm"
    ct = cl.substitution_encrypt(plain, key)
    assert cl.substitution_decrypt(ct, key) == plain
    _, recovered, _ = cl.substitution_break(ct)
    assert recovered == plain

    with pytest.raises(ValueError):
        cl.substitution_encrypt("hello", "badkey")
    with pytest.raises(ValueError):
        cl.substitution_break("12345!")


def test_encodings_and_auto_decode():
    payload = b"flag{fermenting_grapes}"
    assert cl.b64_decode(cl.b64_encode(payload)) == payload
    assert cl.b64_decode(cl.b64_encode(payload).rstrip("=")) == payload
    assert cl.b32_decode(cl.b32_encode(payload).rstrip("=").lower()) == payload
    assert cl.auto_decode(cl.b32_encode(payload).lower())[0] == payload
    assert cl.b16_decode(cl.b16_encode(payload)) == payload
    assert cl.url_decode(cl.url_encode("a b+c=d")) == "a b+c=d"

    layered = cl.url_encode(cl.b64_encode(cl.b32_encode(cl.b16_encode(payload))))
    decoded, steps = cl.auto_decode(layered)
    assert decoded == payload
    assert steps == ["url", "base64", "base32", "hex"]

    # Plain English should not be corrupted by auto_decode.
    plain_bytes, plain_steps = cl.auto_decode("hello world")
    assert plain_bytes == b"hello world"
    assert plain_steps == []


def test_affine_and_atbash():
    assert cl.affine_encrypt("hello", 5, 8) == "rclla"
    assert cl.affine_decrypt("rclla", 5, 8) == "hello"
    assert cl.atbash(cl.atbash("Hello, World!")) == "Hello, World!"
    assert cl.atbash("abc xyz") == "zyx cba"
    best_a, best_b, best_plain, _ = cl.affine_bruteforce(
        cl.affine_encrypt("the quick brown fox jumps over the lazy dog", 5, 8)
    )[0]
    assert (best_a, best_b, best_plain) == (
        5,
        8,
        "the quick brown fox jumps over the lazy dog",
    )
    with pytest.raises(ValueError):
        cl.affine_encrypt("hello", 2, 1)


def test_rail_fence():
    plaintext = "WEAREDISCOVEREDFLEEATONCE"
    ciphertext = cl.rail_fence_encrypt(plaintext, 3)
    assert ciphertext == "WECRLTEERDSOEEFEAOCAIVDEN"
    assert cl.rail_fence_decrypt(ciphertext, 3) == plaintext
    rails, recovered, _ = cl.rail_fence_bruteforce(ciphertext)[0]
    assert (rails, recovered) == (3, plaintext)
    with pytest.raises(ValueError):
        cl.rail_fence_encrypt("hello", 1)


def test_playfair():
    ciphertext = cl.playfair_encrypt("HELLO", "MONARCHY")
    assert ciphertext == "CFSUPM"
    # Padding and repeated-letter fillers are intentionally retained.
    assert cl.playfair_decrypt(ciphertext, "MONARCHY") == "HELXLO"
    with pytest.raises(ValueError):
        cl.playfair_decrypt("ABC", "MONARCHY")


def test_bacon():
    encoded = cl.bacon_encode("HI", variant="01")
    assert encoded == "0011101000"
    assert cl.bacon_decode(encoded, variant="01") == "HI"
    assert cl.bacon_decode(cl.bacon_encode("HELLO"), variant="ab") == "HELLO"
    with pytest.raises(ValueError):
        cl.bacon_encode("hello", variant="xy")
