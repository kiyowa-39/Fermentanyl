import pytest

from fermentanyl import classical as cl
from fermentanyl.errors import AttackNotApplicable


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


def test_polybius():
    assert cl.polybius_square()[0] == ["A", "B", "C", "D", "E"]
    assert cl.polybius_encode("HELLO") == "2315313134"
    assert cl.polybius_decode("2315313134") == "HELLO"
    assert cl.polybius_encode("HI", separator=" ") == "23 24"
    assert cl.polybius_decode("23 24", separator=" ") == "HI"
    encoded = cl.polybius_encode("JIG", key="WINE")
    assert cl.polybius_decode(encoded, key="WINE") == "IIG"
    assert cl.polybius_decode(cl.polybius_encode("TEST123", size=6), size=6) == (
        "TEST123"
    )
    with pytest.raises(ValueError, match="even"):
        cl.polybius_decode("231")
    with pytest.raises(ValueError, match="5 or 6"):
        cl.polybius_square(size=7)


def test_hill_known_vector_and_key_recovery():
    key = [[3, 3], [2, 5]]
    assert cl.hill_encrypt("HELP", key) == "HIAT"
    assert cl.hill_decrypt("HIAT", key) == "HELP"
    assert cl.hill_decrypt(cl.hill_encrypt("attack at dawn", key), key) == (
        "ATTACKATDAWN"
    )
    assert cl.hill_recover_key("HELP", "HIAT", 2) == key
    assert cl.hill_encrypt("HELP", [3, 3, 2, 5]) == "HIAT"

    with pytest.raises(ValueError, match="coprime"):
        cl.hill_encrypt("HELP", [[2, 0], [0, 2]])
    with pytest.raises(ValueError, match="multiple"):
        cl.hill_decrypt("HIA", key)
    with pytest.raises(AttackNotApplicable):
        cl.hill_recover_key("AAAA", "BBBB", 2)


def test_autokey_known_vector_and_roundtrip():
    assert cl.autokey_encrypt("ATTACKATDAWN", "QUEENLY") == "QNXEPVYTWTWP"
    assert cl.autokey_decrypt("QNXEPVYTWTWP", "QUEENLY") == "ATTACKATDAWN"
    message = "Attack at dawn, the grapes are fermenting!"
    ciphertext = cl.autokey_encrypt(message, "WINE")
    assert cl.autokey_decrypt(ciphertext, "WINE") == message
    with pytest.raises(ValueError):
        cl.autokey_encrypt("hello", "123")


def test_beaufort_roundtrip_and_break():
    ciphertext = cl.beaufort_encrypt("FORTIFICATION", "FORT")
    assert cl.beaufort_decrypt(ciphertext, "FORT") == "FORTIFICATION"
    assert cl.beaufort_encrypt(ciphertext, "FORT") == "FORTIFICATION"

    message = (
        "The quick brown fox jumps over the lazy dog while the grapes are "
        "fermenting slowly in the cellar and the harvest moon rises."
    )
    encrypted = cl.beaufort_encrypt(message, "WINE")
    key, plaintext, _ = cl.beaufort_break(encrypted)[0]
    assert key == "wine"
    assert plaintext == message

    with pytest.raises(ValueError):
        cl.beaufort_break("ab")


def test_bifid_roundtrip():
    plaintext = "DEFENDTHEEASTWALL"
    ciphertext = cl.bifid_encrypt(plaintext, "WINE")
    assert ciphertext != plaintext
    assert cl.bifid_decrypt(ciphertext, "WINE") == plaintext
    assert cl.bifid_decrypt(cl.bifid_encrypt("JIG", "WINE"), "WINE") == "IIG"
    with pytest.raises(ValueError):
        cl.bifid_encrypt("123", "WINE")


def test_columnar_transposition():
    assert cl.columnar_transposition_encrypt("HELLOWORLD", "KEY") == "EORHLODLWL"
    assert cl.columnar_transposition_decrypt("EORHLODLWL", "KEY") == "HELLOWORLD"
    text = "WEAREDISCOVEREDFLEEATONCE"
    assert (
        cl.columnar_transposition_decrypt(
            cl.columnar_transposition_encrypt(text, "ZEBRAS"), "ZEBRAS"
        )
        == text
    )
    with pytest.raises(ValueError, match="key"):
        cl.columnar_transposition_encrypt("HELLO", "")


def test_adfgvx_roundtrip_and_labels():
    assert len(cl.adfgvx_square("WINE")) == 6
    assert cl.adfgvx_square()[5][5] == "9"
    plaintext = "ATTACKATDAWN123"
    ciphertext = cl.adfgvx_encrypt(plaintext, "WINE", "KEY")
    assert set(ciphertext) <= set("ADFGVX")
    assert cl.adfgvx_decrypt(ciphertext, "WINE", "KEY") == plaintext
    with pytest.raises(ValueError):
        cl.adfgvx_encrypt("...", "WINE", "KEY")
