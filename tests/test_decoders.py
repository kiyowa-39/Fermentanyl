import base64
import binascii
import bz2
import gzip
import zlib

import pytest

from fermentanyl import decoders as dec


def test_base58_roundtrip_and_known_vector():
    assert dec.base58_encode(b"hello") == "Cn8eVZg"
    assert dec.base58_decode("Cn8eVZg") == b"hello"
    for payload in (b"", b"\x00", b"\x00\x00hi", b"flag{base58}", bytes(range(64))):
        assert dec.base58_decode(dec.base58_encode(payload)) == payload
    with pytest.raises(ValueError):
        dec.base58_decode("0OIl")


def test_base32_and_url_helpers():
    payload = b"flag{base32}"
    encoded = dec.base32_encode(payload)
    assert encoded == base64.b32encode(payload).decode("ascii")
    assert dec.base32_decode(encoded) == payload
    assert dec.base32_decode(encoded.rstrip("=").lower()) == payload
    assert dec.base32_decode("") == b""
    with pytest.raises(ValueError):
        dec.base32_decode("!!!!")

    assert dec.url_encode("flag{url}") == "flag%7Burl%7D"
    assert dec.url_decode("flag%7Burl%7D") == "flag{url}"
    assert dec.url_encode(b"\xff") == "%FF"
    assert dec.url_decode(b"a+b%20c") == "a+b c"


def test_base62_roundtrip_and_custom_alphabet():
    for payload in (b"", b"\x00", b"\x00\x00hi", b"flag{base62}", bytes(range(64))):
        assert dec.base62_decode(dec.base62_encode(payload)) == payload
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    encoded = dec.base62_encode(b"ferment", alphabet=alphabet)
    assert dec.base62_decode(encoded, alphabet=alphabet) == b"ferment"
    with pytest.raises(ValueError):
        dec.base62_encode(b"x", alphabet="short")
    with pytest.raises(ValueError):
        dec.base62_decode("!")


def test_base85_and_base91_roundtrip():
    payloads = (b"", b"a", b"flag{base85}", bytes(range(256)))
    for payload in payloads:
        assert dec.base85_decode(dec.base85_encode(payload)) == payload
        assert dec.base91_decode(dec.base91_encode(payload)) == payload
    with pytest.raises(ValueError):
        dec.base85_decode("bad base85\\")
    with pytest.raises(ValueError):
        dec.base91_decode("bad base91\u20ac")


def test_rot47_and_morse():
    assert dec.rot47("Hello, World!") == "w6==@[ (@C=5P"
    assert dec.rot47(dec.rot47("flag{rot47}")) == "flag{rot47}"
    assert dec.morse_encode("FLAG CTF") == "..-. .-.. .- --. / -.-. - ..-."
    assert dec.morse_decode("..-. .-.. .- --. / -.-. - ..-.") == "FLAG CTF"
    assert dec.morse_decode(dec.morse_encode("SOS 123")) == "SOS 123"
    with pytest.raises(ValueError):
        dec.morse_decode("...---...")
    with pytest.raises(ValueError):
        dec.morse_encode("flag~")


def test_binary_and_octal():
    payload = b"flag{binary}"
    assert dec.binary_decode(dec.binary_encode(payload)) == payload
    assert dec.binary_decode("1000110 1001100 1000001 1000111") == b"FLAG"
    assert dec.binary_decode("1000110") == b"\x46"
    assert dec.octal_decode(dec.octal_encode(payload)) == payload
    assert dec.octal_decode("146154141147") == b"flag"
    with pytest.raises(ValueError):
        dec.binary_decode("0102")
    with pytest.raises(ValueError):
        dec.octal_decode("999")


def test_html_compression_and_uuencode():
    assert dec.html_decode("flag&#123;html&#125; &amp; more") == "flag{html} & more"
    payload = b"flag{compressed}"
    for compressed in (
        gzip.compress(payload),
        bz2.compress(payload),
        zlib.compress(payload),
    ):
        assert dec.decompress(compressed) == payload
    with pytest.raises(ValueError):
        dec.decompress(b"not compressed")

    encoded = binascii.b2a_uu(b"flag{uu}").decode("ascii")
    text = f"begin 644 data\n{encoded}`\nend\n"
    assert dec.uu_decode(text) == b"flag{uu}"
    with pytest.raises(ValueError):
        dec.uu_decode("begin 644 data\n!!!!\nend\n")


def test_entropy_quadgrams_and_text_score():
    assert dec.shannon_entropy(b"") == 0.0
    assert dec.shannon_entropy(b"aaaa") == 0.0
    assert dec.shannon_entropy(bytes(range(256))) > 7.9
    assert dec.quadgram_score("the quick brown fox") > dec.quadgram_score("qxzjvbk")
    assert dec.text_score(b"the quick brown fox") > dec.text_score(b"\x00\xff\x01")
    assert dec.text_score(b"flag{ranked}") > dec.text_score(b"ordinary text")


def test_decode_candidates_ranks_and_rejects():
    candidates = dec.decode_candidates("ZmxhZ3t4fQ==")
    assert candidates[0].kind == "base64"
    assert candidates[0].value == b"flag{x}"
    assert dec.decode_candidates("plain English text") == []
    assert dec.decode_candidates(b"") == []
    compressed = dec.decode_candidates(gzip.compress(b"flag{gzip}"))
    assert compressed[0].kind == "compression"
    assert compressed[0].value == b"flag{gzip}"


def test_auto_decode_extended_layers():
    payload = b"flag{layers}"
    chains = [
        (dec.base58_encode(dec.base91_encode(payload)), payload, ["base58", "base91"]),
        (dec.base85_encode(dec.base62_encode(payload)), payload, ["base85", "base62"]),
        (dec.rot47(payload.decode()), payload, ["rot47"]),
        (dec.binary_encode(payload), payload, ["binary"]),
        (dec.octal_encode(payload), payload, ["octal"]),
        (dec.morse_encode("FLAG"), b"FLAG", ["morse"]),
        ("flag%7Burl%7D", b"flag{url}", ["url"]),
        ("flag&#123;html&#125;", b"flag{html}", ["html"]),
    ]
    for encoded, expected, steps in chains:
        decoded, found = dec.auto_decode(encoded)
        assert decoded == expected
        assert found == steps

    compressed_chain = base64.b64encode(gzip.compress(payload)).decode()
    assert dec.auto_decode(compressed_chain) == (payload, ["base64", "compression"])
