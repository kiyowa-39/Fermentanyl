import json

from fermentanyl import auto_solve, classical, rsa, solve, utils


def test_solve_encoding_chain():
    payload = b"flag{auto_decode}"
    encoded = classical.url_encode(classical.b64_encode(classical.b32_encode(payload)))
    result = solve(encoded)
    assert result["kind"] == "encoding"
    assert result["value"] == payload
    assert result["details"]["steps"] == ["url", "base64", "base32"]


def test_solve_hash_and_plain_text():
    digest = "5d41402abc4b2a76b9719d911017c592"
    result = solve(digest)
    assert result["kind"] == "hash"
    assert result["details"]["candidates"][0] == "MD5"

    result = solve("hello world")
    assert result["kind"] == "text"
    assert result["value"] == "hello world"


def test_solve_rsa_pem_and_json():
    public, private = rsa.generate_keypair(512)
    result = solve(public.to_pem())
    assert result["kind"] == "rsa_public_key"
    assert result["value"] == public

    result = solve(private.to_pem())
    assert result["kind"] == "rsa_private_key"
    assert result["value"] == private

    result = solve(json.dumps({"n": 3233, "e": 17, "c": 2790}))
    assert result["kind"] == "rsa_parameters"
    assert result["value"]["n"] == 3233


def test_solve_caesar_and_xor():
    plaintext = (
        "the quick brown fox jumps over the lazy dog and the grapes are fermenting"
    )
    shifted = classical.caesar_encrypt(plaintext, 11)
    result = solve(shifted)
    assert result["kind"] == "caesar"
    assert result["value"] == plaintext
    assert result["details"]["shift"] == 11

    xored = utils.single_byte_xor(plaintext.encode(), 42)
    result = solve(xored)
    assert result["kind"] == "xor"
    assert result["value"] == plaintext.encode()
    assert result["details"]["key"] == 42


def test_solve_raw_and_disable_classical():
    result = solve(b"\x00\x01\xff")
    assert result["kind"] == "raw"
    assert result["value"] == b"\x00\x01\xff"

    shifted = classical.caesar_encrypt("the quick brown fox jumps over the lazy dog", 4)
    result = solve(shifted, try_classical=False)
    assert result["kind"] == "text"
    assert auto_solve is solve
