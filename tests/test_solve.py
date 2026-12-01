import gzip
import json

from fermentanyl import auto_solve, classical, classify, decoders, rsa, solve, utils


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


def test_solve_visible_and_encoded_flags():
    result = solve("flag{plain}")
    assert result["kind"] == "flag"
    assert result["value"] == "flag{plain}"

    encoded = decoders.base58_encode(b"flag{base58}")
    result = solve(encoded)
    assert result["kind"] == "encoding"
    assert result["value"] == b"flag{base58}"
    assert result["details"]["steps"] == ["base58"]
    assert result["details"]["flag"] == "flag{base58}"


def test_solve_extended_layers():
    for encoded, steps in [
        (decoders.base62_encode(b"flag{base62}"), ["base62"]),
        (decoders.base85_encode(b"flag{base85}"), ["base85"]),
        (decoders.base91_encode(b"flag{base91}"), ["base91"]),
        (decoders.rot47("flag{rot47}"), ["rot47"]),
        (decoders.binary_encode(b"flag{binary}"), ["binary"]),
        (decoders.octal_encode(b"flag{octal}"), ["octal"]),
        (decoders.morse_encode("FLAG"), ["morse"]),
        (gzip.compress(b"flag{gzip}"), ["compression"]),
    ]:
        result = solve(encoded)
        assert result["kind"] == "encoding", steps
        assert result["details"]["steps"] == steps


def test_classify_common_inputs():
    assert classify("ZmxhZ3t4fQ==")["kind"] == "encoding"
    assert classify("n = 3233\ne = 17")["kind"] == "rsa"
    assert classify('{"n": 3233, "e": 17}')["kind"] == "rsa"
    assert classify("5d41402abc4b2a76b9719d911017c592")["kind"] == "hash"
    assert classify("flag{classified}")["kind"] == "flag"
    assert classify("the quick brown fox jumps over the lazy dog")["kind"] == "text"
    assert classify(b"\x00\x01\xff")["kind"] == "raw"

    shifted = classical.caesar_encrypt("the quick brown fox jumps over the lazy dog", 7)
    assert classify(shifted)["kind"] == "classical"
    assert classify("ECDSA nonce reuse on secp256k1")["kind"] == "ecc"
    assert classify("AES-GCM nonce reuse")["kind"] == "symmetric"
    assert classify("lcg seed output")["kind"] == "prng"
    assert classify("anything")["candidates"]


def test_solve_prng_and_jwt_shapes():
    import base64

    result = solve("5, 10, 25, 4, 27")
    assert result["kind"] == "prng"
    assert result["value"] == [5, 10, 25, 4, 27]

    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(b'{"a":1}').rstrip(b"=").decode()
    token = f"{header}.{payload}.c2ln"
    result = solve(token)
    assert result["kind"] == "jwt"
    assert result["details"]["alg"] == "HS256"
