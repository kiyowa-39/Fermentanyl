import base64
import json

from Crypto.PublicKey import RSA as CryptoRSA

from fermentanyl import rsa
from fermentanyl.extract import (
    extract,
    extract_file,
    extract_key,
    extract_rsa,
    parse_values,
)


def test_parse_values_accepts_decimal_hex_and_aliases():
    text = "N = 0x0ca1\ne: 65537\nct = 2790\nnoise = 5\nciphertext=7"
    assert parse_values(text) == {"n": 3233, "e": 65537, "c": 7}


def test_parse_values_keeps_last_duplicate_and_ignores_noise():
    assert parse_values("n=1 n=2 nope=3") == {"n": 2}
    assert parse_values("nothing numeric") == {}


def test_extract_rsa_from_json_and_base64_json():
    direct = json.dumps({"n": "3233", "e": 17, "c": "0xae6", "note": "x"})
    assert extract_rsa(direct) == {"n": 3233, "e": 17, "c": 2790}

    wrapped = base64.b64encode(direct.encode()).decode()
    assert extract_rsa(wrapped) == {"n": 3233, "e": 17, "c": 2790}


def test_extract_rsa_text_overrides_json_values():
    payload = json.dumps({"n": 1, "e": 3, "note": "n = 3233"})
    assert extract_rsa(payload) == {"n": 3233, "e": 3}


def test_extract_rsa_reads_pem_and_der_keys():
    public, private = rsa.generate_keypair(512)
    public_values = extract_rsa(public.to_pem())
    assert public_values["n"] == public.n
    assert public_values["e"] == public.e

    private_values = extract_rsa(private.to_pem())
    assert private_values["n"] == private.n
    assert private_values["d"] == private.d
    assert private_values.get("p") in {None, private.p}

    der = CryptoRSA.construct((public.n, public.e)).export_key(format="DER")
    assert extract_rsa(der)["e"] == public.e


def test_extract_key_parses_pem_and_der():
    public, private = rsa.generate_keypair(512)
    assert extract_key(private.to_pem()) == private
    assert extract_key(public.to_pem()) == public

    der = CryptoRSA.construct((public.n, public.e)).export_key(format="DER")
    assert extract_key(der) == public
    assert extract_key(b"not a key") is None


def test_extract_reports_each_kind():
    public, private = rsa.generate_keypair(512)
    assert extract(private.to_pem())["kind"] == "rsa_private_key"
    assert extract(public.to_pem())["kind"] == "rsa_public_key"

    json_result = extract(json.dumps({"n": "3233", "e": 17}))
    assert json_result["kind"] == "json"
    assert json_result["value"] == {"n": 3233, "e": 17}

    wrapped = base64.b64encode(b'{"n": "3233"}').decode()
    assert extract(wrapped)["details"]["source"] == "base64_json"

    text_result = extract("n=3233 e=17")
    assert text_result["kind"] == "values"
    assert text_result["value"] == {"n": 3233, "e": 17}

    raw_result = extract(b"\x00\xff")
    assert raw_result["kind"] == "raw"
    assert raw_result["value"] == b"\x00\xff"


def test_extract_file_reads_a_challenge_file(tmp_path):
    target = tmp_path / "output.txt"
    target.write_text("p = 61\nq = 53\ne = 17\nn = 3233")
    result = extract_file(target)
    assert result["kind"] == "values"
    assert result["details"]["path"] == str(target)
    assert result["value"]["p"] == 61
