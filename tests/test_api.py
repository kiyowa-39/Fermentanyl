import json

import pytest

from fermentanyl import api
from fermentanyl.ecc import EllipticCurve, Point
from fermentanyl.errors import FermentanylError


def test_catalogue_exposes_public_functions():
    names = {spec.name for spec in api.catalogue()}
    assert "numtheory.modinv" in names
    assert "classical.caesar_decrypt" in names
    assert "aes.cbc_encrypt" in names
    assert "ecc.ec_dlog_bsgs" in names
    assert not any(name.startswith("cli.") for name in names)
    assert not any(name.startswith("_") for name in names)


def test_catalogue_filters_by_module_and_query():
    rsa = api.catalogue(module="rsa")
    assert rsa
    assert all(spec.module == "rsa" for spec in rsa)
    assert any(spec.name == "rsa.fermat_factor" for spec in rsa)

    matches = api.catalogue(query="fermat")
    assert any(spec.name == "rsa.fermat_factor" for spec in matches)
    assert all(
        "fermat" in spec.name.lower() or "fermat" in spec.summary.lower()
        for spec in matches
    )

    with pytest.raises(FermentanylError, match="unknown module"):
        api.catalogue(module="nope")


def test_resolve_qualified_unique_and_ambiguous_names():
    assert api.resolve("numtheory.modinv").name == "numtheory.modinv"
    assert api.resolve("caesar-decrypt").name == "classical.caesar_decrypt"
    assert api.resolve("factorint").name == "numtheory.factorint"

    with pytest.raises(FermentanylError, match="ambiguous function"):
        api.resolve("auto_decode")

    with pytest.raises(FermentanylError, match="did you mean"):
        api.resolve("rsa.fermat_facto")


def test_parse_scalars_and_bytes():
    assert api.parse_value("17", int) == 17
    assert api.parse_value("0x10", int) == 16
    assert api.parse_value("3.5", float) == 3.5
    assert api.parse_value("yes", bool) is True
    assert api.parse_value("off", bool) is False
    assert api.parse_value("hello", str) == "hello"
    assert api.parse_value("hex:4142", bytes) == b"AB"
    assert api.parse_value("str:hex:41", str) == "hex:41"
    assert api.parse_value("b64:QUI=", bytes) == b"AB"
    assert api.parse_value("0x10", int | bytes) == 16
    assert api.parse_value("hello", bytes | str) == "hello"
    assert api.parse_value("hex:41", bytes | str) == b"A"


def test_parse_sequences_tuples_and_mappings():
    assert api.parse_value("1,2,3", list[int]) == [1, 2, 3]
    assert api.parse_value("[1, 2]", tuple[int, int]) == (1, 2)
    assert api.parse_value("a=1,b=2", dict[str, int]) == {"a": 1, "b": 2}
    assert api.parse_value('{"a": 1}', dict[str, int]) == {"a": 1}
    assert api.parse_value("[[1, 0], [0, 1]]", list[list[int]]) == [
        [1, 0],
        [0, 1],
    ]


def test_parse_dataclasses_and_points():
    curve = api.parse_value("97,2,3", EllipticCurve)
    assert curve == EllipticCurve(p=97, a=2, b=3)

    point = api.parse_value(
        '{"x": 3, "y": 6, "curve": {"p": 97, "a": 2, "b": 3}}', Point
    )
    assert point == Point(3, 6, curve)
    assert isinstance(point.curve, EllipticCurve)

    compact = api.parse_value("3,6,97,2,3", Point)
    assert compact == point


def test_parse_value_reads_files(tmp_path):
    target = tmp_path / "data.bin"
    target.write_bytes(b"AB")
    assert api.parse_value(f"@{target}", bytes) == b"AB"
    assert api.parse_value(f"@{target}", str) == "AB"


def test_invoke_simple_functions():
    assert api.invoke("numtheory.modinv", ["17", "3120"]) == 2753
    assert api.invoke("classical.caesar_decrypt", ["KHOOR", "3"]) == "HELLO"
    assert api.invoke("rsa.small_e_root", ["27", "3"]) == 3
    assert (
        api.call("classical.caesar_encrypt", options={"text": "HELLO", "shift": 3})
        == "KHOOR"
    )


def test_invoke_aes_round_trip():
    key = "00" * 16
    ciphertext = api.call("aes.cbc_encrypt", options={"plaintext": "hello", "key": key})
    plaintext = api.call(
        "aes.cbc_decrypt",
        options={"ciphertext": f"hex:{ciphertext.hex()}", "key": key},
    )
    assert plaintext == b"hello"


def test_invoke_ecc_with_points():
    result = api.call(
        "ecc.ec_dlog_bsgs",
        options={
            "P": "3,6,97,2,3",
            "Q": "80,87,97,2,3",
            "order": "5",
        },
    )
    assert result == 3


def test_invoke_rejects_required_callbacks():
    with pytest.raises(FermentanylError, match="callable"):
        api.call("aes.cbc_padding_oracle")


def test_invoke_allows_optional_callbacks():
    padded = api.call("rsa.pkcs1_v15_pad", options={"message": "hi", "length": 16})
    assert padded.startswith(b"\x00\x02")
    assert padded.endswith(b"hi")


def test_invoke_missing_and_unknown_parameters():
    with pytest.raises(FermentanylError, match="missing required parameter"):
        api.call("numtheory.modinv", ["17"])
    with pytest.raises(FermentanylError, match="unknown parameter"):
        api.call("numtheory.modinv", options={"nope": "1"})


def test_to_jsonable_and_format_result():
    curve = EllipticCurve(p=97, a=2, b=3)
    point = Point(3, 6, curve)
    assert api.to_jsonable(b"AB") == "4142"
    assert api.to_jsonable(point) == {
        "x": 3,
        "y": 6,
        "curve": {"p": 97, "a": 2, "b": 3},
    }
    assert api.format_result(b"AB") == "AB"
    assert json.loads(api.format_result({"a": 1})) == {"a": 1}
