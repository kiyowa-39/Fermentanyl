import pytest

from fermentanyl import dh
from fermentanyl.errors import OracleError


def test_shared_secret_matches_both_sides():
    p, g, a, b = 23, 5, 6, 15
    A, B = pow(g, a, p), pow(g, b, p)
    assert (
        dh.dh_shared_secret(a, B, p) == dh.dh_shared_secret(b, A, p) == pow(g, a * b, p)
    )
    with pytest.raises(ValueError):
        dh.dh_shared_secret(a, 0, p)
    with pytest.raises(ValueError):
        dh.dh_shared_secret(a, B, 1)


def test_elgamal_roundtrip_and_fixed_nonce():
    p, g, x = 23, 5, 6
    y = pow(g, x, p)
    c1, c2 = dh.elgamal_encrypt(7, y, p, g, k=3)
    assert (c1, c2) == (pow(g, 3, p), 7 * pow(y, 3, p) % p)
    assert dh.elgamal_decrypt(c1, c2, x, p) == 7

    with pytest.raises(ValueError):
        dh.elgamal_encrypt(p, y, p, g)
    with pytest.raises(ValueError):
        dh.elgamal_encrypt(7, y, p, g, k=0)


def test_small_subgroup_attack_recovers_exponent():
    p, d = 23, 5
    result, modulus = dh.dh_small_subgroup_attack(
        lambda element: pow(element, d, p), [(22, 2), (2, 11)], p
    )
    assert result == d
    assert modulus == 22

    with pytest.raises(ValueError):
        dh.dh_small_subgroup_attack(lambda element: element, [], p)
    with pytest.raises(OracleError):
        dh.dh_small_subgroup_attack(lambda element: "nope", [(2, 11)], p)
    with pytest.raises(OracleError):
        dh.dh_small_subgroup_attack(lambda element: 1 / 0, [(2, 11)], p)
