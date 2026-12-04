"""Tests for the attack catalogue."""

from __future__ import annotations

import inspect
import json
import pickle

import pytest

from fermentanyl import (
    aes,
    bruteforce,
    classical,
    des,
    ecc,
    lattice,
    lfsr,
    mitm,
    prng,
    rsa,
    secretsharing,
)
from fermentanyl.registry import (
    COSTS,
    Attack,
    attacks,
    categories,
    find,
    get,
    select,
)


def _noop(**kwargs):  # pragma: no cover - never called
    return kwargs


def _oracle_attack(ciphertext, oracle):  # pragma: no cover - never called
    return oracle(ciphertext)


def _make(**overrides):
    defaults = {
        "name": "synthetic",
        "category": "test",
        "func": _noop,
        "summary": "a synthetic attack",
        "input_types": ("n",),
    }
    defaults.update(overrides)
    return Attack(**defaults)


def test_catalogue_contains_rsa_and_phase4_attacks():
    names = [attack.name for attack in attacks()]
    assert names[:5] == [
        "fermat_factor",
        "wiener_attack",
        "small_e_root",
        "common_modulus_attack",
        "hastad_broadcast",
    ]
    assert {"lcg_recover", "java_random_recover", "mask_attack", "jwt_crack"} <= set(
        names
    )
    assert categories() == (
        "aes",
        "bruteforce",
        "classical",
        "des",
        "ecc",
        "lattice",
        "lfsr",
        "mitm",
        "prng",
        "rsa",
        "secretsharing",
    )


def test_entries_are_well_formed():
    modules = {
        "fermentanyl.aes",
        "fermentanyl.bruteforce",
        "fermentanyl.classical",
        "fermentanyl.des",
        "fermentanyl.ecc",
        "fermentanyl.lattice",
        "fermentanyl.lfsr",
        "fermentanyl.mitm",
        "fermentanyl.prng",
        "fermentanyl.rsa",
        "fermentanyl.secretsharing",
    }
    for attack in attacks():
        assert attack.cost in COSTS
        assert attack.input_types
        assert attack.summary
        assert not attack.needs_oracle
        assert attack.func.__module__ in modules
        assert attack.func.__name__ == attack.name


def test_argument_mappings_match_real_parameters():
    for attack in attacks():
        parameters = inspect.signature(attack.func).parameters
        for field in attack.input_types:
            assert attack.parameter(field) in parameters


def test_functions_are_module_level_and_picklable():
    for attack in attacks():
        assert pickle.loads(pickle.dumps(attack.func)) is attack.func


def test_functions_are_the_real_implementations():
    assert get("fermat_factor").func is rsa.fermat_factor
    assert get("wiener_attack").func is rsa.wiener_attack
    assert get("small_e_root").func is rsa.small_e_root
    assert get("common_modulus_attack").func is rsa.common_modulus_attack
    assert get("hastad_broadcast").func is rsa.hastad_broadcast
    assert get("lcg_recover").func is prng.lcg_recover
    assert get("java_random_recover").func is prng.java_random_recover
    assert get("mask_attack").func is bruteforce.mask_attack
    assert get("jwt_crack").func is bruteforce.jwt_crack
    assert get("known_phi").func is rsa.known_phi
    assert get("pollard_rho").func is rsa.pollard_rho
    assert get("smart_attack").func is ecc.smart_attack
    assert get("coppersmith").func is lattice.coppersmith
    assert get("gcm_forge_tag").func is aes.gcm_forge_tag
    assert get("many_time_pad_crib_drag").func is aes.many_time_pad_crib_drag
    assert get("hill_recover_key").func is classical.hill_recover_key
    assert get("double_des_mitm").func is des.double_des_mitm
    assert get("berlekamp_massey").func is lfsr.berlekamp_massey
    assert get("subset_sum_mitm").func is mitm.subset_sum_mitm
    assert get("shamir_combine").func is secretsharing.shamir_combine


ATTACK_CASES = {
    "fermat_factor": ((1009 * 1013,), (1009, 1013)),
    "wiener_attack": ((pow(5, -1, (1009 - 1) * (1013 - 1)), 1009 * 1013), 5),
    "small_e_root": ((42**3, 3), 42),
    "common_modulus_attack": (
        (pow(65, 17, 3233), 17, pow(65, 13, 3233), 13, 3233),
        65,
    ),
    "hastad_broadcast": (
        ([pow(42, 3, n) for n in (3233, 3299, 3467)], 3, [3233, 3299, 3467]),
        42,
    ),
    "lcg_recover": (([7, 10, 25, 4, 27], 32), (5, 7, 32)),
    "java_random_recover": (
        (prng.java_random_values(1234 ^ 0x5DEECE66D, 3),),
        1234 ^ 0x5DEECE66D,
    ),
    "known_phi": ((3233, 3120), (53, 61)),
    "roca_detect": ((3233,), False),
    "rabin_decrypt": ((1764, 61, 53), [42, 1018, 2215, 3191]),
    "hill_recover_key": (("HELP", "HIAT", 2), [[3, 3], [2, 5]]),
    "subset_sum_mitm": (([3, 34, 4, 12, 5, 2], 9), [2, 4]),
    "shamir_combine": (
        ([(1, 49), (2, 56)], 257),
        42,
    ),
}


def test_every_registered_attack_has_a_real_test():
    assert set(ATTACK_CASES) <= {attack.name for attack in attacks()}


@pytest.mark.parametrize("name", sorted(ATTACK_CASES))
def test_registered_attack_solves_a_known_vector(name):
    args, expected = ATTACK_CASES[name]
    assert get(name).func(*args) == expected


def test_find_filters_by_category_and_inputs():
    assert [attack.name for attack in find(category="rsa")] == [
        "fermat_factor",
        "wiener_attack",
        "small_e_root",
        "common_modulus_attack",
        "hastad_broadcast",
        "known_phi",
        "known_private_crt_exponent",
        "pollard_rho",
        "ecm_factor",
        "roca_detect",
        "factor_with_known_bits",
        "rabin_decrypt",
        "paillier_decrypt",
        "small_e_signature_forgery",
    ]
    assert "lcg_recover" in [attack.name for attack in find(category="prng")]
    assert "mask_attack" in [attack.name for attack in find(category="bruteforce")]
    assert [attack.name for attack in find(category="ecc")] == [
        "smart_attack",
        "mov_attack",
    ]
    assert [attack.name for attack in find(inputs=["n"])] == [
        "fermat_factor",
        "pollard_rho",
        "ecm_factor",
        "roca_detect",
    ]
    assert [attack.name for attack in find(inputs=["n", "e"])] == [
        "fermat_factor",
        "wiener_attack",
        "pollard_rho",
        "ecm_factor",
        "roca_detect",
    ]
    assert [attack.name for attack in find(inputs=["c", "e", "n"])] == [
        "fermat_factor",
        "wiener_attack",
        "small_e_root",
        "hastad_broadcast",
        "pollard_rho",
        "ecm_factor",
        "roca_detect",
    ]
    assert "lcg_recover" in [attack.name for attack in find(inputs=["outputs"])]


def test_find_filters_by_cost():
    cheap = [attack.name for attack in find(max_cost="cheap")]
    assert "fermat_factor" in cheap
    assert "hastad_broadcast" not in cheap
    assert "mask_attack" not in cheap
    with pytest.raises(ValueError, match="max_cost"):
        find(max_cost="free")


def test_oracle_attacks_are_skipped_by_default():
    oracle = _make(name="padding_oracle", needs_oracle=True)
    catalog = [*attacks(), oracle]
    assert "padding_oracle" not in [a.name for a in select(catalog)]
    assert "padding_oracle" in [a.name for a in select(catalog, include_oracles=True)]


def test_available_only_drops_missing_dependencies():
    missing = _make(name="needs_fpylll", optional_deps=("fpylll_not_installed",))
    present = _make(name="needs_stdlib", optional_deps=("sys",))
    assert missing.missing_deps == ("fpylll_not_installed",)
    assert not missing.available
    assert present.available and present.missing_deps == ()
    kept = select([missing, present], available_only=True)
    assert [attack.name for attack in kept] == ["needs_stdlib"]


def test_get_reports_known_names():
    assert get("fermat_factor") is get("fermat_factor")
    with pytest.raises(ValueError, match="known attacks: fermat_factor"):
        get("not_an_attack")


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"name": ""}, ValueError),
        ({"category": ""}, ValueError),
        ({"cost": "free"}, ValueError),
        ({"func": 42}, TypeError),
        ({"input_types": ()}, ValueError),
        ({"input_types": "n"}, TypeError),
        ({"arguments": "n"}, TypeError),
        ({"arguments": (("x", "y"),)}, ValueError),
        ({"arguments": (("n", ""),)}, ValueError),
        ({"arguments": (("n", "x"), ("n", "y"))}, ValueError),
    ],
)
def test_attack_validates_metadata(overrides, error):
    with pytest.raises(error):
        _make(**overrides)


def test_as_dict_is_json_serialisable():
    payload = get("wiener_attack").as_dict()
    assert payload["name"] == "wiener_attack"
    assert payload["input_types"] == ["e", "n"]
    assert payload["arguments"] == {}
    assert payload["needs_oracle"] is False
    assert payload["available"] is True
    json.dumps(payload)
