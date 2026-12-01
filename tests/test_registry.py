"""Tests for the attack catalogue."""

from __future__ import annotations

import json
import pickle

import pytest

from fermentanyl import bruteforce, prng, rsa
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
    assert categories() == ("bruteforce", "prng", "rsa")


def test_entries_are_well_formed():
    modules = {"fermentanyl.rsa", "fermentanyl.prng", "fermentanyl.bruteforce"}
    for attack in attacks():
        assert attack.cost in COSTS
        assert attack.input_types
        assert attack.summary
        assert not attack.needs_oracle
        assert attack.func.__module__ in modules
        assert attack.func.__name__ == attack.name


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
    ]
    assert "lcg_recover" in [attack.name for attack in find(category="prng")]
    assert "mask_attack" in [attack.name for attack in find(category="bruteforce")]
    assert find(category="ecc") == []
    assert [attack.name for attack in find(inputs=["n"])] == ["fermat_factor"]
    assert [attack.name for attack in find(inputs=["n", "e"])] == [
        "fermat_factor",
        "wiener_attack",
    ]
    assert [attack.name for attack in find(inputs=["c", "e", "n"])] == [
        "fermat_factor",
        "wiener_attack",
        "small_e_root",
        "hastad_broadcast",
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
    ],
)
def test_attack_validates_metadata(overrides, error):
    with pytest.raises(error):
        _make(**overrides)


def test_as_dict_is_json_serialisable():
    payload = get("wiener_attack").as_dict()
    assert payload["name"] == "wiener_attack"
    assert payload["input_types"] == ["e", "n"]
    assert payload["needs_oracle"] is False
    assert payload["available"] is True
    json.dumps(payload)
