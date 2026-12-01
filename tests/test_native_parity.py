"""Parity tests for the optional native seed-search extension.

The C++ kernel in ``src/fermentanyl/native/seed_search.cpp`` must return exactly
what ``fermentanyl._native_fallback`` returns for the same generator, outputs and
seed range.  CI builds the wheel from source on every OS and runs this file
against the installed extension; locally the shim takes the extension's place
and the same assertions still run.
"""

from __future__ import annotations

import pytest

from fermentanyl import _native, _native_fallback

_JAVA_MULTIPLIER = 0x5DEECE66D
_JAVA_INCREMENT = 0xB
_MASK48 = (1 << 48) - 1


def _java_values(seed: int, count: int) -> list[int]:
    state = (seed ^ _JAVA_MULTIPLIER) & _MASK48
    values = []
    for _ in range(count):
        state = (state * _JAVA_MULTIPLIER + _JAVA_INCREMENT) & _MASK48
        values.append(state >> 16)
    return values


def _mt_values(seed: int, count: int, shift: int) -> list[int]:
    state = _native_fallback._init_genrand(seed)
    _native_fallback._twist(state)
    return [_native_fallback._temper(word) >> shift for word in state[:count]]


VECTORS: dict[str, tuple[int, list[int]]] = {
    "java": (4321, _java_values(4321, 3)),
    "mt19937": (2026, _mt_values(2026, 3, 0)),
    "php_mt_rand": (777, _mt_values(777, 3, 1)),
}


def test_is_native_flag_matches_the_loaded_implementation():
    if _native.IS_NATIVE:
        assert _native.seed_search is not _native_fallback.seed_search
    else:
        assert _native.seed_search is _native_fallback.seed_search


@pytest.mark.parametrize("generator", sorted(VECTORS))
def test_native_and_fallback_find_the_same_seed(generator):
    seed, observed = VECTORS[generator]
    limit = seed + 7
    reference = _native_fallback.seed_search(generator, observed, max_seed=limit)
    assert reference == seed
    assert _native.seed_search(generator, observed, max_seed=limit) == seed


@pytest.mark.parametrize("generator", sorted(VECTORS))
def test_native_and_fallback_both_miss_the_same_seed(generator):
    seed, observed = VECTORS[generator]
    tampered = [*observed[:-1], (observed[-1] + 1) & 0xFFFFFFFF]
    limit = seed + 7
    assert _native_fallback.seed_search(generator, tampered, max_seed=limit) is None
    assert _native.seed_search(generator, tampered, max_seed=limit) is None


@pytest.mark.parametrize("generator", sorted(VECTORS))
def test_native_and_fallback_validate_arguments_identically(generator):
    _seed, observed = VECTORS[generator]
    for call in (
        lambda module: module.seed_search(generator, [], max_seed=10),
        lambda module: module.seed_search(generator, observed, max_seed=0),
        lambda module: module.seed_search("nope", observed, max_seed=10),
    ):
        with pytest.raises(ValueError):
            call(_native_fallback)
        with pytest.raises(ValueError):
            call(_native)
