"""Pure-Python fallback for the optional ``fermentanyl._native`` extension.

The public entry point is :func:`seed_search`; the C++ implementation in
``src/fermentanyl/native/seed_search.cpp`` mirrors it exactly and releases the
GIL while it searches.  Keeping the reference implementation here makes the
native path optional and gives the parity tests a second opinion.
"""

from __future__ import annotations

from collections.abc import Sequence

__all__ = ["seed_search"]

_MASK32 = 0xFFFFFFFF
_MASK48 = (1 << 48) - 1
_JAVA_MULTIPLIER = 0x5DEECE66D
_JAVA_INCREMENT = 0xB
_MT_N = 624
_MT_M = 397
_MT_MATRIX_A = 0x9908B0DF


def _temper(value: int) -> int:
    value &= _MASK32
    value ^= value >> 11
    value ^= (value << 7) & 0x9D2C5680
    value ^= (value << 15) & 0xEFC60000
    value ^= value >> 18
    return value & _MASK32


def _init_genrand(seed: int) -> list[int]:
    state = [0] * _MT_N
    state[0] = seed & _MASK32
    for index in range(1, _MT_N):
        previous = state[index - 1]
        state[index] = (1812433253 * (previous ^ (previous >> 30)) + index) & _MASK32
    return state


def _twist(state: list[int]) -> None:
    for index in range(_MT_N):
        mixed = (state[index] & 0x80000000) | (state[(index + 1) % _MT_N] & 0x7FFFFFFF)
        state[index] = (
            state[(index + _MT_M) % _MT_N]
            ^ (mixed >> 1)
            ^ (_MT_MATRIX_A if mixed & 1 else 0)
        )


def _java_matches(seed: int, observed: Sequence[int]) -> bool:
    state = (seed ^ _JAVA_MULTIPLIER) & _MASK48
    for value in observed:
        state = (state * _JAVA_MULTIPLIER + _JAVA_INCREMENT) & _MASK48
        if (state >> 16) != (value & _MASK32):
            return False
    return True


def _php_matches(seed: int, observed: Sequence[int]) -> bool:
    state = _init_genrand(seed)
    _twist(state)
    index = 0
    for value in observed:
        if index >= _MT_N:
            _twist(state)
            index = 0
        if (_temper(state[index]) >> 1) != (value & _MASK32):
            return False
        index += 1
    return True


def _mt19937_matches(seed: int, observed: Sequence[int]) -> bool:
    state = _init_genrand(seed)
    index = _MT_N
    for value in observed:
        if index >= _MT_N:
            _twist(state)
            index = 0
        if _temper(state[index]) != (value & _MASK32):
            return False
        index += 1
    return True


_GENERATORS = {
    "java": _java_matches,
    "php_mt_rand": _php_matches,
    "mt19937": _mt19937_matches,
}


def seed_search(
    generator: str,
    observed: Sequence[int],
    *,
    max_seed: int,
) -> int | None:
    """Search seeds for a generator, returning the first match or ``None``.

    This reference implementation supports ``"java"``, ``"php_mt_rand"`` and a
    raw ``"mt19937"`` initialised with ``init_genrand``.  The native extension
    implements the same three generators.

    Args:
        generator: Generator family name.
        observed: Consecutive outputs to match.
        max_seed: Exclusive upper bound for the seed search.

    Raises:
        ValueError: if the generator is unknown, ``observed`` is empty, or
            ``max_seed`` is not positive.
    """
    if generator not in _GENERATORS:
        known = ", ".join(sorted(_GENERATORS))
        raise ValueError(f"unknown generator {generator!r}; known: {known}")
    values = [int(value) for value in observed]
    if not values:
        raise ValueError("at least one observed output is required")
    if max_seed <= 0:
        raise ValueError("max_seed must be positive")
    matches = _GENERATORS[generator]
    for seed in range(max_seed):
        if matches(seed, values):
            return seed
    return None
