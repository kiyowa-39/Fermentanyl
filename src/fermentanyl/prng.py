"""Pseudo-random generator recovery: LCG parameters and MT19937 state cloning.

CTF challenges often leak a handful of outputs from a toy generator and ask for
the next value or the original seed.  The helpers here recover the generator
state from consecutive outputs; they do not attempt to invert a cryptographic
PRNG.
"""

from __future__ import annotations

import random
from collections.abc import Sequence

from sympy import divisors as _divisors

from .errors import AttackNotApplicable
from .numtheory import gcd, modinv

__all__ = [
    "lcg_next",
    "lcg_recover",
    "mt19937_clone",
    "mt19937_temper",
    "mt19937_untemper",
]

_MASK32 = 0xFFFFFFFF


def _lcg_fit(outputs: list[int], modulus: int) -> tuple[int, int, int] | None:
    """Return ``(a, b, m)`` when ``outputs`` fit an LCG modulo ``modulus``."""
    if modulus <= 0:
        return None
    for index in range(len(outputs) - 2):
        delta = (outputs[index + 1] - outputs[index]) % modulus
        if delta == 0:
            continue
        try:
            multiplier = (
                (outputs[index + 2] - outputs[index + 1]) * modinv(delta, modulus)
            ) % modulus
        except ValueError:
            continue
        increment = (outputs[index + 1] - multiplier * outputs[index]) % modulus
        if all(
            (multiplier * outputs[i] + increment) % modulus == outputs[i + 1] % modulus
            for i in range(len(outputs) - 1)
        ):
            return multiplier, increment, modulus
    return None


def lcg_recover(
    outputs: Sequence[int],
    modulus: int | None = None,
) -> tuple[int, int, int]:
    """Recover the parameters of a linear congruential generator.

    The generator is assumed to follow ``x[n+1] = a*x[n] + b (mod m)`` and
    ``outputs`` must be consecutive values from it.  At least four outputs are
    needed when ``modulus`` is unknown; three are enough when it is supplied.

    Args:
        outputs: Consecutive LCG outputs.
        modulus: Known modulus ``m``.  When omitted, the modulus is inferred
            from the second differences and may require factoring a large
            integer.

    Returns:
        ``(a, b, m)`` such that the outputs satisfy the recurrence.

    Raises:
        ValueError: if fewer than three outputs are supplied.
        AttackNotApplicable: if the outputs do not fit an LCG or the inferred
            modulus cannot be reduced to the true one.

    Example:
        >>> values = [7, 10, 25, 4, 27]
        >>> lcg_recover(values, modulus=32)
        (5, 7, 32)
    """
    values = [int(value) for value in outputs]
    minimum = 3 if modulus is not None else 4
    if len(values) < minimum:
        raise ValueError(f"at least {minimum} outputs are required")

    if modulus is not None:
        if modulus <= 0:
            raise ValueError("modulus must be positive")
        fitted = _lcg_fit(values, modulus)
        if fitted is None:
            raise AttackNotApplicable("outputs do not satisfy an LCG with this modulus")
        return fitted

    differences = [values[i + 1] - values[i] for i in range(len(values) - 1)]
    determinants = [
        abs(differences[i + 1] * differences[i - 1] - differences[i] ** 2)
        for i in range(1, len(differences) - 1)
    ]
    candidate = 0
    for value in determinants:
        candidate = gcd(candidate, value)
    if candidate == 0:
        raise AttackNotApplicable(
            "outputs are constant or arithmetic; the LCG modulus is unrecoverable"
        )

    # The gcd is a multiple of the true modulus.  Try its divisors, smallest
    # first, and accept the first one that explains every output.
    for divisor in sorted(_divisors(candidate)):
        if divisor <= max(values):
            continue
        fitted = _lcg_fit(values, int(divisor))
        if fitted is not None:
            return fitted
    raise AttackNotApplicable(
        "could not reduce the inferred modulus; pass modulus= explicitly"
    )


def lcg_next(outputs: Sequence[int], modulus: int | None = None) -> int:
    """Recover an LCG from ``outputs`` and return the next value.

    Example:
        >>> lcg_next([7, 10, 25, 4, 27], modulus=32)
        14
    """
    multiplier, increment, recovered_modulus = lcg_recover(outputs, modulus)
    return (multiplier * int(outputs[-1]) + increment) % recovered_modulus


def mt19937_temper(value: int) -> int:
    """Apply the MT19937 tempering transform to a 32-bit state word."""
    value &= _MASK32
    value ^= value >> 11
    value ^= (value << 7) & 0x9D2C5680
    value ^= (value << 15) & 0xEFC60000
    value ^= value >> 18
    return value & _MASK32


def _undo_right_shift_xor(value: int, shift: int) -> int:
    result = value
    for _ in range(6):
        result = value ^ (result >> shift)
    return result & _MASK32


def _undo_left_shift_xor_mask(value: int, shift: int, mask: int) -> int:
    result = value
    for _ in range(6):
        result = value ^ ((result << shift) & mask)
    return result & _MASK32


def mt19937_untemper(value: int) -> int:
    """Invert :func:`mt19937_temper`, recovering one 32-bit state word."""
    value &= _MASK32
    value = _undo_right_shift_xor(value, 18)
    value = _undo_left_shift_xor_mask(value, 15, 0xEFC60000)
    value = _undo_left_shift_xor_mask(value, 7, 0x9D2C5680)
    return _undo_right_shift_xor(value, 11)


def mt19937_clone(outputs: Sequence[int]) -> random.Random:
    """Rebuild a Python ``random.Random`` instance from MT19937 outputs.

    ``outputs`` must be consecutive 32-bit outputs, such as
    ``[rng.getrandbits(32) for _ in range(624)]``.  With at least 1248 values
    the helper also determines the starting offset inside the 624-word state,
    so outputs captured mid-cycle still work.  With exactly 624 values the first
    value is assumed to be state word zero (the common case after seeding).

    Args:
        outputs: Consecutive 32-bit MT19937 outputs.

    Returns:
        A ``random.Random`` whose next values match the original generator.

    Raises:
        ValueError: if fewer than 624 outputs are supplied.
        AttackNotApplicable: if 1248 or more outputs are supplied but no state
            offset reproduces them (usually because the values are not MT19937
            outputs).

    Example:
        >>> import random
        >>> original = random.Random(1234)
        >>> observed = [original.getrandbits(32) for _ in range(624)]
        >>> clone = mt19937_clone(observed)
        >>> clone.getrandbits(32) == original.getrandbits(32)
        True
    """
    values = [int(value) & _MASK32 for value in outputs]
    if len(values) < 624:
        raise ValueError("at least 624 MT19937 outputs are required")

    state_words = [mt19937_untemper(value) for value in values[:624]]

    if len(values) < 1248:
        clone = random.Random()
        clone.setstate((3, (*state_words, 624), None))
        return clone

    expected = values[624:1248]
    for offset in range(624):
        candidate = (
            state_words[-offset:] + state_words[:-offset] if offset else state_words
        )
        clone = random.Random()
        clone.setstate((3, (*candidate, 624), None))
        if [clone.getrandbits(32) for _ in range(624)] == expected:
            return clone
    raise AttackNotApplicable("no MT19937 state offset reproduces the supplied outputs")
