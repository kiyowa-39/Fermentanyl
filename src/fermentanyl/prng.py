"""Pseudo-random generator recovery: LCG parameters and MT19937 state cloning.

CTF challenges often leak a handful of outputs from a toy generator and ask for
the next value or the original seed.  The helpers here recover the generator
state from consecutive outputs; they do not attempt to invert a cryptographic
PRNG.
"""

from __future__ import annotations

import hashlib
import json
import random
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from sympy import divisors as _divisors

from . import _native_fallback
from .backends import load as _load_backend
from .backends import map_parallel as _map_parallel
from .errors import AttackNotApplicable, AttackTimeout
from .numtheory import gcd, modinv

__all__ = [
    "glibc_rand_next",
    "glibc_rand_recover",
    "glibc_rand_values",
    "java_random_recover",
    "java_random_seed",
    "java_random_values",
    "lcg_next",
    "lcg_recover",
    "mt19937_clone",
    "mt19937_clone_partial",
    "mt19937_clone_z3",
    "mt19937_temper",
    "mt19937_untemper",
    "native_available",
    "php_mt_rand_clone",
    "seed_search",
    "xorshift128plus_next",
    "xorshift128plus_recover",
]

_MASK32 = 0xFFFFFFFF
_MASK48 = (1 << 48) - 1
_MASK64 = (1 << 64) - 1
_JAVA_MULTIPLIER = 0x5DEECE66D
_JAVA_INCREMENT = 0xB
_MT_N = 624
_MT_M = 397
_MT_MATRIX_A = 0x9908B0DF


def _native_module():
    """Return the optional extension module, or ``None`` when it is a shim."""
    from . import _native

    return _native if getattr(_native, "IS_NATIVE", False) else None


def native_available() -> bool:
    """Is the optional C++ seed-search kernel importable?

    Example:
        >>> isinstance(native_available(), bool)
        True
    """
    return _native_module() is not None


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


def _mt_twist(state: Sequence[int]) -> list[int]:
    """Return the next MT19937 state block for ``state``."""
    words = [int(word) & _MASK32 for word in state]
    new = list(words)
    for index in range(_MT_N - _MT_M):
        mixed = (words[index] & 0x80000000) | (words[index + 1] & 0x7FFFFFFF)
        new[index] = (
            words[index + _MT_M] ^ (mixed >> 1) ^ (_MT_MATRIX_A if mixed & 1 else 0)
        )
    for index in range(_MT_N - _MT_M, _MT_N - 1):
        mixed = (words[index] & 0x80000000) | (words[index + 1] & 0x7FFFFFFF)
        new[index] = (
            new[index - (_MT_N - _MT_M)]
            ^ (mixed >> 1)
            ^ (_MT_MATRIX_A if mixed & 1 else 0)
        )
    mixed = (words[-1] & 0x80000000) | (new[0] & 0x7FFFFFFF)
    new[-1] = new[_MT_M - 1] ^ (mixed >> 1) ^ (_MT_MATRIX_A if mixed & 1 else 0)
    return [word & _MASK32 for word in new]


def _solve_gf2(rows: Sequence[int], unknowns: int) -> int:
    """Solve a GF(2) system; rows pack coefficients then the RHS bit."""
    mask = (1 << unknowns) - 1
    pivots: dict[int, int] = {}
    for row in rows:
        while row & mask:
            pivot = (row & mask).bit_length() - 1
            if pivot in pivots:
                row ^= pivots[pivot]
                continue
            pivots[pivot] = row
            break
        else:
            if (row >> unknowns) & 1:
                raise AttackNotApplicable(
                    "the observed bits contradict MT19937 state recovery"
                )

    # Back-substitute from the lowest pivot upwards.  Free variables are set to
    # zero: some state bits are unobservable from truncated outputs, and the
    # caller verifies the reconstructed stream against a held-out block.
    solution = 0
    for pivot in sorted(pivots):
        row = pivots[pivot]
        value = (row >> unknowns) & 1
        lower = row & mask & ~(1 << pivot)
        value ^= (lower & solution).bit_count() & 1
        if value:
            solution |= 1 << pivot
    return solution


def mt19937_clone_partial(outputs: Sequence[int], *, bits: int = 31) -> random.Random:
    """Clone MT19937 from outputs that keep only their top ``bits`` bits.

    Python's ``getrandbits(bits)`` and PHP's ``mt_rand()`` (``bits=31``) expose
    only the high bits of each tempered word.  The missing low bits are recovered
    by solving the twist recurrence over GF(2), then the candidate state is
    verified against a second block of outputs before it is returned.

    Args:
        outputs: At least 1248 consecutive outputs of ``bits`` bits each.
        bits: Number of high bits retained by each output (``1..32``).

    Returns:
        A ``random.Random`` whose next ``getrandbits(bits)`` calls match.

    Raises:
        ValueError: for an invalid ``bits`` value or too few outputs.
        AttackNotApplicable: if the outputs do not fit any MT19937 state.

    Example:
        >>> import random
        >>> original = random.Random(7)
        >>> observed = [original.getrandbits(31) for _ in range(1248)]
        >>> clone = mt19937_clone_partial(observed, bits=31)
        >>> clone.getrandbits(31) == original.getrandbits(31)
        True
    """
    if not 1 <= bits <= 32:
        raise ValueError("bits must be between 1 and 32")
    values = [int(value) for value in outputs]
    if bits == 32:
        return mt19937_clone(values)
    if len(values) < 2 * _MT_N:
        raise ValueError("at least 1248 outputs are required for partial recovery")

    missing = 32 - bits
    base_state = [mt19937_untemper(value << missing) for value in values[:_MT_N]]
    deltas = [mt19937_untemper(1 << bit) for bit in range(missing)]
    base_twisted = _mt_twist(base_state)
    base_tempered = [mt19937_temper(word) for word in base_twisted]
    base_outputs = [value >> missing for value in base_tempered]

    unknowns = _MT_N * missing
    rows = [0] * (bits * _MT_N)
    for bit in range(bits * _MT_N):
        word = bit // bits
        offset = bit % bits
        rhs = ((values[_MT_N + word] ^ base_outputs[word]) >> offset) & 1
        rows[bit] = rhs << unknowns

    for index in range(_MT_N):
        for low in range(missing):
            probe = base_state.copy()
            probe[index] ^= deltas[low]
            twisted = _mt_twist(probe)
            unknown = index * missing + low
            marker = 1 << unknown
            for word in range(_MT_N):
                difference = mt19937_temper(twisted[word]) ^ base_tempered[word]
                difference >>= missing
                while difference:
                    offset = (difference & -difference).bit_length() - 1
                    rows[word * bits + offset] |= marker
                    difference &= difference - 1

    solution = _solve_gf2(rows, unknowns)
    state = base_state.copy()
    for index in range(_MT_N):
        for low in range(missing):
            if (solution >> (index * missing + low)) & 1:
                state[index] ^= deltas[low]

    clone = random.Random()
    clone.setstate((3, (*state, _MT_N), None))
    if [clone.getrandbits(bits) for _ in range(_MT_N)] != values[_MT_N : 2 * _MT_N]:
        raise AttackNotApplicable(
            "recovered MT19937 state does not reproduce the outputs"
        )
    return clone


def _z3_temper(z3, value):
    value = value ^ z3.LShR(value, 11)
    value = value ^ ((value << 7) & z3.BitVecVal(0x9D2C5680, 32))
    value = value ^ ((value << 15) & z3.BitVecVal(0xEFC60000, 32))
    return value ^ z3.LShR(value, 18)


def _z3_twist(z3, state):
    new = list(state)
    for index in range(_MT_N - _MT_M):
        mixed = (state[index] & z3.BitVecVal(0x80000000, 32)) | (
            state[index + 1] & z3.BitVecVal(0x7FFFFFFF, 32)
        )
        new[index] = (
            state[index + _MT_M]
            ^ z3.LShR(mixed, 1)
            ^ z3.If(
                (mixed & z3.BitVecVal(1, 32)) == z3.BitVecVal(1, 32),
                z3.BitVecVal(_MT_MATRIX_A, 32),
                z3.BitVecVal(0, 32),
            )
        )
    for index in range(_MT_N - _MT_M, _MT_N - 1):
        mixed = (state[index] & z3.BitVecVal(0x80000000, 32)) | (
            state[index + 1] & z3.BitVecVal(0x7FFFFFFF, 32)
        )
        new[index] = (
            new[index - (_MT_N - _MT_M)]
            ^ z3.LShR(mixed, 1)
            ^ z3.If(
                (mixed & z3.BitVecVal(1, 32)) == z3.BitVecVal(1, 32),
                z3.BitVecVal(_MT_MATRIX_A, 32),
                z3.BitVecVal(0, 32),
            )
        )
    mixed = (state[-1] & z3.BitVecVal(0x80000000, 32)) | (
        new[0] & z3.BitVecVal(0x7FFFFFFF, 32)
    )
    new[-1] = (
        new[_MT_M - 1]
        ^ z3.LShR(mixed, 1)
        ^ z3.If(
            (mixed & z3.BitVecVal(1, 32)) == z3.BitVecVal(1, 32),
            z3.BitVecVal(_MT_MATRIX_A, 32),
            z3.BitVecVal(0, 32),
        )
    )
    return new


def mt19937_clone_z3(
    outputs: Sequence[int], *, bits: int = 32, timeout: float = 30.0
) -> random.Random:
    """Clone MT19937 with z3 instead of the GF(2) solver.

    This is the fallback for very sparse partial outputs where the pure-Python
    linear solve is not practical.  Install ``z3-solver`` via
    ``pip install "fermentanyl[symbolic]"``.  The GF(2) path in
    :func:`mt19937_clone_partial` is much faster for ``bits=31``; z3 is for
    experiments with fewer retained bits.

    Args:
        outputs: At least 1248 consecutive outputs of ``bits`` bits each.
        bits: Number of high bits retained by each output (``1..32``).
        timeout: Solver deadline in seconds.

    Raises:
        ValueError: for invalid arguments or too few outputs.
        MissingDependencyError: if z3 is not installed.
        AttackTimeout: if the solver misses the deadline.
        AttackNotApplicable: if no state satisfies the observations.
    """
    if not 1 <= bits <= 32:
        raise ValueError("bits must be between 1 and 32")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    values = [int(value) for value in outputs]
    if len(values) < 2 * _MT_N:
        raise ValueError("at least 1248 outputs are required")
    z3 = _load_backend("z3")

    state = [z3.BitVec(f"mt_{index}", 32) for index in range(_MT_N)]
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout * 1000)))
    for index in range(_MT_N):
        solver.add(z3.LShR(_z3_temper(z3, state[index]), 32 - bits) == values[index])
    twisted = _z3_twist(z3, state)
    for index in range(_MT_N):
        solver.add(
            z3.LShR(_z3_temper(z3, twisted[index]), 32 - bits) == values[_MT_N + index]
        )
    status = solver.check()
    if status == z3.unknown:
        raise AttackTimeout(f"z3 did not solve the MT19937 state in {timeout:g}s")
    if status != z3.sat:
        raise AttackNotApplicable("z3 found no MT19937 state for these outputs")
    model = solver.model()
    words = [model.eval(word, model_completion=True).as_long() for word in state]

    clone = random.Random()
    clone.setstate((3, (*words, _MT_N), None))
    if [clone.getrandbits(bits) for _ in range(_MT_N)] != values[_MT_N : 2 * _MT_N]:
        raise AttackNotApplicable("z3 state does not reproduce the observed outputs")
    return clone


def php_mt_rand_clone(outputs: Sequence[int]) -> random.Random:
    """Clone PHP's ``mt_rand()`` output stream (31-bit outputs).

    Example:
        >>> import random
        >>> original = random.Random(3)
        >>> observed = [original.getrandbits(31) for _ in range(1248)]
        >>> php_mt_rand_clone(observed).getrandbits(31) == original.getrandbits(31)
        True
    """
    return mt19937_clone_partial(outputs, bits=31)


def java_random_values(state: int, count: int = 1, *, bits: int = 32) -> list[int]:
    """Generate Java ``Random`` outputs from a 48-bit internal state.

    Example:
        >>> java_random_seed(java_random_recover(java_random_values(
        ...     (1234 ^ 0x5DEECE66D), 2)))
        1234
    """
    if not 1 <= bits <= 32:
        raise ValueError("bits must be between 1 and 32")
    if count < 0:
        raise ValueError("count must not be negative")
    current = int(state) & _MASK48
    outputs = []
    for _ in range(count):
        current = (current * _JAVA_MULTIPLIER + _JAVA_INCREMENT) & _MASK48
        outputs.append(current >> (48 - bits))
    return outputs


def java_random_recover(outputs: Sequence[int]) -> int:
    """Recover the 48-bit Java ``Random`` state from ``nextInt()`` outputs.

    Args:
        outputs: At least two consecutive 32-bit ``nextInt()`` values.

    Returns:
        The internal state *before* ``outputs[0]``.

    Raises:
        ValueError: if fewer than two outputs are supplied.
        AttackNotApplicable: if no Java ``Random`` state matches.

    Example:
        >>> outputs = java_random_values(0x1234 ^ 0x5DEECE66D, 3)
        >>> java_random_values(java_random_recover(outputs), 3) == outputs
        True
    """
    values = [int(value) & _MASK32 for value in outputs]
    if len(values) < 2:
        raise ValueError("at least two Java Random outputs are required")
    for low in range(1 << 16):
        after_first = (values[0] << 16) | low
        if java_random_values(after_first, len(values) - 1) == values[1:]:
            return (
                (after_first - _JAVA_INCREMENT) * modinv(_JAVA_MULTIPLIER, 1 << 48)
            ) & _MASK48
    raise AttackNotApplicable("outputs do not match Java Random")


def java_random_seed(state: int) -> int:
    """Convert a Java ``Random`` internal state back to its constructor seed.

    Example:
        >>> java_random_seed(1234 ^ 0x5DEECE66D)
        1234
    """
    return (int(state) & _MASK48) ^ _JAVA_MULTIPLIER


def glibc_rand_values(seed: int, count: int = 1) -> list[int]:
    """Reproduce glibc ``srand``/``rand`` outputs (31-bit values).

    Example:
        >>> glibc_rand_values(1, 3)
        [1804289383, 846930886, 1681692777]
    """
    if count < 0:
        raise ValueError("count must not be negative")
    value = int(seed) & _MASK32
    if value == 0:
        value = 1
    state = [0] * 344
    state[0] = value
    for index in range(1, 31):
        state[index] = (16807 * state[index - 1]) % 2147483647
    for index in range(31, 34):
        state[index] = state[index - 31]
    for index in range(34, 344):
        state[index] = (state[index - 31] + state[index - 3]) & _MASK32
    outputs = []
    for index in range(344, 344 + count):
        state.append((state[index - 31] + state[index - 3]) & _MASK32)
        outputs.append(state[index] >> 1)
    return outputs


def _glibc_expand(state: Sequence[int], count: int) -> list[int]:
    words = [int(word) & _MASK32 for word in state]
    for _ in range(count):
        words.append((words[-31] + words[-3]) & _MASK32)
    return words


def glibc_rand_next(state: Sequence[int], count: int = 1) -> list[int]:
    """Return the next glibc ``rand`` values from 31 consecutive state words.

    Example:
        >>> state = [0] * 31
        >>> len(glibc_rand_next(state, 2))
        2
    """
    if len(state) < 31:
        raise ValueError("glibc state needs at least 31 words")
    if count < 0:
        raise ValueError("count must not be negative")
    if count == 0:
        return []
    return [word >> 1 for word in _glibc_expand(state, count)[-count:]]


def glibc_rand_recover(
    outputs: Sequence[int], *, timeout: float = 30.0
) -> tuple[int, ...]:
    """Recover glibc's 31-word ``rand`` state with z3.

    Args:
        outputs: At least 62 consecutive 31-bit ``rand()`` values.
        timeout: Solver deadline in seconds.

    Returns:
        The last 31 full 32-bit state words, ready for :func:`glibc_rand_next`.

    Raises:
        ValueError: if fewer than 62 outputs are supplied.
        MissingDependencyError: if z3 is not installed.
        AttackTimeout: if the solver misses the deadline.
        AttackNotApplicable: if no state reproduces the observations.
    """
    values = [int(value) for value in outputs]
    if len(values) < 100:
        raise ValueError("at least 100 glibc rand outputs are required")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    z3 = _load_backend("z3")
    words = [z3.BitVec(f"glibc_{index}", 32) for index in range(31)]
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout * 1000)))
    for index in range(31):
        solver.add(z3.LShR(words[index], 1) == values[index])
    generated = list(words)
    for index in range(31, len(values)):
        generated.append(generated[index - 3] + generated[index - 31])
        solver.add(z3.LShR(generated[index], 1) == values[index])
    status = solver.check()
    if status == z3.unknown:
        raise AttackTimeout(f"z3 did not solve the glibc state in {timeout:g}s")
    if status != z3.sat:
        raise AttackNotApplicable("z3 found no glibc rand state")
    model = solver.model()
    initial = [model.eval(word, model_completion=True).as_long() for word in words]
    full = _glibc_expand(initial, len(values) - 31)
    if [word >> 1 for word in full] != values:
        raise AttackNotApplicable("glibc rand state does not reproduce the outputs")
    state = tuple(full[-31:])

    # Truncated outputs can leave a few low bits unconstrained.  Ask for a
    # second model; if it predicts a different future, refuse to guess.
    solver.add(
        z3.Or([word != model.eval(word, model_completion=True) for word in words])
    )
    if solver.check() == z3.sat:
        other_model = solver.model()
        other_initial = [
            other_model.eval(word, model_completion=True).as_long() for word in words
        ]
        other_full = _glibc_expand(other_initial, len(values) - 31)
        other_state = tuple(other_full[-31:])
        if glibc_rand_next(state, 64) != glibc_rand_next(other_state, 64):
            raise AttackNotApplicable(
                "glibc rand state is ambiguous; provide more outputs"
            )
    return state


def xorshift128plus_next(state: Sequence[int], count: int = 1) -> list[int]:
    """Generate xorshift128+ outputs from a ``(s0, s1)`` state.

    Example:
        >>> xorshift128plus_next((1, 2), 2)
        [8388677, 33554692]
    """
    if len(state) != 2:
        raise ValueError("xorshift128+ state must be a (s0, s1) pair")
    if count < 0:
        raise ValueError("count must not be negative")
    first, second = (int(value) & _MASK64 for value in state)
    outputs = []
    for _ in range(count):
        old_first, old_second = first, second
        first = old_second
        old_first ^= (old_first << 23) & _MASK64
        second = (
            old_first ^ old_second ^ (old_first >> 17) ^ (old_second >> 26)
        ) & _MASK64
        outputs.append((second + old_second) & _MASK64)
    return outputs


def xorshift128plus_recover(
    outputs: Sequence[int], *, timeout: float = 30.0
) -> tuple[int, int]:
    """Recover an xorshift128+ state with z3.

    Args:
        outputs: At least three consecutive 64-bit outputs.
        timeout: Solver deadline in seconds.

    Returns:
        The ``(s0, s1)`` state before ``outputs[0]``.

    Raises:
        ValueError: if fewer than three outputs are supplied.
        MissingDependencyError: if z3 is not installed.
        AttackTimeout: if the solver misses the deadline.
        AttackNotApplicable: if no state reproduces the observations.
    """
    values = [int(value) & _MASK64 for value in outputs]
    if len(values) < 3:
        raise ValueError("at least three xorshift128+ outputs are required")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    z3 = _load_backend("z3")
    first = z3.BitVec("xorshift_s0", 64)
    second = z3.BitVec("xorshift_s1", 64)
    current_first, current_second = first, second
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout * 1000)))
    for value in values:
        old_first, old_second = current_first, current_second
        current_first = old_second
        old_first = old_first ^ (old_first << 23)
        current_second = (
            old_first ^ old_second ^ z3.LShR(old_first, 17) ^ z3.LShR(old_second, 26)
        )
        solver.add((current_second + old_second) == value)
    status = solver.check()
    if status == z3.unknown:
        raise AttackTimeout(f"z3 did not solve the xorshift state in {timeout:g}s")
    if status != z3.sat:
        raise AttackNotApplicable("z3 found no xorshift128+ state")
    model = solver.model()
    state = (
        model.eval(first, model_completion=True).as_long(),
        model.eval(second, model_completion=True).as_long(),
    )
    if xorshift128plus_next(state, len(values)) != values:
        raise AttackNotApplicable("xorshift128+ state does not reproduce the outputs")
    return state


def _seed_matches(generator: str, seed: int, observed: Sequence[int]) -> bool:
    if generator == "java":
        return _native_fallback._java_matches(seed, observed)
    if generator == "php_mt_rand":
        return _native_fallback._php_matches(seed, observed)
    if generator == "mt19937":
        return _native_fallback._mt19937_matches(seed, observed)
    if generator == "glibc_rand":
        return glibc_rand_values(seed, len(observed)) == list(observed)
    if generator == "python":
        rng = random.Random(seed)
        return all(rng.getrandbits(32) == value for value in observed)
    raise ValueError(f"unknown generator {generator!r}")


def _seed_search_chunk(
    args: tuple[str, tuple[int, ...], int, int],
) -> int | None:
    generator, observed, start, stop = args
    for seed in range(start, stop):
        if _seed_matches(generator, seed, observed):
            return seed
    return None


def _seed_fingerprint(generator: str, observed: Sequence[int]) -> str:
    payload = generator + "|" + ",".join(str(value) for value in observed)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _load_seed_checkpoint(
    path: Path, generator: str, observed: Sequence[int]
) -> dict[str, int | str | None]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read seed checkpoint {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"invalid seed checkpoint {path}")
    expected = _seed_fingerprint(generator, observed)
    if data.get("observed_sha256") != expected:
        raise ValueError("seed checkpoint does not match this generator and outputs")
    return data


def _save_seed_checkpoint(
    path: Path,
    generator: str,
    observed: Sequence[int],
    next_seed: int,
    found: int | None,
) -> None:
    payload = {
        "generator": generator,
        "observed_sha256": _seed_fingerprint(generator, observed),
        "next_seed": next_seed,
        "found": found,
    }
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def seed_search(
    generator: str,
    observed: Sequence[int],
    *,
    max_seed: int = 1 << 32,
    workers: int | None = None,
    chunk_size: int = 1 << 16,
    progress: Callable[[int, int, float, float], None] | None = None,
    checkpoint_path: str | Path | None = None,
) -> int | None:
    """Brute-force the seed of a toy generator.

    Supported generators are ``"java"`` (raw ``nextInt()`` values),
    ``"php_mt_rand"`` (31-bit ``mt_rand()``), ``"mt19937"`` (raw ``init_genrand``
    outputs), ``"python"`` (``getrandbits(32)``) and ``"glibc_rand"`` (31-bit
    ``rand()``).  The native extension accelerates the first three when it is
    built; every path verifies the full observed prefix before returning.

    Args:
        generator: Generator family name.
        observed: Consecutive outputs to match.
        max_seed: Exclusive upper bound for the seed range.
        workers: Process count for parallel chunks; ``None`` or ``1`` runs
            in-process.
        chunk_size: Seeds per checkpoint/progress step.
        progress: Optional ``(done, total, elapsed, eta)`` callback.
        checkpoint_path: Optional JSON file for resumable searches.

    Returns:
        The first matching seed, or ``None``.

    Raises:
        ValueError: for an unknown generator, empty outputs, or a bad range.
        AttackNotApplicable/ValueError: if a checkpoint is malformed or stale.
    """
    known = {"glibc_rand", "java", "mt19937", "php_mt_rand", "python"}
    if generator not in known:
        raise ValueError(
            f"unknown generator {generator!r}; known: {', '.join(sorted(known))}"
        )
    values = tuple(int(value) for value in observed)
    if not values:
        raise ValueError("at least one observed output is required")
    if max_seed <= 0:
        raise ValueError("max_seed must be positive")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    path = Path(checkpoint_path) if checkpoint_path is not None else None
    start = 0
    if path is not None and path.exists():
        checkpoint = _load_seed_checkpoint(path, generator, values)
        found = checkpoint.get("found")
        if found is not None:
            return int(found)
        start = int(checkpoint.get("next_seed", 0))
    if start >= max_seed:
        return None

    native = _native_module()
    if (
        workers in (None, 1)
        and progress is None
        and path is None
        and generator in {"java", "mt19937", "php_mt_rand"}
    ):
        if native is not None:
            return native.seed_search(generator, values, max_seed)
        return _native_fallback.seed_search(generator, values, max_seed=max_seed)

    if workers is not None and workers > 1 and progress is None and path is None:
        ranges = [
            (generator, values, first, min(first + chunk_size, max_seed))
            for first in range(start, max_seed, chunk_size)
        ]
        for found in _map_parallel(_seed_search_chunk, ranges, workers=workers):
            if found is not None:
                return found
        return None

    done = start
    started = time.monotonic()
    while done < max_seed:
        stop = min(done + chunk_size, max_seed)
        found = _seed_search_chunk((generator, values, done, stop))
        if found is not None:
            if path is not None:
                _save_seed_checkpoint(path, generator, values, stop, found)
            return found
        done = stop
        if path is not None:
            _save_seed_checkpoint(path, generator, values, done, None)
        if progress is not None:
            elapsed = time.monotonic() - started
            remaining = (max_seed - done) * (elapsed / max(1, done - start))
            progress(done, max_seed, elapsed, remaining)
    return None
