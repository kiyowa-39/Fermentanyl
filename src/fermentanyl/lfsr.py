"""Linear-feedback shift register helpers and the Berlekamp-Massey algorithm.

An LFSR keeps a list of bits and produces one output bit per step.  This module
uses the convention that the *oldest* bit is at index ``0`` and is the output;
after the output the state shifts left and the new bit is the XOR of the
positions listed in ``taps``::

    output = state[0]
    state  = state[1:] + [xor(state[tap] for tap in taps)]

Berlekamp-Massey recovers the shortest linear recurrence for a bit sequence,
which is exactly what you need when a challenge leaks a prefix of a keystream.
"""

from __future__ import annotations

from collections.abc import Sequence

from .errors import AttackNotApplicable

__all__ = [
    "berlekamp_massey",
    "lfsr_predict",
    "lfsr_sequence",
    "lfsr_step",
]


def _as_bits(bits: Sequence[int | bool] | str | bytes) -> list[int]:
    if isinstance(bits, bytes):
        bits = bits.decode("ascii")
    if isinstance(bits, str):
        values = [int(ch) for ch in bits if ch in "01"]
        if len(values) != len(bits.replace(" ", "")):
            raise ValueError("bit string must contain only 0 and 1")
        return values
    values = []
    for bit in bits:
        if bit not in (0, 1, False, True):
            raise ValueError(f"bits must be 0 or 1, got {bit!r}")
        values.append(int(bit))
    return values


def lfsr_step(
    state: Sequence[int | bool],
    taps: Sequence[int],
) -> tuple[list[int], int]:
    """Advance an LFSR by one step.

    Args:
        state: Current bits, oldest first.
        taps: Zero-based positions in ``state`` that are XORed to make the new
            bit.

    Returns:
        ``(new_state, output_bit)`` where ``output_bit`` is the old ``state[0]``.

    Raises:
        ValueError: for an empty state or a tap outside the state.

    Example:
        >>> lfsr_step([1, 0, 0, 1], [0, 1])
        ([0, 0, 1, 1], 1)
    """
    if not state:
        raise ValueError("LFSR state must not be empty")
    if not taps:
        raise ValueError("at least one tap is required")
    bits = _as_bits(state)
    feedback = 0
    for tap in taps:
        if not 0 <= tap < len(bits):
            raise ValueError(f"tap {tap} is outside a {len(bits)}-bit state")
        feedback ^= bits[tap]
    return [*bits[1:], feedback], bits[0]


def lfsr_sequence(
    seed: Sequence[int | bool] | str | bytes,
    taps: Sequence[int],
    length: int,
) -> list[int]:
    """Return ``length`` output bits from an LFSR.

    Args:
        seed: Initial state bits, oldest first.
        taps: Zero-based feedback positions.
        length: Number of output bits to generate.

    Raises:
        ValueError: for a bad seed, tap set or non-positive length.

    Example:
        >>> lfsr_sequence([1, 0, 0, 1], [0, 1], 6)
        [1, 0, 0, 1, 1, 0]
        >>> lfsr_sequence("1001", [0, 1], 6)
        [1, 0, 0, 1, 1, 0]
    """
    if length < 0:
        raise ValueError("length must be non-negative")
    state = _as_bits(seed)
    if not state:
        raise ValueError("LFSR seed must not be empty")
    output: list[int] = []
    for _ in range(length):
        state, bit = lfsr_step(state, taps)
        output.append(bit)
    return output


def berlekamp_massey(
    bits: Sequence[int | bool] | str | bytes,
) -> tuple[list[int], int]:
    """Find the shortest linear recurrence for a bit sequence.

    Returns:
        ``(connection_polynomial, linear_complexity)``.  The polynomial is
        ``[1, c1, ..., cL]`` and satisfies
        ``s[n] = c1*s[n-1] + ... + cL*s[n-L] (mod 2)`` for every ``n >= L``
        covered by the input.

    Raises:
        ValueError: if ``bits`` is empty or contains non-binary values.

    Example:
        >>> sequence = lfsr_sequence([1, 0, 0, 1], [0, 1], 24)
        >>> connection, complexity = berlekamp_massey(sequence)
        >>> complexity == 4
        True
        >>> lfsr_predict(sequence, 6) == lfsr_sequence([1, 0, 0, 1], [0, 1], 30)[24:]
        True
    """
    sequence = _as_bits(bits)
    if not sequence:
        raise ValueError("need at least one bit for Berlekamp-Massey")

    # C is the current connection polynomial, B the last polynomial that
    # changed the linear complexity.  All arithmetic is in GF(2).
    c = [1]
    b = [1]
    linear_complexity = 0
    shift = 1

    for index in range(len(sequence)):
        discrepancy = sequence[index]
        for degree in range(1, linear_complexity + 1):
            if degree < len(c):
                discrepancy ^= c[degree] & sequence[index - degree]

        if discrepancy == 0:
            shift += 1
            continue

        previous = c[:]
        factor = [0] * shift + b
        if len(factor) > len(c):
            c.extend([0] * (len(factor) - len(c)))
        for degree, coefficient in enumerate(factor):
            c[degree] ^= coefficient

        if 2 * linear_complexity <= index:
            linear_complexity = index + 1 - linear_complexity
            b = previous
            shift = 1
        else:
            shift += 1

    if len(c) < linear_complexity + 1:
        c.extend([0] * (linear_complexity + 1 - len(c)))
    return c[: linear_complexity + 1], linear_complexity


def lfsr_predict(
    bits: Sequence[int | bool] | str | bytes,
    count: int,
    *,
    strict: bool = True,
) -> list[int]:
    """Predict the next ``count`` bits of a sequence generated by an LFSR.

    The recurrence is recovered with :func:`berlekamp_massey`.  At least
    ``2 * linear_complexity`` observed bits are required to make a prediction
    trustworthy; pass ``strict=False`` to try anyway.

    Args:
        bits: Observed output bits.
        count: Number of future bits to return.
        strict: Require the standard ``2L``-bit sample bound.

    Returns:
        The predicted bits.

    Raises:
        ValueError: for invalid bits or a negative ``count``.
        AttackNotApplicable: when the observed prefix is too short.

    Example:
        >>> observed = lfsr_sequence("1011", [0, 2], 20)
        >>> predicted = lfsr_predict(observed, 8)
        >>> predicted == lfsr_sequence("1011", [0, 2], 28)[20:]
        True
    """
    if count < 0:
        raise ValueError("count must be non-negative")
    sequence = _as_bits(bits)
    if not sequence:
        raise ValueError("need observed bits to predict an LFSR")
    connection, complexity = berlekamp_massey(sequence)
    if complexity == 0:
        return [0] * count
    if strict and len(sequence) < 2 * complexity:
        raise AttackNotApplicable(
            f"need at least {2 * complexity} bits for a complexity-{complexity} "
            "LFSR; pass strict=False to extrapolate anyway"
        )

    history = sequence[-complexity:]
    predicted: list[int] = []
    for _ in range(count):
        value = 0
        for degree in range(1, complexity + 1):
            if connection[degree]:
                value ^= history[-degree]
        predicted.append(value)
        history.append(value)
        if len(history) > complexity:
            history.pop(0)
    return predicted
