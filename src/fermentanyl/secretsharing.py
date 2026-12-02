"""Secret sharing: Shamir threshold schemes and simple XOR splitting.

Shamir's scheme evaluates a random polynomial of degree ``threshold - 1`` at
distinct non-zero points.  Any ``threshold`` shares reconstruct the constant
term; fewer shares reveal nothing (assuming the polynomial is random).

The XOR helpers are a cheaper information-theoretic split: every share except
the last is random, and the last is chosen so that XORing all shares returns
the secret.  Every share is required for reconstruction.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Sequence

from sympy import isprime as _isprime
from sympy import nextprime as _nextprime

from .errors import AttackNotApplicable

__all__ = [
    "shamir_combine",
    "shamir_split",
    "xor_combine",
    "xor_split",
]


def _check_parameters(secret: int, threshold: int, shares: int) -> None:
    if secret < 0:
        raise ValueError("secret must be a non-negative integer")
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    if shares < threshold:
        raise ValueError("shares must be greater than or equal to the threshold")


def _choose_prime(secret: int, shares: int) -> int:
    return int(_nextprime(max(secret, shares) + 1))


def _evaluate(coefficients: Sequence[int], x: int, prime: int) -> int:
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * x + coefficient) % prime
    return value


def shamir_split(
    secret: int,
    threshold: int,
    shares: int,
    *,
    prime: int | None = None,
    coefficients: Sequence[int] | None = None,
) -> list[tuple[int, int]]:
    """Split ``secret`` into ``shares`` Shamir shares.

    Args:
        secret: Non-negative secret integer.
        threshold: Minimum number of shares needed for reconstruction.
        shares: Number of shares to produce.
        prime: Field modulus.  When omitted, the next prime larger than both
            ``secret`` and ``shares`` is used.
        coefficients: Optional non-constant polynomial coefficients, in
            ascending degree order.  Supplying them makes the output
            deterministic for tests and reproducible challenges; otherwise
            they are sampled with :mod:`secrets`.

    Returns:
        A list of ``(x, y)`` pairs with ``x`` in ``1..shares``.

    Raises:
        ValueError: for impossible thresholds, a composite/non-large prime, or
            malformed coefficients.

    Example:
        >>> shares = shamir_split(42, 2, 4, prime=257, coefficients=[7])
        >>> shares[:2]
        [(1, 49), (2, 56)]
        >>> shamir_combine(shares[:2], 257)
        42
    """
    _check_parameters(secret, threshold, shares)
    modulus = _choose_prime(secret, shares) if prime is None else prime
    if modulus <= 1 or not _isprime(modulus):
        raise ValueError("prime must be a prime number greater than 1")
    if secret >= modulus:
        raise ValueError("secret must be smaller than the field prime")
    if shares >= modulus:
        raise ValueError("the field prime must be larger than the share count")

    degree = threshold - 1
    if coefficients is not None:
        if len(coefficients) != degree:
            raise ValueError(f"need exactly {degree} non-constant coefficients")
        non_constant = [int(value) % modulus for value in coefficients]
    else:
        non_constant = [secrets.randbelow(modulus) for _ in range(degree)]
    polynomial = [secret % modulus, *non_constant]

    return [(x, _evaluate(polynomial, x, modulus)) for x in range(1, shares + 1)]


def shamir_combine(
    shares: Sequence[tuple[int, int]],
    prime: int,
    *,
    threshold: int | None = None,
) -> int:
    """Reconstruct a Shamir secret with Lagrange interpolation at zero.

    Args:
        shares: At least ``threshold`` distinct ``(x, y)`` shares.
        prime: Field modulus used when the shares were created.
        threshold: Optional lower bound on the number of shares.  Supplying it
            turns an insufficient-share attempt into a clear
            :class:`~fermentanyl.errors.AttackNotApplicable`.

    Returns:
        The recovered secret integer.

    Raises:
        ValueError: for duplicate/zero coordinates, out-of-range values, or a
            bad modulus.
        AttackNotApplicable: when ``threshold`` is supplied and too few shares
            are given.

    Example:
        >>> shares = shamir_split(31337, 3, 5, prime=65537, coefficients=[1, 2])
        >>> shamir_combine(shares[:3], 65537)
        31337
    """
    if prime <= 1 or not _isprime(prime):
        raise ValueError("prime must be a prime number greater than 1")
    if not shares:
        raise ValueError("at least one share is required")
    if threshold is not None and len(shares) < threshold:
        raise AttackNotApplicable(
            f"need at least {threshold} shares, got {len(shares)}"
        )

    points: list[tuple[int, int]] = []
    seen: set[int] = set()
    for x, y in shares:
        if not 0 < x < prime:
            raise ValueError("share coordinates must be non-zero modulo prime")
        if x in seen:
            raise ValueError(f"duplicate share coordinate x={x}")
        if not 0 <= y < prime:
            raise ValueError("share values must be in [0, prime)")
        seen.add(x)
        points.append((x, y))

    secret = 0
    for index, (x_i, y_i) in enumerate(points):
        numerator = 1
        denominator = 1
        for other, (x_j, _) in enumerate(points):
            if other == index:
                continue
            numerator = numerator * (-x_j) % prime
            denominator = denominator * (x_i - x_j) % prime
        secret = (secret + y_i * numerator * pow(denominator, -1, prime)) % prime
    return secret


def xor_split(secret: bytes | str, shares: int) -> list[bytes]:
    """Split ``secret`` into ``shares`` random-looking XOR shares.

    Every share has the same length as the secret and all shares are required
    to reconstruct it.  The first ``shares - 1`` shares are random bytes.

    Example:
        >>> parts = xor_split(b"flag{xor}", 3)
        >>> xor_combine(parts)
        b'flag{xor}'
    """
    raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if shares < 2:
        raise ValueError("xor_split needs at least two shares")
    parts = [os.urandom(len(raw)) for _ in range(shares - 1)]
    tail = bytearray(raw)
    for part in parts:
        for index, value in enumerate(part):
            tail[index] ^= value
    parts.append(bytes(tail))
    return parts


def xor_combine(shares: Sequence[bytes | bytearray | memoryview]) -> bytes:
    """Recombine XOR shares produced by :func:`xor_split`.

    Example:
        >>> xor_combine([b"\\x01\\x02", b"\\x03\\x04"])
        b'\\x02\\x06'
    """
    if not shares:
        raise ValueError("at least one share is required")
    length = len(shares[0])
    if any(len(share) != length for share in shares):
        raise ValueError("all XOR shares must have the same length")
    combined = bytearray(length)
    for share in shares:
        for index, value in enumerate(share):
            combined[index] ^= value
    return bytes(combined)
