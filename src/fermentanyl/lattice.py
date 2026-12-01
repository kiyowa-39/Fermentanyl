"""Lattice reduction and lattice-based cryptanalysis.

This module is a thin, honest wrapper around `fpylll` plus the two attacks that
account for most CTF "lattice" challenges: Coppersmith's method for small roots
and the hidden number problem for biased nonces.

Install the optional dependency with ``pip install "fermentanyl[lattice]"``.
Every function that needs it raises :class:`~fermentanyl.errors.MissingDependencyError`
with that hint, so the rest of the package keeps working without a compiler.

References:
    * Coppersmith, "Small solutions to polynomial equations, and low exponent
      RSA vulnerabilities" (1997).
    * Howgrave-Graham, "Finding small roots of univariate modular equations
      revisited" (1997).
    * Boneh & Venkatesan, "Hardness of computing the most significant bits of
      secret keys in Diffie-Hellman and related schemes" (1996).
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from .errors import AttackNotApplicable, MissingDependencyError

__all__ = [
    "bkz_reduce",
    "coppersmith",
    "cvp_closest_vector",
    "ecdsa_biased_nonce",
    "hidden_number_problem",
    "lll_reduce",
]


def _require_fpylll():
    """Import fpylll or explain how to install it."""
    try:
        import fpylll
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise MissingDependencyError(
            "lattice attacks need fpylll; install it with "
            '`pip install "fermentanyl[lattice]"`'
        ) from exc
    return fpylll


def _check_basis(basis: Sequence[Sequence[int]]) -> list[list[int]]:
    rows = [list(row) for row in basis]
    if not rows or not rows[0]:
        raise ValueError("basis must be a non-empty matrix")
    width = len(rows[0])
    for row in rows:
        if len(row) != width:
            raise ValueError("basis rows must all have the same length")
        if any(not isinstance(value, int) for value in row):
            raise TypeError("basis entries must be integers")
    return rows


def _check_target(target: Sequence[int], width: int) -> list[int]:
    values = [int(value) for value in target]
    if len(values) != width:
        raise ValueError(f"target must have {width} entries, got {len(values)}")
    return values


def lll_reduce(
    basis: Sequence[Sequence[int]],
    *,
    delta: float = 0.99,
) -> list[list[int]]:
    """LLL-reduce an integer basis and return the reduced rows.

    Args:
        basis: Rows of the lattice basis (one list per basis vector).
        delta: Lovász parameter in ``(0.25, 1.0]``; larger is slower and better.

    Returns:
        The reduced basis, same shape as the input.

    Raises:
        MissingDependencyError: if fpylll is not installed.
        ValueError: if ``basis`` is empty, ragged, or ``delta`` is out of range.

    Note:
        The rows of the result span the same lattice as the input rows.
    """
    fpylll = _require_fpylll()
    if not 0.25 < delta <= 1.0:
        raise ValueError("delta must be in (0.25, 1.0]")
    rows = _check_basis(basis)
    matrix = fpylll.IntegerMatrix.from_matrix(rows)
    fpylll.LLL.reduction(matrix, delta=delta)
    return [
        [int(matrix[i, j]) for j in range(matrix.ncols)] for i in range(matrix.nrows)
    ]


def bkz_reduce(
    basis: Sequence[Sequence[int]],
    *,
    block_size: int = 20,
) -> list[list[int]]:
    """BKZ-reduce an integer basis (stronger, slower than LLL).

    Args:
        basis: Rows of the lattice basis.
        block_size: BKZ block size; must be at least 2.

    Returns:
        The reduced basis.

    Raises:
        MissingDependencyError: if fpylll is not installed.
        ValueError: if the basis is invalid or the block size is too small.

    Note:
        On large bases this can take minutes; prefer LLL unless the extra
        quality is needed.
    """
    fpylll = _require_fpylll()
    if block_size < 2:
        raise ValueError("block_size must be at least 2")
    rows = _check_basis(basis)
    matrix = fpylll.IntegerMatrix.from_matrix(rows)
    fpylll.BKZ.reduction(matrix, fpylll.BKZ.Param(block_size=block_size))
    return [
        [int(matrix[i, j]) for j in range(matrix.ncols)] for i in range(matrix.nrows)
    ]


def cvp_closest_vector(
    basis: Sequence[Sequence[int]],
    target: Sequence[int],
) -> list[int]:
    """Return the lattice vector closest to ``target`` (Euclidean norm).

    The basis is LLL-reduced first, then fpylll's exact CVP solver is used.

    Args:
        basis: Rows of a full-rank lattice basis.
        target: A point with as many coordinates as a basis row.

    Returns:
        The closest lattice vector (as a list of coordinates in the standard
        basis, not lattice coefficients).

    Raises:
        MissingDependencyError: if fpylll is not installed.
        AttackNotApplicable: if the basis is not square or the solver fails.
    """
    fpylll = _require_fpylll()
    rows = _check_basis(basis)
    if len(rows) != len(rows[0]):
        raise AttackNotApplicable("CVP needs a square, full-rank basis")
    point = _check_target(target, len(rows[0]))
    matrix = fpylll.IntegerMatrix.from_matrix(rows)
    fpylll.LLL.reduction(matrix)
    try:
        vector = fpylll.CVP.closest_vector(matrix, point)
    except Exception as exc:  # pragma: no cover - fplll raises RuntimeError
        raise AttackNotApplicable(f"CVP solver failed: {exc}") from exc
    return [int(value) for value in vector]


# ---------------------------------------------------------------------------
# Hidden number problem
# ---------------------------------------------------------------------------


def hidden_number_problem(
    samples: Sequence[tuple[int, int]],
    modulus: int,
    bound: int,
    *,
    max_samples: int | None = None,
) -> int:
    """Recover ``alpha`` from pairs ``u_i = t_i * alpha - e_i (mod q)``.

    Each sample leaks that ``t_i * alpha`` is within ``bound`` of a known
    ``u_i`` modulo ``modulus`` (``|e_i| < bound``).  This is the hidden number
    problem behind ECDSA/DSA nonce leaks and truncated LCG outputs.

    Args:
        samples: ``(t_i, u_i)`` pairs with ``0 <= t_i, u_i < modulus``.
        modulus: The modulus ``q`` (normally a group order).
        bound: Strict upper bound on ``|e_i|``.
        max_samples: Optional cap on how many samples to use (more samples make
            the lattice bigger but tolerate larger ``bound``).

    Returns:
        The recovered ``alpha`` in ``[0, modulus)``.

    Raises:
        AttackNotApplicable: if fewer than two samples are supplied or the
            lattice does not yield a verified alpha.

    Note:
        Requires fpylll (``pip install "fermentanyl[lattice]"``).
    """
    fpylll = _require_fpylll()
    if modulus <= 1:
        raise ValueError("modulus must be greater than 1")
    if bound <= 0:
        raise ValueError("bound must be positive")
    pairs = [(int(t) % modulus, int(u) % modulus) for t, u in samples]
    if max_samples is not None:
        pairs = pairs[:max_samples]
    if len(pairs) < 2:
        raise AttackNotApplicable("the hidden number problem needs at least 2 samples")
    if any(math.gcd(t, modulus) != 1 for t, _ in pairs):
        raise AttackNotApplicable("every t_i must be invertible modulo the modulus")

    dimension = len(pairs) + 1
    rows = [[0] * dimension for _ in range(dimension)]
    for index in range(len(pairs)):
        rows[index][index] = modulus * modulus
    rows[-1] = [modulus * t for t, _ in pairs] + [bound]
    target = [modulus * u for _, u in pairs] + [0]

    matrix = fpylll.IntegerMatrix.from_matrix(rows)
    fpylll.LLL.reduction(matrix)
    vector = [int(value) for value in fpylll.CVP.closest_vector(matrix, target)]

    candidates: list[int] = []
    if vector[-1] % bound == 0:
        candidates.append((vector[-1] // bound) % modulus)
    for value in vector[:-1]:
        if value % modulus == 0:
            continue
        for t, u in pairs[:1]:
            candidates.append(((value // modulus) + u) * pow(t, -1, modulus) % modulus)

    for candidate in candidates:
        if _hnp_consistent(candidate, pairs, modulus, bound):
            return candidate
    raise AttackNotApplicable(
        "lattice did not recover a consistent alpha; try more samples or a "
        "smaller bound"
    )


def _hnp_consistent(
    alpha: int,
    pairs: Sequence[tuple[int, int]],
    modulus: int,
    bound: int,
) -> bool:
    for t, u in pairs:
        residual = (t * alpha - u) % modulus
        if min(residual, modulus - residual) >= bound:
            return False
    return True


def ecdsa_biased_nonce(
    signatures: Sequence[tuple[int, int, int, int] | tuple[int, int, int]],
    order: int,
    *,
    bound: int,
) -> int:
    """Recover an ECDSA private key from nonces with a known prefix.

    Each signature contributes ``(r, s, z, k_high)`` where the nonce is
    ``k = k_high + e`` with ``|e| < bound``.  A three-tuple is shorthand for
    ``k_high = 0``, which is the common "small nonce" challenge.

    Derivation: ``s * k = z + r * d (mod order)`` with ``k = k_high + e`` gives
    ``(r * s**-1) * d - e = (k_high - z * s**-1) (mod order)``, which is exactly
    the hidden number problem.

    Args:
        signatures: ``(r, s, z)`` or ``(r, s, z, k_high)`` tuples.
        order: The group order ``n`` of the curve.
        bound: Strict upper bound on the unknown low part of each nonce.

    Returns:
        The private key ``d``.

    Raises:
        AttackNotApplicable: if the samples are unusable or the lattice fails.

    Note:
        Requires fpylll (``pip install "fermentanyl[lattice]"``).
    """
    if order <= 1:
        raise ValueError("order must be greater than 1")
    samples: list[tuple[int, int]] = []
    for entry in signatures:
        if len(entry) == 4:
            r, s, z, k_high = entry
        elif len(entry) == 3:
            (r, s, z), k_high = entry, 0
        else:
            raise ValueError("each signature must be (r, s, z) or (r, s, z, k_high)")
        r %= order
        s %= order
        z %= order
        if s == 0:
            raise AttackNotApplicable("signature with s == 0 cannot leak a nonce")
        s_inv = pow(s, -1, order)
        t = r * s_inv % order
        u = (int(k_high) - z * s_inv) % order
        samples.append((t, u))
    private_key = hidden_number_problem(samples, order, bound)
    # Verify against the signature equations before trusting the result.
    for r, s, z, *rest in (
        (entry[0], entry[1], entry[2], *entry[3:]) for entry in signatures
    ):
        k_high = rest[0] if rest else 0
        s_inv = pow(s % order, -1, order)
        nonce = (z % order + (r % order) * private_key) * s_inv % order
        residual = (nonce - int(k_high)) % order
        if min(residual, order - residual) >= bound:
            raise AttackNotApplicable(
                "recovered key does not reproduce the leaked nonce prefixes"
            )
    return private_key


# ---------------------------------------------------------------------------
# Coppersmith (univariate)
# ---------------------------------------------------------------------------


def _poly_mul(left: Sequence[int], right: Sequence[int]) -> list[int]:
    out = [0] * (len(left) + len(right) - 1)
    for i, a in enumerate(left):
        if not a:
            continue
        for j, b in enumerate(right):
            if b:
                out[i + j] += a * b
    return out


def _poly_pow(poly: Sequence[int], exponent: int) -> list[int]:
    result = [1]
    base = list(poly)
    while exponent:
        if exponent & 1:
            result = _poly_mul(result, base)
        exponent >>= 1
        if exponent:
            base = _poly_mul(base, base)
    return result


def coppersmith(
    polynomial: Sequence[int],
    modulus: int,
    bound: int | None = None,
    *,
    beta: float = 1.0,
    m: int | None = None,
    t: int | None = None,
) -> list[int]:
    """Find small roots of a monic polynomial modulo a divisor of ``modulus``.

    Implements the Howgrave-Graham/Coppersmith univariate construction with an
    fpylll LLL reduction.  With ``beta == 1`` it returns roots of
    ``f(x) == 0 (mod modulus)``; with ``beta < 1`` it returns ``x0`` such that
    ``gcd(f(x0), modulus) >= modulus**beta``, which is how partial-key-exposure
    attacks factor RSA moduli.

    Args:
        polynomial: Integer coefficients in ascending order (constant first).
            The leading coefficient must be 1.
        modulus: The modulus ``N``.
        bound: Bound ``X`` with ``|x0| <= X``.  When omitted a conservative
            default is used (the integer square root of ``N`` for linear
            polynomials).
        beta: Size of the unknown factor relative to ``N`` (``1.0`` for a root
            modulo all of ``N``, ``0.5`` for a balanced RSA prime).
        m: Lattice parameter; larger values improve the bound but grow the
            lattice.  Chosen from ``beta`` and the degree when omitted.
        t: Number of extra shifts; chosen automatically when omitted.

    Returns:
        The small roots found, sorted, each verified.

    Raises:
        MissingDependencyError: if fpylll is not installed.
        ValueError: if the polynomial is not monic or ``beta`` is out of range.

    Note:
        Requires fpylll (``pip install "fermentanyl[lattice]"``).
    """
    _require_fpylll()
    coefficients = [int(value) % modulus for value in polynomial]
    while len(coefficients) > 1 and coefficients[-1] == 0:
        coefficients.pop()
    if not coefficients or coefficients[-1] % modulus != 1:
        raise ValueError("Coppersmith requires a monic polynomial")
    if not 0 < beta <= 1:
        raise ValueError("beta must be in (0, 1]")

    degree = len(coefficients) - 1
    if degree < 1:
        raise ValueError("polynomial must have degree at least 1")
    if bound is None:
        bound = math.isqrt(modulus) if degree == 1 else 1
    if bound < 1:
        raise ValueError("bound must be at least 1")

    if m is None:
        epsilon = beta / 8
        m = max(1, math.ceil(beta * beta / (degree * epsilon)))
    if t is None:
        t = max(0, math.floor(degree * m * (1 / beta - 1)))
    if m < 1:
        raise ValueError("m must be at least 1")
    if t < 0:
        raise ValueError("t must be non-negative")

    # g_{i,j}(x) = x^j * N^(m-i) * f(x)^i,  h_i(x) = x^i * f(x)^m
    shifts: list[list[int]] = []
    for i in range(m):
        power = _poly_pow(coefficients, i)
        scale = modulus ** (m - i)
        shifts.extend(
            [0] * j + [value * scale for value in power] for j in range(degree)
        )
    power = _poly_pow(coefficients, m)
    shifts.extend([0] * i + power for i in range(t))

    dimension = degree * m + t
    rows = [[0] * dimension for _ in shifts]
    for row, shift in zip(rows, shifts, strict=True):
        row[: len(shift)] = shift
    scaled = [
        [value * bound**column for column, value in enumerate(row)] for row in rows
    ]

    reduced = lll_reduce(scaled)
    roots: set[int] = set()
    for row in reduced:
        coefficients_x: list[int] = []
        valid = True
        for column, value in enumerate(row):
            divisor = bound**column
            if value % divisor:
                valid = False
                break
            coefficients_x.append(value // divisor)
        if not valid:
            continue
        while len(coefficients_x) > 1 and coefficients_x[-1] == 0:
            coefficients_x.pop()
        if len(coefficients_x) < 2:
            continue
        for root in _integer_roots(coefficients_x):
            if abs(root) > bound or root in roots:
                continue
            if _root_matches(coefficients, root, modulus, beta):
                roots.add(root)
    return sorted(roots)


def _integer_roots(coefficients: Sequence[int]) -> list[int]:
    """Integer roots of a univariate integer polynomial (ascending order)."""
    import sympy as sp

    x = sp.Symbol("x")
    expression = sum(int(c) * x**i for i, c in enumerate(coefficients))
    polynomial = sp.Poly(expression, x)
    if polynomial.degree() < 1:
        return []
    try:
        candidates = sp.roots(polynomial)
    except (sp.PolynomialError, ValueError, ZeroDivisionError):  # pragma: no cover
        return []
    return [int(root) for root in candidates if root.is_Integer]


def _root_matches(
    coefficients: Sequence[int],
    root: int,
    modulus: int,
    beta: float,
) -> bool:
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * root + coefficient) % modulus
    if beta >= 1:
        return value == 0
    return 1 < math.gcd(value, modulus) < modulus
