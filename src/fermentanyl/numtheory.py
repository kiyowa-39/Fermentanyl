"""Number theory: CRT, modular roots, discrete logs and factoring helpers.

Where speed matters the module uses gmpy2 if it is installed, but every function
has a pure-Python path so the base install stays small.
"""

from __future__ import annotations

import math
import random

from sympy import factorint as _sympy_factorint
from sympy import isprime as _sympy_isprime

from .errors import AttackNotApplicable

try:  # optional accelerator
    import gmpy2 as _gmpy2
except ImportError:  # pragma: no cover - depends on the environment
    _gmpy2 = None

__all__ = [
    "crt",
    "dlog_bsgs",
    "dlog_rho",
    "egcd",
    "factorint",
    "gcd",
    "iroot",
    "is_prime",
    "is_quadratic_residue",
    "lcm",
    "modinv",
    "modular_sqrt",
    "nth_root",
    "pohlig_hellman",
]

gcd = math.gcd
lcm = math.lcm


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclidean algorithm.

    Returns ``(g, x, y)`` such that ``a*x + b*y == g == gcd(a, b)``.

    Example:
        >>> egcd(240, 46)
        (2, -9, 47)
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Modular inverse of ``a`` modulo ``m``.

    Raises:
        ValueError: if ``m <= 0`` or ``a`` is not invertible modulo ``m``.

    Example:
        >>> modinv(3, 11)
        4
    """
    if m <= 0:
        raise ValueError("modulus must be positive")
    if m == 1:
        return 0
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m} (gcd={g})")
    return x % m


def crt(
    residues: list[int] | tuple[int, ...],
    moduli: list[int] | tuple[int, ...],
) -> tuple[int, int]:
    """Generalized Chinese Remainder Theorem for possibly non-coprime moduli.

    Solves ``x = residues[i] (mod moduli[i])``.  Non-coprime moduli are allowed
    as long as the system is consistent; the result is unique modulo the least
    common multiple of the moduli.

    Returns:
        ``(x, modulus)`` with ``0 <= x < modulus``.

    Raises:
        ValueError: if the lists differ in length or the system is inconsistent.

    Example:
        >>> crt([2, 3], [3, 5])
        (8, 15)
    """
    if len(residues) != len(moduli):
        raise ValueError("residues and moduli must have the same length")
    if not residues:
        raise ValueError("at least one congruence is required")

    x, modulus = 0, 1
    for a, n in zip(residues, moduli, strict=True):
        if n <= 0:
            raise ValueError("moduli must be positive")
        a %= n
        g = gcd(modulus, n)
        if (a - x) % g:
            raise ValueError(
                f"inconsistent CRT system: x={x} mod {modulus} and x={a} mod {n}"
            )
        reduced_n = n // g
        if reduced_n == 1:
            continue
        step = (
            (a - x) // g * modinv((modulus // g) % reduced_n, reduced_n)
        ) % reduced_n
        x = (x + modulus * step) % (modulus * reduced_n)
        modulus *= reduced_n
    return x % modulus, modulus


def is_quadratic_residue(a: int, p: int) -> bool:
    """Euler's criterion for an odd prime ``p`` (and the trivial case ``p=2``)."""
    if p == 2:
        return True
    a %= p
    if a == 0:
        return True
    return pow(a, (p - 1) // 2, p) == 1


def modular_sqrt(a: int, p: int) -> int:
    """One square root of ``a`` modulo the odd prime ``p`` (Tonelli-Shanks).

    The other root is ``p - result``.  Raises ``ValueError`` when ``a`` is not a
    quadratic residue.

    Example:
        >>> r = modular_sqrt(4, 7)
        >>> sorted({r, 7 - r})
        [2, 5]
    """
    if p == 2:
        return a % 2
    if p <= 1:
        raise ValueError("modulus must be prime")
    a %= p
    if a == 0:
        return 0
    if not is_quadratic_residue(a, p):
        raise ValueError(f"{a} is not a quadratic residue modulo {p}")
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)

    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1

    z = 2
    while is_quadratic_residue(z, p):
        z += 1
    c = pow(z, q, p)
    x = pow(a, (q + 1) // 2, p)
    t = pow(a, q, p)
    m = s
    while t != 1:
        i, t2 = 1, t * t % p
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
            if i == m:
                raise ValueError(
                    "Tonelli-Shanks failed (modulus is probably not prime)"
                )
        b = pow(c, 1 << (m - i - 1), p)
        x = x * b % p
        t = t * b * b % p
        c = b * b % p
        m = i
    return x


def iroot(n: int, k: int) -> tuple[int, bool]:
    """Integer ``k``-th root of ``n``.

    Returns ``(root, exact)`` where ``root`` is the floor of the real root and
    ``exact`` says whether ``root**k == n``.  Uses ``gmpy2.iroot`` when available.

    Example:
        >>> iroot(27, 3)
        (3, True)
        >>> iroot(28, 3)
        (3, False)
    """
    if k <= 0:
        raise ValueError("root degree must be positive")
    if n < 0:
        if k % 2 == 0:
            raise ValueError("even root of a negative number is not an integer")
        root, exact = iroot(-n, k)
        return -root, exact
    if _gmpy2 is not None:
        root, exact = _gmpy2.iroot(n, k)
        return int(root), bool(exact)
    if n < 2:
        return n, True
    lo, hi = 0, 1 << ((n.bit_length() + k - 1) // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo, lo**k == n


def nth_root(n: int, k: int) -> int:
    """Floor integer ``k``-th root of ``n`` (see :func:`iroot`)."""
    return iroot(n, k)[0]


def dlog_bsgs(g: int, h: int, p: int, order: int | None = None) -> int:
    """Baby-step Giant-step discrete logarithm: find ``x`` with ``g**x = h mod p``.

    Use this when the group order is at most roughly 2**40: it needs ``O(sqrt(n))``
    memory, which is fine for CTF-sized groups but not for 256-bit curves.  For
    larger groups prefer :func:`dlog_rho` (less memory) or a dedicated solver.

    Args:
        g: Generator (base).
        h: Target element.
        p: Prime modulus.
        order: Order of ``g``.  Defaults to ``p - 1``.

    Raises:
        ValueError: if no logarithm is found.

    Example:
        >>> dlog_bsgs(2, 8, 11)
        3
    """
    g %= p
    h %= p
    if h == 1 % p:
        return 0
    n = order if order is not None else p - 1
    if n <= 0:
        raise ValueError("order must be positive")
    m = math.isqrt(n) + 1

    table: dict[int, int] = {}
    value = 1
    for j in range(m):
        table.setdefault(value, j)
        value = value * g % p

    factor = pow(modinv(g, p), m, p)
    gamma = h
    for i in range(m + 1):
        if gamma in table:
            x = i * m + table[gamma]
            if x < n and pow(g, x, p) == h:
                return x
        gamma = gamma * factor % p
    raise ValueError("discrete logarithm not found in the given group/order")


def dlog_rho(
    g: int,
    h: int,
    p: int,
    order: int | None = None,
    *,
    max_restarts: int = 30,
) -> int:
    """Pollard's rho discrete logarithm in a prime-order subgroup.

    Uses constant memory and expected ``O(sqrt(n))`` work, so it is the better
    choice than BSGS when memory is tight or the group is somewhat larger.  It
    assumes ``g`` generates a (near) prime-order group; for smooth composite
    orders, solve in each prime-order subgroup with Pohlig-Hellman-style CRT
    instead.  Random restarts handle the rare degenerate walk.

    Args:
        g: Generator.
        h: Target.
        p: Prime modulus.
        order: Order of ``g``.  Defaults to ``p - 1``.
        max_restarts: Number of random starting points to try.

    Raises:
        ValueError: if the logarithm cannot be found.

    Example:
        >>> dlog_rho(2, 8, 11)
        3
    """
    g %= p
    h %= p
    n = order if order is not None else p - 1
    if n <= 0:
        raise ValueError("order must be positive")
    if h == 1 % p:
        return 0
    if n <= 1_000_000:
        # Small groups: BSGS is deterministic and faster in practice.
        return dlog_bsgs(g, h, p, n)

    def step(state: tuple[int, int, int]) -> tuple[int, int, int]:
        """One deterministic Pollard-rho walk step."""
        value, a, b = state
        branch = value % 3
        if branch == 0:
            return value * g % p, (a + 1) % n, b
        if branch == 1:
            return value * h % p, a, (b + 1) % n
        return value * value % p, (2 * a) % n, (2 * b) % n

    limit = 4 * math.isqrt(n) + 100
    for _ in range(max_restarts):
        a0, b0 = random.randrange(n), random.randrange(n)
        tortoise = (pow(g, a0, p) * pow(h, b0, p) % p, a0, b0)
        hare = step(tortoise)
        for _ in range(limit):
            tortoise = step(tortoise)
            hare = step(step(hare))
            if tortoise[0] == hare[0]:
                break
        else:
            continue

        numerator = (tortoise[1] - hare[1]) % n
        denominator = (hare[2] - tortoise[2]) % n
        if denominator == 0:
            continue
        common = gcd(denominator, n)
        if numerator % common:
            continue
        reduced_mod = n // common
        if reduced_mod == 1:
            base = 0
        else:
            base = (
                (numerator // common)
                * modinv((denominator // common) % reduced_mod, reduced_mod)
            ) % reduced_mod
        # When gcd != 1 there are `common` candidates modulo n.
        for k in range(common):
            candidate = (base + k * reduced_mod) % n
            if pow(g, candidate, p) == h:
                return candidate
    raise AttackNotApplicable(
        "Pollard rho did not converge; try dlog_bsgs or check the group order"
    )


def pohlig_hellman(
    g: int,
    h: int,
    p: int,
    *,
    order: int | None = None,
    factors: dict[int, int] | None = None,
) -> int:
    """Solve ``g**x == h (mod p)`` when the group order is smooth.

    Pohlig-Hellman splits the discrete logarithm into prime-power subgroups and
    recombines the answers with CRT.  Each subgroup uses Baby-step Giant-step,
    so the cost is dominated by the largest prime factor of ``order`` rather
    than by ``order`` itself.

    Args:
        g: Generator.
        h: Target element.
        p: Prime modulus.
        order: Order of ``g``.  Defaults to ``p - 1``.
        factors: Optional precomputed factorization of ``order`` as
            ``{prime: exponent}``.

    Returns:
        ``x`` in ``[0, order)`` with ``g**x == h (mod p)``.

    Raises:
        ValueError: if ``order`` is not positive.
        AttackNotApplicable: if a subgroup logarithm or the final verification
            fails.

    Example:
        >>> p = 1009
        >>> g, x = 11, 123
        >>> pohlig_hellman(g, pow(g, x, p), p, order=1008)
        123
    """
    g %= p
    h %= p
    n = order if order is not None else p - 1
    if n <= 0:
        raise ValueError("order must be positive")
    facs = (
        factors
        if factors is not None
        else {int(prime): int(exp) for prime, exp in factorint(n).items()}
    )
    for prime, exponent in facs.items():
        if prime <= 1 or exponent <= 0:
            raise ValueError("factors must contain positive prime powers")
        if n % prime**exponent:
            raise ValueError(f"{prime**exponent} does not divide the group order")
    if h == 1 % p:
        return 0

    residues: list[int] = []
    moduli: list[int] = []
    for prime, exponent in facs.items():
        prime_power = prime**exponent
        g_sub = pow(g, n // prime_power, p)
        h_sub = pow(h, n // prime_power, p)
        digit_base = pow(g_sub, prime_power // prime, p)

        x_i = 0
        place = 1
        for _ in range(exponent):
            step = prime_power // (place * prime)
            target = pow(h_sub * pow(g_sub, -x_i, p) % p, step, p)
            digit = dlog_bsgs(digit_base, target, p, prime)
            x_i += digit * place
            place *= prime

        residues.append(x_i % prime_power)
        moduli.append(prime_power)

    x, _ = crt(residues, moduli)
    if pow(g, x, p) != h:
        raise AttackNotApplicable("Pohlig-Hellman failed to verify g**x == h")
    return x


def is_prime(n: int) -> bool:
    """Probabilistic primality test (sympy's BPSW/Miller-Rabin implementation)."""
    return bool(_sympy_isprime(n))


def factorint(n: int) -> dict[int, int]:
    """Prime factorization as ``{prime: exponent}`` using sympy.

    Example:
        >>> factorint(60)
        {2: 2, 3: 1, 5: 1}
    """
    if n == 0:
        raise ValueError("zero has no prime factorization")
    return {int(p): int(e) for p, e in _sympy_factorint(abs(n)).items()}
