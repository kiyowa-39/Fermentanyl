"""RSA keys and the attacks that show up most often in CTFs.

The functions here accept integers or byte strings where that is unambiguous.
Callbacks used by the oracle attacks receive and return integers, which keeps
them easy to wire into a socket-based challenge script.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from math import comb, gcd, isqrt, lcm, prod

from Crypto.PublicKey import RSA as _RSA

from .errors import AttackNotApplicable, MissingDependencyError, OracleError
from .numtheory import crt, egcd, iroot, is_prime, modinv
from .utils import to_bytes, to_int

__all__ = [
    "RSAPrivateKey",
    "RSAPublicKey",
    "batch_gcd",
    "bleichenbacher_attack",
    "boneh_durfee",
    "close_prime_factor",
    "common_modulus_attack",
    "crt_fault_attack",
    "ecm_factor",
    "factor_with_known_bits",
    "factor_with_private_exponent",
    "fermat_factor",
    "franklin_reiter",
    "generate_keypair",
    "hastad_broadcast",
    "known_phi",
    "known_private_crt_exponent",
    "load_private_key",
    "load_public_key",
    "lsb_oracle_attack",
    "paillier_decrypt",
    "paillier_encrypt",
    "paillier_keygen",
    "pkcs1_v15_pad",
    "pkcs1_v15_unpad",
    "pollard_p_minus_1",
    "pollard_rho",
    "rabin_decrypt",
    "rabin_encrypt",
    "recover_primes",
    "roca_detect",
    "small_e_root",
    "small_e_signature_forgery",
    "small_private_exponent_attack",
    "wiener_attack",
    "williams_p_plus_1",
]


@dataclass(frozen=True)
class RSAPublicKey:
    """An RSA public key, either parsed from PEM or built from raw ``n``/``e``.

    Example:
        >>> key = RSAPublicKey(n=3233, e=17)
        >>> key.encrypt_int(65)
        2790
    """

    n: int
    e: int

    def encrypt_int(self, message: int) -> int:
        """Raw RSA encryption of an integer in ``[0, n)``."""
        if not 0 <= message < self.n:
            raise ValueError("message representative must be in [0, n)")
        return pow(message, self.e, self.n)

    def encrypt(self, message: bytes | str, *, encoding: str = "utf-8") -> bytes:
        """Raw RSA encryption of bytes or text, left-padded to the modulus size."""
        representative = to_int(message, encoding=encoding)
        size = (self.n.bit_length() + 7) // 8
        return to_bytes(self.encrypt_int(representative), length=size)

    def to_pem(self) -> bytes:
        """Export the key as a SubjectPublicKeyInfo PEM block."""
        return _RSA.construct((self.n, self.e)).export_key()

    @classmethod
    def from_pem(cls, data: str | bytes) -> RSAPublicKey:
        """Parse a PEM/DER public key."""
        return load_public_key(data)


@dataclass(frozen=True)
class RSAPrivateKey:
    """An RSA private key.  ``p`` and ``q`` are optional but speed up PEM export.

    Example:
        >>> key = RSAPrivateKey(n=3233, e=17, d=2753)
        >>> key.decrypt_int(2790)
        65
    """

    n: int
    e: int
    d: int
    p: int | None = None
    q: int | None = None

    def decrypt_int(self, ciphertext: int) -> int:
        """Raw RSA decryption of an integer in ``[0, n)``."""
        if not 0 <= ciphertext < self.n:
            raise ValueError("ciphertext representative must be in [0, n)")
        return pow(ciphertext, self.d, self.n)

    def decrypt(self, ciphertext: bytes | int, *, encoding: str = "utf-8") -> bytes:
        """Raw RSA decryption, returning the modulus-sized byte string.

        PKCS#1 padding is *not* removed; call :func:`pkcs1_v15_unpad` when the
        challenge uses it.
        """
        representative = (
            ciphertext if isinstance(ciphertext, int) else to_int(ciphertext)
        )
        size = (self.n.bit_length() + 7) // 8
        return to_bytes(self.decrypt_int(representative), length=size)

    def sign_int(self, message: int) -> int:
        """Raw RSA signature (the same operation as decryption)."""
        return self.decrypt_int(message)

    def sign(self, message: bytes | str, *, encoding: str = "utf-8") -> bytes:
        """Raw RSA signature of a message, returned as modulus-sized bytes."""
        return self.decrypt(to_int(message, encoding=encoding))

    def to_pem(self) -> bytes:
        """Export as a traditional private-key PEM block."""
        p, q = self.p, self.q
        if p is None or q is None:
            p, q = recover_primes(self.n, self.e, self.d)
        return _RSA.construct((self.n, self.e, self.d, p, q)).export_key()

    @classmethod
    def from_pem(cls, data: str | bytes) -> RSAPrivateKey:
        """Parse a PEM/DER private key."""
        return load_private_key(data)


def generate_keypair(
    bits: int = 2048, e: int = 65537
) -> tuple[RSAPublicKey, RSAPrivateKey]:
    """Generate an RSA key pair using pycryptodome's prime generation.

    Example:
        >>> public, private = generate_keypair(1024)
        >>> public.n == private.n
        True
    """
    if bits < 1024:
        # pycryptodome refuses small moduli, but CTF tests often want 512-bit
        # keys.  These are obviously not production-safe.
        from Crypto.Util.number import getPrime

        p = getPrime(bits // 2)
        q = getPrime(bits - bits // 2)
        n = p * q
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            raise ValueError("e must be coprime to phi(n)")
        d = modinv(e, phi)
        return RSAPublicKey(n, e), RSAPrivateKey(n, e, d, p, q)

    key = _RSA.generate(bits, e=e)
    public = RSAPublicKey(int(key.n), int(key.e))
    private = RSAPrivateKey(int(key.n), int(key.e), int(key.d), int(key.p), int(key.q))
    return public, private


def load_public_key(data: str | bytes) -> RSAPublicKey:
    """Parse a PEM or DER public key, or extract the public part of a private key."""
    try:
        key = _RSA.import_key(data)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("could not parse RSA public key") from exc
    return RSAPublicKey(int(key.n), int(key.e))


def load_private_key(data: str | bytes) -> RSAPrivateKey:
    """Parse a PEM or DER RSA private key."""
    try:
        key = _RSA.import_key(data)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("could not parse RSA private key") from exc
    if not key.has_private():
        raise ValueError("the supplied key does not contain a private exponent")
    return RSAPrivateKey(
        int(key.n),
        int(key.e),
        int(key.d),
        int(key.p) if key.p else None,
        int(key.q) if key.q else None,
    )


def _split_with_private_exponent(n: int, e: int, d: int) -> int:
    """Return a nontrivial factor of ``n`` using ``d``."""
    k = d * e - 1
    if k <= 0 or k % 2:
        raise AttackNotApplicable("ed - 1 is not a positive even number")
    r, t = k, 0
    while r % 2 == 0:
        r //= 2
        t += 1
    for base in range(2, 1000):
        x = pow(base, r, n)
        if x in (1, n - 1):
            continue
        for _ in range(t):
            y = x * x % n
            if y == 1:
                p = gcd(x - 1, n)
                if 1 < p < n:
                    return p
                break
            x = y
    raise AttackNotApplicable("could not recover prime factors from (n, e, d)")


def recover_primes(n: int, e: int, d: int) -> tuple[int, int]:
    """Recover ``p`` and ``q`` from ``(n, e, d)`` using the standard ``ed - 1`` trick.

    Raises:
        AttackNotApplicable: if the factors cannot be recovered (usually because
            the supplied values are inconsistent).
    """
    p = _split_with_private_exponent(n, e, d)
    return p, n // p


def factor_with_private_exponent(n: int, e: int, d: int) -> list[int]:
    """Factor an RSA modulus completely when the private exponent is known.

    The ``ed - 1`` trick splits ``n`` into two nontrivial factors.  Repeating it
    on each composite factor handles multi-prime moduli, which the two-prime
    :func:`recover_primes` helper cannot fully factor.

    Args:
        n: RSA modulus.
        e: Public exponent.
        d: Private exponent.

    Returns:
        Sorted list of the prime factors of ``n``.

    Raises:
        ValueError: if ``n <= 1``.
        AttackNotApplicable: if a factor cannot be recovered, usually because
            ``(e, d)`` are inconsistent with ``n``.

    Example:
        >>> p, q, r = 1009, 1013, 1019
        >>> n = p * q * r
        >>> e = 65537
        >>> d = pow(e, -1, 1008 * 1012 * 1018 // 4)
        >>> factor_with_private_exponent(n, e, d)
        [1009, 1013, 1019]
    """
    if n <= 1:
        raise ValueError("n must be greater than 1")
    factors: list[int] = []
    pending = [n]
    while pending:
        value = pending.pop()
        if is_prime(value):
            factors.append(value)
            continue
        p = _split_with_private_exponent(value, e, d)
        pending.extend((p, value // p))
    return sorted(factors)


def _pow_signed(base: int, exponent: int, modulus: int) -> int:
    if exponent < 0:
        base = modinv(base, modulus)
        exponent = -exponent
    return pow(base, exponent, modulus)


def common_modulus_attack(c1: int, e1: int, c2: int, e2: int, n: int) -> int:
    """Recover ``m`` from two encryptions of the same message under one modulus.

    The attack needs ``gcd(e1, e2) == 1`` so that ``a*e1 + b*e2 == 1`` and
    ``c1**a * c2**b = m (mod n)``.

    Raises:
        AttackNotApplicable: if the exponents share a factor or a ciphertext is
            not invertible (the latter would actually leak a factor of ``n``).

    Example:
        >>> n, e1, e2, m = 3233, 17, 13, 65
        >>> common_modulus_attack(pow(m, e1, n), e1, pow(m, e2, n), e2, n)
        65
    """
    g, a, b = egcd(e1, e2)
    if g != 1:
        raise AttackNotApplicable(
            f"common modulus attack needs coprime exponents, got gcd({e1}, {e2})={g}"
        )
    try:
        return _pow_signed(c1, a, n) * _pow_signed(c2, b, n) % n
    except ValueError as exc:
        raise AttackNotApplicable(
            "a ciphertext is not invertible modulo n; use the factor it leaks instead"
        ) from exc


def batch_gcd(moduli: Sequence[int]) -> dict[int, int]:
    """Find shared prime factors across many RSA moduli.

    For each modulus ``n`` this computes ``gcd(n, product_of_other_moduli)``.
    A nontrivial result reveals a factor that can be used to factor both keys,
    which is the usual "shared prime" CTF setup.

    Args:
        moduli: RSA moduli (positive integers).

    Returns:
        A mapping ``{modulus: shared_factor}`` for moduli with a nontrivial
        shared factor.  Moduli without a leak are omitted.

    Example:
        >>> moduli = [1009 * 1013, 1013 * 1019, 1021 * 1031]
        >>> batch_gcd(moduli)[1009 * 1013]
        1013
    """
    values = [int(value) for value in moduli if int(value) > 1]
    if len(values) < 2:
        return {}
    product = prod(values)
    found: dict[int, int] = {}
    for value in values:
        factor = gcd(value, product // value)
        if 1 < factor < value:
            found[value] = factor
    return found


def small_e_root(
    ciphertext: int | bytes,
    e: int,
    modulus: int | None = None,
) -> int:
    """Recover a plaintext when ``m**e`` did not wrap around the modulus.

    This is the plain small-exponent attack: if ``m**e < n`` then the ciphertext
    is an exact integer power, so an integer root recovers ``m`` without
    factoring ``n``.

    Args:
        ciphertext: Ciphertext integer (or big-endian bytes).
        e: Public exponent.
        modulus: Optional modulus used to verify the recovered root.

    Returns:
        The plaintext integer.

    Raises:
        ValueError: if ``e < 2``.
        AttackNotApplicable: if the ciphertext is not an exact ``e``-th power
            or the recovered root does not match ``modulus``.

    Example:
        >>> small_e_root(42**3, 3)
        42
    """
    if e < 2:
        raise ValueError("e must be at least 2")
    value = to_int(ciphertext)
    if value < 0:
        raise ValueError("ciphertext must be non-negative")
    message, exact = iroot(value, e)
    if not exact:
        raise AttackNotApplicable(
            f"ciphertext is not an exact {e}-th power; m**e probably wrapped "
            "around the modulus"
        )
    if modulus is not None and pow(message, e, modulus) != value % modulus:
        raise AttackNotApplicable(
            "recovered root does not satisfy root**e == ciphertext (mod modulus)"
        )
    return message


def hastad_broadcast(
    ciphertexts: Sequence[int | bytes],
    e: int,
    moduli: Sequence[int],
) -> int:
    """Håstad's broadcast attack for the same small-exponent message.

    Requires at least ``e`` pairwise-coprime moduli.  The combined value is
    exactly ``m**e`` (no modular wraparound), so an exact integer root recovers
    the plaintext.

    Raises:
        AttackNotApplicable: if there are too few moduli, the moduli are not
            pairwise coprime, or the root is not exact.

    Example:
        >>> moduli = [3233, 3299, 3467]
        >>> cts = [pow(42, 3, n) for n in moduli]
        >>> hastad_broadcast(cts, 3, moduli)
        42
    """
    if isinstance(ciphertexts, (int, bytes, bytearray)) or isinstance(moduli, int):
        raise AttackNotApplicable(
            "Hastad needs sequences of ciphertexts and moduli, not single values"
        )
    if len(ciphertexts) != len(moduli):
        raise ValueError("ciphertexts and moduli must have the same length")
    if e <= 0:
        raise ValueError("e must be positive")
    if len(ciphertexts) < e:
        raise AttackNotApplicable(
            f"Hastad needs at least e={e} moduli, got {len(ciphertexts)}"
        )
    used_moduli = list(moduli[:e])
    for i in range(len(used_moduli)):
        for j in range(i):
            if gcd(used_moduli[i], used_moduli[j]) != 1:
                raise AttackNotApplicable("Hastad requires pairwise-coprime moduli")

    values = [to_int(c) for c in ciphertexts[:e]]
    combined, modulus = crt(values, used_moduli)
    message, exact = iroot(combined, e)
    if not exact or pow(message, e, modulus) != combined:
        raise AttackNotApplicable(
            "the e-th root is not exact; the message may be too large "
            "or too few moduli were supplied"
        )
    return message


def _convergents(numerator: int, denominator: int) -> Iterable[tuple[int, int]]:
    terms: list[int] = []
    while denominator:
        quotient, remainder = divmod(numerator, denominator)
        terms.append(quotient)
        numerator, denominator = denominator, remainder
    p_prev, p_cur = 0, 1
    q_prev, q_cur = 1, 0
    for term in terms:
        p_prev, p_cur = p_cur, term * p_cur + p_prev
        q_prev, q_cur = q_cur, term * q_cur + q_prev
        yield p_cur, q_cur


def wiener_attack(e: int, n: int) -> int:
    """Recover a small RSA private exponent ``d`` with Wiener's continued fractions.

    Works when ``d < n**0.25 / 3``.  For a slightly larger range try
    :func:`boneh_durfee` (requires fpylll).

    Raises:
        AttackNotApplicable: if no suitable convergent yields the factors, which
            normally means ``d`` is too large for this attack.

    Example:
        >>> p, q = 1009, 1013
        >>> n, phi = p * q, (p - 1) * (q - 1)
        >>> d = 5
        >>> e = pow(d, -1, phi)
        >>> wiener_attack(e, n) == d
        True
    """
    if n <= 1 or e <= 0:
        raise ValueError("n must be > 1 and e must be positive")
    for k, d in _convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        discriminant = s * s - 4 * n
        if discriminant < 0:
            continue
        root, exact = iroot(discriminant, 2)
        if not exact or (s + root) % 2:
            continue
        p = (s + root) // 2
        q = (s - root) // 2
        if p > 1 and p * q == n:
            return d
    raise AttackNotApplicable(
        "attack not applicable: no small private exponent found "
        "(Wiener covers d < n**0.25 / 3)"
    )


def _lll(matrix: list[list[int]]) -> list[list[int]]:
    try:
        from fpylll import LLL, IntegerMatrix
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise MissingDependencyError(
            "install fermentanyl[lattice] for this attack (fpylll is required)"
        ) from exc
    lattice = IntegerMatrix.from_matrix(matrix)
    LLL.reduction(lattice)
    return [
        [int(lattice[i, j]) for j in range(lattice.ncols)] for i in range(lattice.nrows)
    ]


def boneh_durfee(
    n: int,
    e: int,
    *,
    delta: float = 0.28,
    m: int = 3,
) -> int:
    """Best-effort Boneh-Durfee attack for ``d < n**delta`` (typically 0.292).

    This is a compact Herrmann-May style lattice attack built on fpylll.  Lattice
    attacks are parameter-sensitive: if the default lattice does not find the
    root, try a larger ``m`` or a slightly smaller ``delta``.  The function never
    silently returns a wrong key; it raises when the reduction finds nothing.

    Raises:
        MissingDependencyError: if fpylll is not installed.
        AttackNotApplicable: if the lattice does not yield a valid private key.

    Note:
        Install the optional dependency with ``pip install fermentanyl[lattice]``.
    """
    try:
        import fpylll  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise MissingDependencyError(
            "install fermentanyl[lattice] for this attack (fpylll is required)"
        ) from exc

    import sympy as sp

    if delta <= 0.25 or delta >= 0.5:
        raise ValueError("delta should be between 0.25 and 0.5")
    if m < 1:
        raise ValueError("m must be at least 1")

    x, y = sp.symbols("x y")
    A = (n + 1) // 2
    f = 1 + x * (A + y)
    X = 2 * int(n**delta) + 1
    Y = 2 * isqrt(n) + 1

    # Collect shifts x^i y^j f^k e^(m-k).  This is the plain Coppersmith
    # construction rather than the full Herrmann-May linearization; it is
    # smaller and still succeeds on many CTF-sized instances.
    shifts: list[sp.Expr] = []
    for k in range(m + 1):
        shifts.extend(
            sp.expand(x**i * y**j * f**k * e ** (m - k))
            for i in range(m - k + 1)
            for j in range(m - k - i + 1)
        )

    monomials = sorted(
        {monomial for shift in shifts for monomial in sp.Poly(shift, x, y).monoms()},
        key=lambda mon: (sum(mon), mon),
    )
    rows: list[list[int]] = []
    for shift in shifts:
        poly = sp.Poly(shift, x, y)
        rows.append(
            [int(poly.coeff_monomial(x**i * y**j)) * X**i * Y**j for i, j in monomials]
        )
    reduced = _lll(rows)

    polynomials: list[sp.Expr] = []
    for row in reduced:
        expression = sp.expand(
            sum(
                value * x**i * y**j / (X**i * Y**j)
                for value, (i, j) in zip(row, monomials, strict=True)
            )
        )
        if expression.free_symbols:
            polynomials.append(expression)
        if len(polynomials) >= 2 * m + 4:
            break

    for i in range(len(polynomials)):
        for j in range(i):
            try:
                resultant = sp.resultant(polynomials[i], polynomials[j], y)
            except (sp.PolynomialError, ValueError, TypeError, ZeroDivisionError):
                continue
            resultant = sp.Poly(resultant, x)
            if resultant.degree() <= 0:
                continue
            for x0 in sp.roots(resultant):
                if not x0.is_Integer or x0 <= 0:
                    continue
                # Recover y from one of the polynomials for this x0.
                univariate = sp.Poly(polynomials[j].subs(x, x0), y)
                for y0 in sp.roots(univariate):
                    if not y0.is_Integer:
                        continue
                    if int(f.subs({x: x0, y: y0})) % e:
                        continue
                    x_int, y_int = int(x0), int(y0)
                    if x_int % 2:
                        continue
                    k = x_int // 2
                    if k == 0:
                        continue
                    phi = n + 1 + 2 * y_int
                    if phi <= 0:
                        continue
                    try:
                        d = modinv(e, phi)
                    except ValueError:
                        continue
                    if pow(pow(2, e, n), d, n) == 2:
                        return d
    raise AttackNotApplicable(
        "Boneh-Durfee lattice did not find a small root; "
        "try a larger m or a smaller delta"
    )


def small_private_exponent_attack(e: int, n: int) -> int:
    """Try Wiener, then Boneh-Durfee, to recover a small private exponent.

    Raises:
        AttackNotApplicable: if neither attack applies (or fpylll is missing and
            Wiener is not enough).
    """
    try:
        return wiener_attack(e, n)
    except AttackNotApplicable as wiener_error:
        try:
            return boneh_durfee(n, e)
        except MissingDependencyError:
            raise AttackNotApplicable(
                "Wiener failed and Boneh-Durfee needs fpylll: "
                "install fermentanyl[lattice]"
            ) from wiener_error
        except AttackNotApplicable:
            raise AttackNotApplicable(
                "attack not applicable: private exponent is too large for Wiener "
                "and Boneh-Durfee found no small root"
            ) from wiener_error


def fermat_factor(n: int, *, max_iterations: int = 1_000_000) -> tuple[int, int]:
    """Fermat factorization for ``n`` with close prime factors.

    Iterates ``a = ceil(sqrt(n))`` until ``a*a - n`` is a square.  Good when
    ``|p - q|`` is small; hopeless for balanced random RSA primes.

    Returns:
        ``(p, q)`` with ``p <= q``.

    Raises:
        AttackNotApplicable: if no factor is found within ``max_iterations``.

    Example:
        >>> fermat_factor(1009 * 1013)
        (1009, 1013)
    """
    if n < 4:
        raise ValueError("n must be at least 4")
    if n % 2 == 0:
        return 2, n // 2
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iterations):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and p * q == n:
                return (p, q) if p <= q else (q, p)
        a += 1
    raise AttackNotApplicable(
        "Fermat factorization did not converge; the factors are not close enough"
    )


def close_prime_factor(n: int, *, max_iterations: int = 1_000_000) -> tuple[int, int]:
    """Alias for :func:`fermat_factor` with a close-prime-specific error message."""
    try:
        return fermat_factor(n, max_iterations=max_iterations)
    except AttackNotApplicable as exc:
        raise AttackNotApplicable(
            "close-prime factorization failed: the prime factors are too far apart"
        ) from exc


def _poly_trim(poly: list[int]) -> list[int]:
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    return poly


def _poly_mod(dividend: list[int], divisor: list[int], modulus: int) -> list[int]:
    result = dividend[:]
    inverse = modinv(divisor[-1], modulus)
    while len(result) >= len(divisor) and not (len(result) == 1 and result[0] == 0):
        coefficient = result[-1] * inverse % modulus
        shift = len(result) - len(divisor)
        for index, value in enumerate(divisor):
            result[index + shift] = (
                result[index + shift] - coefficient * value
            ) % modulus
        _poly_trim(result)
    return result


def _poly_gcd(left: list[int], right: list[int], modulus: int) -> list[int]:
    left = _poly_trim(left[:])
    right = _poly_trim(right[:])
    while not (len(right) == 1 and right[0] == 0):
        left, right = right, _poly_mod(left, right, modulus)
    if left[-1] == 0:
        raise ValueError("zero polynomial has no monic gcd")
    inverse = modinv(left[-1], modulus)
    return [(coefficient * inverse) % modulus for coefficient in left]


def franklin_reiter(
    ciphertext1: int,
    ciphertext2: int,
    e: int,
    n: int,
    *,
    a: int = 1,
    b: int = 1,
) -> int:
    """Recover ``m`` from two related RSA messages ``m`` and ``a*m + b``.

    Franklin-Reiter applies when the same modulus encrypts two messages with a
    known affine relation and a small exponent.  The two polynomials
    ``x**e - c1`` and ``(a*x + b)**e - c2`` share the root ``m``; their
    polynomial gcd is linear over ``Z_n`` in the usual case.

    Args:
        ciphertext1: Encryption of ``m``.
        ciphertext2: Encryption of ``a*m + b (mod n)``.
        e: Public exponent (small, typically 3).
        n: RSA modulus.
        a: Multiplier in the message relation (default 1).
        b: Addend in the message relation (default 1).

    Returns:
        The plaintext integer ``m``.

    Raises:
        ValueError: if ``e < 2`` or ``a == 0 (mod n)``.
        AttackNotApplicable: if the polynomials do not yield a unique root or
            the recovered value fails verification.

    Example:
        >>> n, e, m = 3233, 3, 42
        >>> franklin_reiter(pow(m, e, n), pow(m + 1, e, n), e, n)
        42
    """
    if e < 2:
        raise ValueError("e must be at least 2")
    if a % n == 0:
        raise ValueError("a must be non-zero modulo n")
    c1, c2 = ciphertext1 % n, ciphertext2 % n

    first = [(-c1) % n] + [0] * (e - 1) + [1]
    second = [comb(e, k) * pow(a, k, n) * pow(b, e - k, n) % n for k in range(e + 1)]
    second[0] = (second[0] - c2) % n

    try:
        common = _poly_gcd(first, second, n)
    except ValueError as exc:
        raise AttackNotApplicable(
            "polynomial gcd failed; the related-message preconditions are not met"
        ) from exc
    if len(common) != 2:
        raise AttackNotApplicable(
            "related-message polynomials do not share a unique linear root"
        )
    try:
        message = (-common[0] * modinv(common[1], n)) % n
    except ValueError as exc:
        raise AttackNotApplicable(
            "leading coefficient is not invertible modulo n"
        ) from exc

    if pow(message, e, n) != c1:
        raise AttackNotApplicable("recovered root does not match the first ciphertext")
    if pow((a * message + b) % n, e, n) != c2:
        raise AttackNotApplicable("recovered root does not match the second ciphertext")
    return message


def _primes_up_to(limit: int) -> list[int]:
    if limit < 2:
        return []
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for value in range(2, isqrt(limit) + 1):
        if sieve[value]:
            start = value * value
            sieve[start : limit + 1 : value] = b"\x00" * ((limit - start) // value + 1)
    return [value for value in range(2, limit + 1) if sieve[value]]


def pollard_p_minus_1(
    n: int,
    *,
    bound: int = 100_000,
    base: int = 2,
) -> int:
    """Pollard's p-1 factorization for a factor with smooth ``p - 1``.

    Stage one raises ``base`` to every prime power up to ``bound``.  If a prime
    factor ``p`` of ``n`` has a ``p - 1`` that is ``bound``-smooth, then the
    accumulated exponent is a multiple of ``p - 1`` and ``gcd(a - 1, n)``
    reveals ``p``.

    Args:
        n: Composite integer to factor.
        bound: Smoothness bound for stage one.
        base: Initial base; a few nearby bases are tried automatically.

    Returns:
        A nontrivial factor of ``n``.

    Raises:
        ValueError: if ``n < 4`` or ``bound < 2``.
        AttackNotApplicable: if no factor is found within the base attempts.

    Example:
        >>> pollard_p_minus_1(1009 * 1013, bound=20)
        1009
    """
    if n < 4:
        raise ValueError("n must be at least 4")
    if bound < 2:
        raise ValueError("bound must be at least 2")
    if n % 2 == 0:
        return 2
    primes = _primes_up_to(bound)
    for attempt in range(5):
        value = (base + attempt) % n
        if value in (0, 1):
            continue
        for prime in primes:
            power = prime
            while power <= bound:
                value = pow(value, power, n)
                power *= prime
            factor = gcd(value - 1, n)
            if 1 < factor < n:
                return factor
            if factor == n:
                break
    raise AttackNotApplicable(
        "Pollard p-1 found no factor; try a larger bound or a different base"
    )


def _lucas_v_pair(p: int, k: int, modulus: int) -> tuple[int, int]:
    """Return ``(V_k(p), V_{k+1}(p))`` for the Lucas sequence with ``Q = 1``."""
    p %= modulus
    if k == 0:
        return 2 % modulus, p
    if k == 1:
        return p, (p * p - 2) % modulus
    left, right = _lucas_v_pair(p, k // 2, modulus)
    even = (left * left - 2) % modulus
    odd = (left * right - p) % modulus
    if k % 2 == 0:
        return even, odd
    return odd, (right * right - 2) % modulus


def williams_p_plus_1(
    n: int,
    *,
    bound: int = 100_000,
    base: int = 3,
) -> int:
    """Williams' p+1 factorization for a factor with smooth ``p + 1``.

    This is the Lucas-sequence analogue of Pollard p-1.  It is useful when
    ``p - 1`` has a large prime factor but ``p + 1`` is smooth.

    Args:
        n: Composite integer to factor.
        bound: Smoothness bound for the prime powers.
        base: Lucas sequence parameter ``P``; nearby values are retried.

    Returns:
        A nontrivial factor of ``n``.

    Raises:
        ValueError: if ``n < 4`` or ``bound < 2``.
        AttackNotApplicable: if no factor is found within the base attempts.

    Example:
        >>> williams_p_plus_1(1009 * 1013, bound=101)
        1009
    """
    if n < 4:
        raise ValueError("n must be at least 4")
    if bound < 2:
        raise ValueError("bound must be at least 2")
    if n % 2 == 0:
        return 2
    primes = _primes_up_to(bound)
    for attempt in range(5):
        value = (base + attempt) % n
        if value in (0, 1):
            continue
        for prime in primes:
            power = prime
            while power <= bound:
                value = _lucas_v_pair(value, power, n)[0]
                power *= prime
            factor = gcd(value - 2, n)
            if 1 < factor < n:
                return factor
            if factor == n:
                break
    raise AttackNotApplicable(
        "Williams p+1 found no factor; try a larger bound or a different base"
    )


def crt_fault_attack(
    n: int,
    e: int,
    message: int | bytes | str,
    faulty_signature: int,
    correct_signature: int | None = None,
) -> tuple[int, int]:
    """Recover a factor of ``n`` from a faulty CRT signature.

    A single faulty signature ``s`` satisfies ``s**e != m (mod n)`` but the error
    is divisible by one prime factor, so ``gcd(s**e - m, n)`` reveals it.  If a
    correct signature is also available, ``gcd(s_faulty - s_correct, n)`` is used
    instead.

    Returns:
        ``(p, q)``.

    Raises:
        AttackNotApplicable: if the signatures do not leak a nontrivial factor.

    Example:
        >>> p, q, e = 1009, 1013, 65537
        >>> n = p * q
        >>> m = 12345
        >>> faulty = pow(m, pow(e, -1, p - 1), p)  # wrong modulus on purpose
        >>> crt_fault_attack(n, e, m, faulty)  # doctest: +SKIP
        ...
    """
    if correct_signature is not None:
        difference = faulty_signature - correct_signature
    else:
        representative = message if isinstance(message, int) else to_int(message)
        difference = pow(faulty_signature, e, n) - representative
    factor = gcd(difference, n)
    if factor in (1, n):
        raise AttackNotApplicable(
            "signature does not leak a factor (difference is coprime to n or zero)"
        )
    other = n // factor
    return (factor, other) if factor <= other else (other, factor)


def pkcs1_v15_pad(
    message: bytes | str,
    length: int,
    *,
    randbytes: Callable[[int], bytes] = os.urandom,
) -> bytes:
    """PKCS#1 v1.5 type-2 padding used by the Bleichenbacher oracle.

    Args:
        message: Payload.
        length: Modulus length in bytes.
        randbytes: Injectable randomness source, mainly for tests.

    Example:
        >>> padded = pkcs1_v15_pad(b"hi", 16, randbytes=lambda n: b"\\x01" * n)
        >>> pkcs1_v15_unpad(padded)
        b'hi'
    """
    payload = to_bytes(message)
    if length < 11:
        raise ValueError("modulus length must be at least 11 bytes")
    if len(payload) > length - 11:
        raise ValueError("message too long for PKCS#1 v1.5 padding")
    padding_length = length - len(payload) - 3
    padding = b""
    for _ in range(1000):
        if len(padding) >= padding_length:
            break
        chunk = randbytes(padding_length - len(padding) + 8)
        padding += bytes(byte for byte in chunk if byte != 0)
    else:
        raise ValueError("randbytes did not supply enough non-zero padding bytes")
    return b"\x00\x02" + padding[:padding_length] + b"\x00" + payload


def pkcs1_v15_unpad(data: bytes | str) -> bytes:
    """Remove PKCS#1 v1.5 type-2 padding.

    Raises:
        ValueError: if the block is not a valid padded type-2 block.
    """
    raw = to_bytes(data)
    if len(raw) < 11 or raw[:2] != b"\x00\x02":
        raise ValueError("not a PKCS#1 v1.5 type-2 block")
    separator = raw.find(b"\x00", 2)
    if separator < 10:
        raise ValueError("invalid PKCS#1 v1.5 padding")
    return raw[separator + 1 :]


def _ceil_div(a: int, b: int) -> int:
    return -(-a // b)


def bleichenbacher_attack(
    ciphertext: int | bytes,
    e: int,
    n: int,
    oracle: Callable[[int], bool],
    *,
    max_iterations: int = 1_000_000,
) -> int:
    """Bleichenbacher's PKCS#1 v1.5 padding-oracle attack.

    ``oracle(c)`` must return true when ``c`` decrypts to a block starting with
    ``00 02``.  The callback receives the integer ciphertext representative, so a
    live challenge wrapper is usually a one-liner around a socket exchange.

    Returns:
        The plaintext integer ``m``.

    Raises:
        OracleError: if the search stalls or exceeds ``max_iterations``.

    Example:
        >>> n, e = 3233, 17
        >>> m = int.from_bytes(b"\\x00\\x02" + b"\\x01" * 6 + b"\\x00hi", "big")
        >>> c = pow(m, e, n)
        >>> def oracle(x):
        ...     return pow(x, 17, n) == m
        >>> bleichenbacher_attack(c, e, n, oracle)  # doctest: +SKIP
        ...
    """
    c = to_int(ciphertext)
    k = (n.bit_length() + 7) // 8
    B = 1 << (8 * (k - 2))
    if not 0 <= c < n:
        raise ValueError("ciphertext must be in [0, n)")

    s = max(1, _ceil_div(n, 3 * B))
    for _ in range(max_iterations):
        if oracle(c * pow(s, e, n) % n):
            break
        s += 1
    else:
        raise OracleError("oracle never accepted the initial s search")

    intervals = [(2 * B, 3 * B - 1)]
    for _ in range(max_iterations):
        if len(intervals) == 1 and intervals[0][0] == intervals[0][1]:
            return intervals[0][0]

        if len(intervals) == 1:
            a, b = intervals[0]
            r = _ceil_div(2 * (b * s - 2 * B), n)
            while True:
                s = _ceil_div(2 * B + r * n, b)
                if oracle(c * pow(s, e, n) % n):
                    break
                r += 1
        else:
            s += 1
            while not oracle(c * pow(s, e, n) % n):
                s += 1

        new_intervals: list[tuple[int, int]] = []
        for a, b in intervals:
            r_min = _ceil_div(a * s - 3 * B + 1, n)
            r_max = (b * s - 2 * B) // n
            for r in range(r_min, r_max + 1):
                low = max(a, _ceil_div(2 * B + r * n, s))
                high = min(b, (3 * B - 1 + r * n) // s)
                if low <= high:
                    new_intervals.append((low, high))
        if not new_intervals:
            raise OracleError("padding oracle returned inconsistent results")
        intervals = new_intervals
    raise OracleError("Bleichenbacher attack exceeded the iteration limit")


def lsb_oracle_attack(
    ciphertext: int | bytes,
    e: int,
    n: int,
    oracle: Callable[[int], int | bool],
    *,
    iterations: int | None = None,
) -> int:
    """Recover ``m`` from an oracle that leaks the least significant bit of ``m``.

    ``oracle(c)`` may return ``0``/``1`` or ``False``/``True``.  The attack
    multiplies the ciphertext by ``2**e`` each round and binary-searches the
    plaintext interval.

    Returns:
        The plaintext integer.

    Example:
        >>> n, e, m = 3233, 17, 65
        >>> d = pow(e, -1, 3120)
        >>> c = pow(m, e, n)
        >>> lsb_oracle_attack(c, e, n, lambda x: pow(x, d, n) & 1, iterations=12)
        65
    """
    c = to_int(ciphertext)
    if not 0 <= c < n:
        raise ValueError("ciphertext must be in [0, n)")
    rounds = iterations if iterations is not None else n.bit_length()
    factor = pow(2, e, n)
    prefix = 0
    for _ in range(rounds):
        c = c * factor % n
        # The oracle returns the next binary digit of m/n.  Build the prefix
        # q = floor(2**rounds * m / n) exactly, then invert the scaling.
        prefix = (prefix << 1) | (int(oracle(c)) & 1)
    scale = 1 << rounds
    return _ceil_div(n * prefix, scale)


def known_phi(n: int, phi: int) -> tuple[int, int]:
    """Recover the RSA primes from ``n`` and ``phi(n)``.

    Solves ``x**2 - (n - phi + 1) * x + n = 0``: the discriminant must be a
    perfect square for the modulus to have exactly two prime factors.

    Raises:
        AttackNotApplicable: if the discriminant is not a perfect square or the
            recovered factors do not multiply to ``n``.

    Example:
        >>> known_phi(3233, 3120)
        (53, 61)
    """
    total = n - phi + 1
    discriminant = total * total - 4 * n
    if discriminant < 0:
        raise AttackNotApplicable("phi is too large for this modulus")
    root = isqrt(discriminant)
    if root * root != discriminant:
        raise AttackNotApplicable("n - phi + 1 squared minus 4n is not a square")
    p, q = (total + root) // 2, (total - root) // 2
    if p <= 1 or q <= 1 or p * q != n or (p - 1) * (q - 1) != phi:
        raise AttackNotApplicable("recovered factors are inconsistent with phi")
    return (p, q) if p <= q else (q, p)


def known_private_crt_exponent(
    n: int,
    e: int,
    dp: int,
    dq: int | None = None,
) -> tuple[int, int]:
    """Factor ``n`` from a leaked CRT exponent ``dp = d mod (p - 1)``.

    Since ``e * dp - 1`` is a multiple ``k * (p - 1)`` with ``1 <= k < e``, all
    small ``k`` can be tried.  When ``dq`` is also leaked the same search is
    applied to ``q`` and the results are cross-checked.

    Raises:
        AttackNotApplicable: if no candidate divides ``n``.

    Example:
        >>> d = pow(17, -1, 3120)
        >>> known_private_crt_exponent(3233, 17, d % 60)
        (53, 61)
    """
    if e < 2:
        raise ValueError("e must be at least 2")
    p = _factor_from_crt_exponent(n, e, dp)
    q = _factor_from_crt_exponent(n, e, dq) if dq is not None else None
    if p is None or (q is not None and p == q):
        raise AttackNotApplicable("leaked CRT exponent does not reveal a factor")
    if q is None:
        q = n // p
    if p * q != n or p in (1, n) or q in (1, n):
        raise AttackNotApplicable("leaked CRT exponent does not reveal a factor")
    return (p, q) if p <= q else (q, p)


def _factor_from_crt_exponent(n: int, e: int, exponent: int) -> int | None:
    if exponent <= 0:
        return None
    multiple = e * exponent - 1
    for k in range(1, int(e)):
        if multiple % k:
            continue
        candidate = multiple // k + 1
        if 1 < candidate < n and n % candidate == 0:
            return candidate
    return None


def factor_with_known_bits(
    n: int,
    p_high: int,
    unknown_bits: int,
    *,
    m: int | None = None,
    t: int | None = None,
) -> tuple[int, int]:
    """Factor ``n`` when the high bits of one prime are known.

    The unknown low bits are written ``p = (p_high << unknown_bits) + x`` and
    Coppersmith's method (via :mod:`fermentanyl.lattice`) finds the small root
    ``x`` of ``p_high << unknown_bits + x == 0 (mod p)``.

    The number of unknown bits must be below roughly a quarter of the bit length
    of ``n`` (the usual Coppersmith bound for a balanced semiprime).

    Args:
        n: RSA modulus.
        p_high: The known high bits of ``p`` (the value of ``p >> unknown_bits``).
        unknown_bits: How many low bits are unknown.
        m: Optional Coppersmith lattice parameter (larger = slower, more slack).
        t: Optional number of extra shifts.

    Returns:
        Sorted ``(p, q)``.

    Raises:
        MissingDependencyError: if fpylll is not installed.
        AttackNotApplicable: if the lattice does not recover a factor.

    Note:
        This is the standard "partial key exposure" variant where the leak is a
        run of high bits of one prime.  Requires fpylll
        (``pip install "fermentanyl[lattice]"``).
    """
    from .lattice import coppersmith

    if n < 4 or p_high < 0:
        raise ValueError("n must be composite and p_high non-negative")
    if unknown_bits < 1:
        raise ValueError("unknown_bits must be at least 1")
    if p_high << unknown_bits >= n:
        raise AttackNotApplicable("known high bits exceed the modulus")
    constant = p_high << unknown_bits
    roots = coppersmith([constant % n, 1], n, 1 << unknown_bits, beta=0.5, m=m, t=t)
    for root in roots:
        candidate = constant + root
        if 1 < candidate < n and n % candidate == 0:
            other = n // candidate
            return (candidate, other) if candidate <= other else (other, candidate)
    raise AttackNotApplicable(
        "Coppersmith did not recover the missing bits; try more known bits or larger m"
    )


_DIGEST_INFO: dict[str, bytes] = {
    "md5": bytes.fromhex("3020300c06082a864886f70d020505000410"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def small_e_signature_forgery(
    message: bytes | str,
    n: int,
    *,
    e: int = 3,
    hash_name: str = "sha256",
    ff_bytes: int = 8,
) -> int:
    """Forge an RSA signature for ``e = 3`` against a lax PKCS#1 v1.5 verifier.

    The attack, from Bleichenbacher's 2006 note, targets verifiers that only
    check that the decrypted block starts with ``00 01 FF..FF 00`` and contains
    the digest somewhere, instead of parsing the ASN.1 ``DigestInfo`` exactly at
    the end of the block.

    The forged block is placed at the top of the modulus-sized string, padded
    with enough zero bytes that taking the integer cube root only perturbs the
    padding.  This requires a modulus large enough for the padding plus digest
    to fit in a quarter of its bytes (roughly 1536 bits or more for SHA-256).

    Args:
        message: The message to sign.
        n: The public modulus (only its size is used by the forgery).
        e: Public exponent; only ``e = 3`` is supported.
        hash_name: Any name accepted by :mod:`hashlib` and present in the
            built-in ``DigestInfo`` table.
        ff_bytes: Number of ``0xFF`` bytes in the PKCS#1 padding.

    Returns:
        A signature integer ``s`` such that ``s**3`` (without modular
        reduction) starts with the PKCS#1 v1.5 prefix and contains the digest.

    Raises:
        ValueError: if ``e != 3`` or the hash is unsupported.
        AttackNotApplicable: if the modulus is too small for the construction.

    Example:
        >>> import hashlib
        >>> n = 1 << 2047
        >>> signature = small_e_signature_forgery(b"hi", n)
        >>> hashlib.sha256(b"hi").digest() in pow(signature, 3, n).to_bytes(256, "big")
        True
    """
    if e != 3:
        raise ValueError("this forgery only supports e == 3")
    if hash_name not in _DIGEST_INFO:
        raise ValueError(f"unsupported hash {hash_name!r}")
    if ff_bytes < 1:
        raise ValueError("ff_bytes must be positive")
    digest = hashlib.new(hash_name, to_bytes(message)).digest()
    prefix = b"\x00\x01" + b"\xff" * ff_bytes + b"\x00"
    block = prefix + _DIGEST_INFO[hash_name] + digest
    size = (n.bit_length() + 7) // 8
    slack = size - len(block)
    if 3 * len(block) >= size:
        raise AttackNotApplicable(
            "modulus is too small for this forgery; the padding-plus-digest "
            "block must fit in a third of the modulus"
        )
    value = int.from_bytes(block, "big") << (8 * slack)
    root, exact = iroot(value, 3)
    signature = root if exact else root + 1
    forged = signature**3
    if forged >= n:
        raise AttackNotApplicable("forged cube exceeds the modulus")
    data = forged.to_bytes(size, "big")
    if not data.startswith(prefix) or digest not in data:
        raise AttackNotApplicable("cube root did not preserve the padded digest")
    return signature


def pollard_rho(n: int, *, max_iterations: int = 1_000_000) -> int:
    """Return a non-trivial factor of ``n`` with Pollard's rho (Brent variant).

    Useful for moduli with a small factor after trial division fails.  The
    function retries with different polynomial constants and never returns a
    trivial factor.

    Raises:
        AttackNotApplicable: if no factor is found within ``max_iterations``.

    Example:
        >>> factor = pollard_rho(101 * 103)
        >>> sorted((factor, 101 * 103 // factor))
        [101, 103]
    """
    if n < 4:
        raise ValueError("n must be at least 4")
    if n % 2 == 0:
        return 2
    for constant in range(1, 32):
        factor = _brent_rho(n, constant, max_iterations)
        if factor is not None and 1 < factor < n:
            return factor
    raise AttackNotApplicable(
        f"Pollard rho found no factor within {max_iterations} iterations"
    )


def _brent_rho(n: int, constant: int, max_iterations: int) -> int | None:
    y, r, q = 2, 1, 1
    g = 1
    x = ys = 2
    steps = 0
    while g == 1 and steps < max_iterations:
        x = y
        for _ in range(r):
            y = (y * y + constant) % n
        k = 0
        while k < r and g == 1:
            ys = y
            for _ in range(min(128, r - k)):
                y = (y * y + constant) % n
                q = q * abs(x - y) % n
                steps += 1
            g = gcd(q, n)
            k += 128
        r *= 2
    if g == n:
        g = 1
        y = ys
        while g == 1 and steps < 2 * max_iterations:
            y = (y * y + constant) % n
            g = gcd(abs(x - y), n)
            steps += 1
    return g if g != n else None


def ecm_factor(n: int) -> tuple[int, int]:
    """Split ``n`` with the ECM/quadratic-sieve engine in python-flint.

    Args:
        n: Composite integer.

    Returns:
        Sorted ``(p, q)`` with ``p * q == n``.

    Raises:
        MissingDependencyError: if python-flint is not installed.
        AttackNotApplicable: if ``n`` is prime or flint cannot split it.

    Note:
        Requires python-flint (``pip install "fermentanyl[flint]"``).  ECM is
        practical when ``n`` has a factor of up to about 60 bits; a hard
        semiprime with two large factors is not going to finish.
    """
    try:
        import flint
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise MissingDependencyError(
            "ECM factorisation needs python-flint; install it with "
            '`pip install "fermentanyl[flint]"`'
        ) from exc
    if n < 4:
        raise ValueError("n must be at least 4")
    try:
        factors = flint.fmpz(n).factor()
    except Exception as exc:  # pragma: no cover - flint raises RuntimeError
        raise AttackNotApplicable(f"flint could not factor n: {exc}") from exc
    if not factors:
        raise AttackNotApplicable("flint returned no factors")
    factor = int(factors[0][0])
    if factor in (1, n):
        raise AttackNotApplicable("flint did not find a non-trivial factor")
    other = n // factor
    return (factor, other) if factor <= other else (other, factor)


_ROCA_PRIMES = (
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
    43,
    47,
    53,
    59,
)


def roca_detect(n: int, *, primes: Sequence[int] = _ROCA_PRIMES) -> bool:
    """Detect the ROCA (CVE-2017-15361) fingerprint in an RSA modulus.

    Infineon-generated primes have the form ``p = k * M + 65537**a mod M`` where
    ``M`` is a product of the first small primes.  Consequently ``n mod p_i``
    lies in the subgroup generated by ``65537`` for every prime factor ``p_i``
    of ``M``.  Checking a handful of small primes is enough to reject normal
    keys; a ``True`` result is a strong hint, not a proof of vulnerability.

    Args:
        n: RSA modulus.
        primes: Small primes used as fingerprints.

    Returns:
        ``True`` when every residue is in ``<65537>`` modulo the tested primes.

    Example:
        >>> roca_detect(3233)
        False
    """
    if n <= 1:
        raise ValueError("n must be greater than 1")
    for prime in primes:
        if prime < 3:
            continue
        residue = n % prime
        if residue == 0:
            continue
        if not _in_generated_subgroup(residue, 65537, prime):
            return False
    return True


def _in_generated_subgroup(value: int, generator: int, prime: int) -> bool:
    current = 1
    for _ in range(prime):
        if current == value:
            return True
        current = current * generator % prime
        if current == 1:
            break
    return current == value


def rabin_encrypt(message: int, n: int) -> int:
    """Rabin encryption: ``c = m**2 mod n``.

    Example:
        >>> rabin_encrypt(42, 3233)
        1764
    """
    if not 0 <= message < n:
        raise ValueError("message must be in [0, n)")
    return message * message % n


def rabin_decrypt(ciphertext: int, p: int, q: int) -> list[int]:
    """All four Rabin square roots of ``ciphertext`` modulo ``p * q``.

    Args:
        ciphertext: ``m**2 mod n``.
        p: First prime factor.
        q: Second prime factor.

    Returns:
        Sorted distinct roots modulo ``p * q``.

    Raises:
        AttackNotApplicable: if ``ciphertext`` has no root modulo ``p`` or ``q``.

    Example:
        >>> 42 in rabin_decrypt(rabin_encrypt(42, 3233), 61, 53)
        True
    """
    from .numtheory import modular_sqrt

    if p == q or p <= 1 or q <= 1:
        raise ValueError("p and q must be distinct primes")
    n = p * q
    if not 0 <= ciphertext < n:
        raise ValueError("ciphertext must be in [0, n)")
    try:
        root_p = modular_sqrt(ciphertext % p, p)
        root_q = modular_sqrt(ciphertext % q, q)
    except ValueError as exc:
        raise AttackNotApplicable("ciphertext is not a square modulo p or q") from exc
    roots = {
        crt([a, b], [p, q])[0]
        for a in (root_p, (-root_p) % p)
        for b in (root_q, (-root_q) % q)
    }
    return sorted(roots)


def paillier_keygen(bits: int = 1024) -> tuple[int, int, int, int]:
    """Generate a Paillier key.

    Returns:
        ``(n, g, lam, mu)`` where ``n = p * q``, ``g = n + 1``,
        ``lam = lcm(p - 1, q - 1)`` and ``mu = lam**-1 mod n``.

    Example:
        >>> n, g, lam, mu = paillier_keygen(256)
        >>> paillier_decrypt(paillier_encrypt(7, n, g, r=1), n, lam, mu)
        7
    """
    public, private = generate_keypair(bits)
    n = public.n
    if private.p is None or private.q is None:  # pragma: no cover - always set
        raise ValueError("key generation did not expose the prime factors")
    lam = lcm(private.p - 1, private.q - 1)
    g = n + 1
    mu = modinv(lam, n)
    return n, g, lam, mu


def paillier_encrypt(
    message: int,
    n: int,
    g: int | None = None,
    *,
    r: int | None = None,
) -> int:
    """Paillier encryption of ``message`` in ``[0, n)``.

    ``r`` may be fixed (for tests); otherwise a fresh random unit is used.
    """
    if not 0 <= message < n:
        raise ValueError("message must be in [0, n)")
    modulus = n * n
    g = n + 1 if g is None else g
    while r is None:
        candidate = secrets.randbelow(n - 1) + 1
        if gcd(candidate, n) == 1:
            r = candidate
    if not 1 <= r < n or gcd(r, n) != 1:
        raise ValueError("r must be a unit modulo n")
    return pow(g, message, modulus) * pow(r, n, modulus) % modulus


def paillier_decrypt(ciphertext: int, n: int, lam: int, mu: int) -> int:
    """Paillier decryption with the private values ``(lam, mu)``."""
    modulus = n * n
    if not 0 <= ciphertext < modulus:
        raise ValueError("ciphertext must be in [0, n**2)")
    value = pow(ciphertext, lam, modulus)
    return ((value - 1) // n) * mu % n
