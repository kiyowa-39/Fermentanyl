"""Elliptic curve arithmetic, ECDSA, weakness checks and classic attacks."""

from __future__ import annotations

import hashlib
import math
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from sympy import factorint as _sympy_factorint

from .errors import AttackNotApplicable, OracleError
from .numtheory import crt, dlog_bsgs, is_prime, modinv, modular_sqrt
from .utils import to_bytes

__all__ = [
    "P256",
    "P256_G",
    "P256_N",
    "SECP256K1",
    "SECP256K1_G",
    "SECP256K1_N",
    "EllipticCurve",
    "Point",
    "check_curve_weaknesses",
    "ec_dlog_bsgs",
    "ecdsa_hash",
    "ecdsa_known_nonce",
    "ecdsa_nonce_reuse",
    "ecdsa_sign",
    "ecdsa_verify",
    "invalid_curve_attack",
    "invalid_curve_for_point",
    "montgomery_point_to_weierstrass",
    "montgomery_to_twisted_edwards",
    "montgomery_to_weierstrass",
    "mov_attack",
    "pohlig_hellman_ecc",
    "singular_curve_dlog",
    "small_subgroup_attack",
    "smart_attack",
    "twisted_edwards_to_montgomery",
    "weierstrass_to_montgomery",
]


@dataclass(frozen=True)
class EllipticCurve:
    """Short Weierstrass elliptic curve ``y^2 = x^3 + a*x + b (mod p)``.

    Example:
        >>> curve = EllipticCurve(p=97, a=2, b=3)
        >>> P = curve.point(3, 6)
        >>> P + P == 2 * P
        True
    """

    p: int
    a: int
    b: int

    def __post_init__(self) -> None:
        if self.p <= 2:
            raise ValueError("curve prime p must be > 2")
        object.__setattr__(self, "a", self.a % self.p)
        object.__setattr__(self, "b", self.b % self.p)

    @property
    def infinity(self) -> Point:
        """The identity element (point at infinity)."""
        return Point(None, None, self, _check=False)

    def is_on_curve(self, x: int, y: int) -> bool:
        """Return ``True`` if ``(x, y)`` satisfies the curve equation modulo ``p``."""
        p = self.p
        x %= p
        y %= p
        return (y * y - (x * x * x + self.a * x + self.b)) % p == 0

    def point(self, x: int, y: int, *, check: bool = True) -> Point:
        """Construct a :class:`Point` on this curve."""
        return Point(x % self.p, y % self.p, self, _check=check)

    def lift_x(self, x: int) -> tuple[Point, Point]:
        """Return both curve points with x-coordinate ``x``, or raise ``ValueError``."""
        x %= self.p
        rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
        y = modular_sqrt(rhs, self.p)
        p1 = self.point(x, y)
        p2 = self.point(x, (self.p - y) % self.p)
        return (p1, p2) if y <= (self.p - y) % self.p else (p2, p1)

    def discriminant(self) -> int:
        """Return the curve discriminant ``-16 * (4*a^3 + 27*b^2) mod p``."""
        return (
            -16 * (4 * pow(self.a, 3, self.p) + 27 * pow(self.b, 2, self.p))
        ) % self.p

    def is_singular(self) -> bool:
        """Return ``True`` when the discriminant is zero modulo ``p``."""
        return self.discriminant() == 0

    def j_invariant(self) -> int:
        """Return the j-invariant of a non-singular curve."""
        denom = (4 * pow(self.a, 3, self.p) + 27 * pow(self.b, 2, self.p)) % self.p
        if denom == 0:
            raise ValueError("singular curves do not have a finite j-invariant")
        num = (1728 * 4 * pow(self.a, 3, self.p)) % self.p
        return num * modinv(denom, self.p) % self.p


@dataclass(frozen=True)
class Point:
    """A point on an :class:`EllipticCurve` (``x=y=None`` is the point at infinity)."""

    x: int | None
    y: int | None
    curve: EllipticCurve
    _check: bool = True

    def __post_init__(self) -> None:
        if (self.x is None) != (self.y is None):
            raise ValueError("point at infinity requires both x and y to be None")
        if self.x is not None and self.y is not None:
            x = self.x % self.curve.p
            y = self.y % self.curve.p
            object.__setattr__(self, "x", x)
            object.__setattr__(self, "y", y)
            if self._check and not self.curve.is_on_curve(x, y):
                raise ValueError(f"point ({x}, {y}) is not on {self.curve}")

    @property
    def is_infinity(self) -> bool:
        """Whether this point is the identity element."""
        return self.x is None

    def __bool__(self) -> bool:
        return not self.is_infinity

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return NotImplemented
        return self.curve == other.curve and self.x == other.x and self.y == other.y

    def __hash__(self) -> int:
        return hash((self.curve, self.x, self.y))

    def __neg__(self) -> Point:
        if self.is_infinity:
            return self
        assert self.x is not None and self.y is not None
        return Point(self.x, (-self.y) % self.curve.p, self.curve, _check=False)

    def __add__(self, other: object) -> Point:
        if not isinstance(other, Point):
            return NotImplemented
        if self.curve != other.curve:
            raise ValueError("cannot add points from different curves")
        if self.is_infinity:
            return other
        if other.is_infinity:
            return self

        p = self.curve.p
        assert self.x is not None and self.y is not None
        assert other.x is not None and other.y is not None

        if self.x == other.x:
            if (self.y + other.y) % p == 0:
                return self.curve.infinity
            lam = (
                (3 * self.x * self.x + self.curve.a) * modinv((2 * self.y) % p, p)
            ) % p
        else:
            lam = ((other.y - self.y) * modinv((other.x - self.x) % p, p)) % p

        rx = (lam * lam - self.x - other.x) % p
        ry = (lam * (self.x - rx) - self.y) % p
        return Point(rx, ry, self.curve, _check=False)

    def __sub__(self, other: object) -> Point:
        if not isinstance(other, Point):
            return NotImplemented
        return self + (-other)

    def __rmul__(self, scalar: int) -> Point:
        if not isinstance(scalar, int):
            return NotImplemented
        if scalar == 0 or self.is_infinity:
            return self.curve.infinity
        if scalar < 0:
            return (-scalar) * (-self)
        result = self.curve.infinity
        addend: Point = self
        k = scalar
        while k:
            if k & 1:
                result = result + addend
            addend = addend + addend
            k >>= 1
        return result

    def __mul__(self, scalar: int) -> Point:
        return self.__rmul__(scalar)

    def __repr__(self) -> str:
        if self.is_infinity:
            return "Point(infinity)"
        return f"Point({self.x}, {self.y})"


# Standard secp256k1 parameters (Bitcoin / Ethereum)
SECP256K1 = EllipticCurve(
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
)
SECP256K1_G = SECP256K1.point(
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Standard NIST P-256 (secp256r1) parameters
P256 = EllipticCurve(
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
)
P256_G = P256.point(
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def ecdsa_hash(message: bytes | str) -> int:
    """Hash ``message`` with SHA-256 and convert the digest to a big-endian integer."""
    return int.from_bytes(hashlib.sha256(to_bytes(message)).digest(), "big")


def _coerce_z(message_or_hash: int | bytes, hash_bytes: bool) -> int:
    if isinstance(message_or_hash, int):
        return message_or_hash
    if hash_bytes:
        return ecdsa_hash(message_or_hash)
    return int.from_bytes(to_bytes(message_or_hash), "big")


def ecdsa_sign(
    message_or_hash: int | bytes,
    private_key: int,
    G: Point,
    order: int,
    *,
    k: int | None = None,
    hash_bytes: bool = True,
) -> tuple[int, int]:
    """Sign a message or integer hash ``z`` using ECDSA.

    Args:
        message_or_hash: Either an integer hash ``z`` or raw ``bytes`` (hashed
            with SHA-256 when ``hash_bytes=True``).
        private_key: Signer secret scalar ``d`` in ``[1, order - 1]``.
        G: Base point of order ``order``.
        order: Group order ``n``.
        k: Optional fixed nonce (useful for testing or demonstrating nonce reuse).
        hash_bytes: If ``True`` (default), ``bytes`` inputs are SHA-256 hashed.

    Returns:
        ``(r, s)`` signature pair.

    Example:
        >>> d = 123456789
        >>> sig = ecdsa_sign(b"hello", d, SECP256K1_G, SECP256K1_N)
        >>> ecdsa_verify(b"hello", sig, d * SECP256K1_G, SECP256K1_G, SECP256K1_N)
        True
    """
    if not 1 <= private_key < order:
        raise ValueError("private_key must be in [1, order - 1]")
    z = _coerce_z(message_or_hash, hash_bytes) % order

    if k is not None:
        if not 1 <= k < order:
            raise ValueError("nonce k must be in [1, order - 1]")
        R = k * G
        assert R.x is not None
        r = R.x % order
        if r == 0:
            raise ValueError("chosen nonce produces r == 0")
        s = modinv(k, order) * (z + r * private_key) % order
        if s == 0:
            raise ValueError("chosen nonce produces s == 0")
        return r, s

    while True:
        nonce = secrets.randbelow(order - 1) + 1
        R = nonce * G
        if R.is_infinity or R.x is None:
            continue
        r = R.x % order
        if r == 0:
            continue
        s = modinv(nonce, order) * (z + r * private_key) % order
        if s != 0:
            return r, s


def ecdsa_verify(
    message_or_hash: int | bytes,
    signature: tuple[int, int],
    public_key: Point,
    G: Point,
    order: int,
    *,
    hash_bytes: bool = True,
) -> bool:
    """Verify an ECDSA signature ``(r, s)`` against ``public_key``."""
    r, s = signature
    if not (1 <= r < order and 1 <= s < order):
        return False
    if public_key.is_infinity or public_key.curve != G.curve:
        return False
    if not public_key.curve.is_on_curve(public_key.x or 0, public_key.y or 0):
        return False
    z = _coerce_z(message_or_hash, hash_bytes) % order
    try:
        w = modinv(s, order)
    except ValueError:
        return False
    u1 = (z * w) % order
    u2 = (r * w) % order
    point = u1 * G + u2 * public_key
    if point.is_infinity or point.x is None:
        return False
    return (point.x % order) == r


def ecdsa_known_nonce(
    message_or_hash: int | bytes,
    signature: tuple[int, int],
    nonce: int,
    order: int,
    *,
    hash_bytes: bool = True,
) -> int:
    """Recover ECDSA private key ``d`` when the signing nonce ``k`` is known."""
    r, s = signature
    z = _coerce_z(message_or_hash, hash_bytes) % order
    try:
        r_inv = modinv(r, order)
    except ValueError as exc:
        raise AttackNotApplicable("signature r is not invertible modulo order") from exc
    return ((s * nonce - z) * r_inv) % order


def ecdsa_nonce_reuse(
    message1: int | bytes,
    sig1: tuple[int, int],
    message2: int | bytes,
    sig2: tuple[int, int],
    order: int,
    *,
    hash_bytes: bool = True,
) -> int:
    """Recover ECDSA private key ``d`` from two signatures sharing a nonce ``k``.

    Raises:
        AttackNotApplicable: if ``r1 != r2`` (different nonces) or ``s1 == s2``
            (identical signatures / uninvertible difference).

    Example:
        >>> d = 987654321
        >>> s1 = ecdsa_sign(b"msg1", d, SECP256K1_G, SECP256K1_N, k=4242)
        >>> s2 = ecdsa_sign(b"msg2", d, SECP256K1_G, SECP256K1_N, k=4242)
        >>> ecdsa_nonce_reuse(b"msg1", s1, b"msg2", s2, SECP256K1_N) == d
        True
    """
    r1, s1 = sig1
    r2, s2 = sig2
    if r1 != r2:
        raise AttackNotApplicable(
            "signatures do not share the same r value (different nonces)"
        )
    z1 = _coerce_z(message1, hash_bytes) % order
    z2 = _coerce_z(message2, hash_bytes) % order
    s_diff = (s1 - s2) % order
    if s_diff == 0:
        raise AttackNotApplicable("s1 == s2 mod order; cannot solve for k")
    try:
        k = ((z1 - z2) * modinv(s_diff, order)) % order
    except ValueError as exc:
        raise AttackNotApplicable("s1 - s2 is not invertible modulo order") from exc
    return ecdsa_known_nonce(z1, sig1, k, order, hash_bytes=False)


def ec_dlog_bsgs(P: Point, Q: Point, order: int) -> int:
    """Baby-step Giant-step discrete logarithm on an elliptic curve: find ``k*P == Q``.

    Practical when ``order`` is up to roughly ``2**40``.
    """
    if P.curve != Q.curve:
        raise ValueError("points must lie on the same curve")
    if order <= 0:
        raise ValueError("order must be positive")
    if Q.is_infinity:
        return 0
    m = math.isqrt(order) + 1

    table: dict[Point, int] = {}
    cur = P.curve.infinity
    for j in range(m):
        table.setdefault(cur, j)
        cur = cur + P

    step = m * (-P)
    gamma = Q
    for i in range(m + 1):
        if gamma in table:
            k = i * m + table[gamma]
            if k < order and k * P == Q:
                return k
        gamma = gamma + step
    raise AttackNotApplicable(
        "elliptic-curve discrete log not found within given order"
    )


def pohlig_hellman_ecc(
    P: Point,
    Q: Point,
    order: int,
    *,
    factors: dict[int, int] | None = None,
) -> int:
    """Solve ``k * P == Q`` for smooth ``order`` using Pohlig-Hellman + BSGS."""
    if P.curve != Q.curve:
        raise ValueError("points must lie on the same curve")
    if order <= 0:
        raise ValueError("order must be positive")
    if order == 1:
        if Q.is_infinity:
            return 0
        raise AttackNotApplicable("order 1 cannot contain a non-identity target point")
    facs = (
        factors
        if factors is not None
        else {int(p): int(e) for p, e in _sympy_factorint(order).items()}
    )

    residues: list[int] = []
    moduli: list[int] = []
    for prime, exp in facs.items():
        pe = prime**exp
        cofactor = order // pe
        P_sub = cofactor * P
        Q_sub = cofactor * Q
        base = (pe // prime) * P_sub
        x_i = 0
        pk = 1
        for _ in range(exp):
            # Solve (Q_sub - x_i * P_sub) * (pe // p^(k_idx+1)) == d_k * base
            exp_factor = pe // (pk * prime)
            target = exp_factor * (Q_sub - x_i * P_sub)
            d_k = ec_dlog_bsgs(base, target, prime)
            x_i += d_k * pk
            pk *= prime
        residues.append(x_i)
        moduli.append(pe)

    k, _ = crt(residues, moduli)
    if k * P != Q:
        raise AttackNotApplicable("Pohlig-Hellman failed to verify k * P == Q")
    return k


def small_subgroup_attack(
    oracle: Callable[[Point], Point],
    generators: Sequence[tuple[Point, int]],
) -> tuple[int, int]:
    """Recover a secret scalar ``d`` modulo ``lcm(orders)`` via a small-subgroup oracle.

    Args:
        oracle: Callback representing ``P -> d * P`` (e.g., an ECDH endpoint that
            skips subgroup membership validation).
        generators: Sequence of ``(point, order)`` pairs of small/smooth order.

    Returns:
        ``(d_mod_m, m)`` where ``d == d_mod_m (mod m)``.

    Raises:
        OracleError: if the oracle returns an invalid point or fails.
        AttackNotApplicable: if a subgroup discrete log fails.

    Example:
        >>> curve = EllipticCurve(p=101, a=2, b=3)
        >>> # Suppose a point P of small order 5 exists; oracle returns d * P.
        >>> # d_mod, m = small_subgroup_attack(oracle, [(P, 5), ...])
    """
    if not generators:
        raise ValueError("at least one (point, order) generator is required")
    residues: list[int] = []
    moduli: list[int] = []
    for point, order in generators:
        try:
            response = oracle(point)
        except Exception as exc:
            raise OracleError(
                f"small subgroup oracle failed on {point}: {exc}"
            ) from exc
        if not isinstance(response, Point):
            raise OracleError(
                f"oracle must return a Point, got {type(response).__name__}"
            )
        if response.curve != point.curve:
            raise OracleError("oracle returned a point on a different curve")
        d_i = pohlig_hellman_ecc(point, response, order)
        residues.append(d_i)
        moduli.append(order)
    return crt(residues, moduli)


def invalid_curve_for_point(curve: EllipticCurve, x: int, y: int) -> EllipticCurve:
    """Construct the invalid curve sharing ``(p, a)`` that passes through ``(x, y)``.

    Because short Weierstrass point addition formulas do not use ``b``, an oracle
    that omits the ``is_on_curve`` check computes ``d * P`` on the curve with
    ``b' = (y^2 - x^3 - a*x) mod p``.
    """
    p = curve.p
    x %= p
    y %= p
    b_prime = (y * y - x * x * x - curve.a * x) % p
    return EllipticCurve(p, curve.a, b_prime)


def invalid_curve_attack(
    oracle: Callable[[Point], Point],
    invalid_points: Sequence[tuple[Point, int]],
) -> tuple[int, int]:
    """Recover ``d`` modulo ``lcm(orders)`` using points on weak invalid curves.

    Args:
        oracle: Callback computing ``d * P`` without verifying that ``P`` lies on
            the intended curve.
        invalid_points: Sequence of ``(P_i, order_i)`` pairs where each ``P_i``
            lives on ``invalid_curve_for_point(curve, x_i, y_i)`` with small/smooth
            order ``order_i``.

    Returns:
        ``(d_mod_m, m)`` recovered via CRT.

    Raises:
        OracleError: if the oracle rejects a point or returns a point off the
            invalid curve.
    """
    if not invalid_points:
        raise ValueError("at least one (point, order) pair is required")
    residues: list[int] = []
    moduli: list[int] = []
    for point, order in invalid_points:
        try:
            response = oracle(point)
        except Exception as exc:
            raise OracleError(f"invalid-curve oracle rejected {point}: {exc}") from exc
        if not isinstance(response, Point):
            raise OracleError(
                f"oracle must return a Point, got {type(response).__name__}"
            )
        # Rebind response onto point.curve if the oracle returned it tagged with
        # the target curve or raw coordinates on the same (p, a).
        if response.curve != point.curve:
            if response.curve.p != point.curve.p or response.curve.a != point.curve.a:
                raise OracleError(
                    "oracle returned a point from an incompatible field/curve"
                )
            if response.is_infinity:
                response = point.curve.infinity
            else:
                assert response.x is not None and response.y is not None
                if not point.curve.is_on_curve(response.x, response.y):
                    raise OracleError(
                        "oracle response does not lie on the expected invalid curve"
                    )
                response = point.curve.point(response.x, response.y)
        d_i = pohlig_hellman_ecc(point, response, order)
        residues.append(d_i)
        moduli.append(order)
    return crt(residues, moduli)


def _singular_curve_dlog_internal(curve: EllipticCurve, P: Point, Q: Point) -> int:
    """Map a singular curve ECDLP to F_p+ or F_p* (when p is small enough for BSGS)."""
    if not curve.is_singular():
        raise AttackNotApplicable("curve is not singular")
    # Find the singular point (x0, 0), where 3*x0^2 + a == 0 mod p and
    # x0^3 + a*x0 + b == 0 mod p.
    p = curve.p
    if curve.a == 0 and curve.b == 0:
        x0 = 0
    else:
        # From 3*x0^2 + a = 0 and x0^3 + a*x0 + b = 0 -> 2*a*x0 + 3*b = 0 mod p
        x0 = (-3 * curve.b * modinv(2 * curve.a, p)) % p
    assert (x0 * x0 * x0 + curve.a * x0 + curve.b) % p == 0
    # Shift singular point to (0, 0): u = x - x0, v = y => v^2 = u^3 + 3*x0*u^2
    assert P.x is not None and P.y is not None
    assert Q.x is not None and Q.y is not None
    uP, vP = (P.x - x0) % p, P.y % p
    uQ, vQ = (Q.x - x0) % p, Q.y % p

    if (3 * x0) % p == 0:
        # Cusp: v^2 = u^3, map (u, v) -> u / v mod p (additive group F_p+)
        mP = uP * modinv(vP, p) % p
        mQ = uQ * modinv(vQ, p) % p
        return mQ * modinv(mP, p) % p

    # Node: v^2 = u^2 * (u + alpha), alpha = 3*x0. Check if alpha is a QR mod p.
    alpha = (3 * x0) % p
    t = modular_sqrt(alpha, p)
    g = ((vP + t * uP) * modinv((vP - t * uP) % p, p)) % p
    h = ((vQ + t * uQ) * modinv((vQ - t * uQ) % p, p)) % p
    return dlog_bsgs(g, h, p)


def singular_curve_dlog(curve: EllipticCurve, P: Point, Q: Point) -> int:
    """Solve ``Q == k*P`` on a singular curve by mapping to ``F_p+`` or ``F_p*``.

    A singular short-Weierstrass curve has a node or cusp.  The standard
    substitution sends the ECDLP to an additive group (cusp) or the
    multiplicative group of ``F_p`` (node), where a small BSGS solves it.

    Args:
        curve: Singular curve containing ``P`` and ``Q``.
        P: Generator point.
        Q: Target point.

    Returns:
        ``k`` with ``k*P == Q``.

    Raises:
        AttackNotApplicable: if the curve is not singular or a denominator is
            zero.
        ValueError: if the points are not on ``curve``.

    Example:
        >>> curve = EllipticCurve(p=101, a=2, b=3)
        >>> # The helper is intended for curves whose discriminant is zero.
        >>> curve.is_singular()
        False
    """
    if P.curve != curve or Q.curve != curve:
        raise ValueError("points must lie on the supplied curve")
    return _singular_curve_dlog_internal(curve, P, Q)


def check_curve_weaknesses(
    curve: EllipticCurve,
    *,
    order: int | None = None,
    G: Point | None = None,
) -> list[str]:
    """Inspect curve parameters for common CTF vulnerabilities.

    Checks for:
    - non-prime modulus ``p``
    - singular curve (``discriminant == 0``, reduces to ``F_p+`` or ``F_p*``)
    - anomalous curve (``order == p``, Smart's attack)
    - small field size (``p.bit_length() <= 64``)
    - composite / small-factor order (Pohlig-Hellman / small-subgroup attack)
    - generator order mismatch or smaller subgroup order

    Returns:
        List of human-readable warning strings (empty if no weaknesses found).
    """
    warnings: list[str] = []
    if not is_prime(curve.p):
        warnings.append("modulus p is not prime")
        return warnings

    if curve.is_singular():
        warnings.append(
            "singular curve: discriminant is 0 (ECDLP reduces to F_p+ or F_p*)"
        )

    if curve.p.bit_length() <= 64:
        warnings.append(
            f"small field prime ({curve.p.bit_length()} bits): "
            "ECDLP solvable directly via BSGS/Pollard rho"
        )

    if order is not None:
        if order <= 0:
            warnings.append("order must be positive")
            return warnings
        if order == curve.p:
            warnings.append(
                "anomalous curve: order == p (vulnerable to Smart's attack)"
            )
        if order.bit_length() <= 64:
            warnings.append(
                f"small group order ({order.bit_length()} bits): "
                "ECDLP solvable with BSGS"
            )
        if not is_prime(order):
            # Bounded trial factoring avoids hanging on large hard composites.
            small_factors = _sympy_factorint(order, limit=1_000_000)
            small_list = [int(fac) for fac in small_factors if int(fac) <= 1_000_000]
            if small_list:
                warnings.append(
                    f"composite order with small factor(s) {small_list}: "
                    "vulnerable to Pohlig-Hellman / small-subgroup attack"
                )
            else:
                warnings.append("composite group order")

        if G is not None:
            if G.curve != curve:
                warnings.append("generator G belongs to a different curve")
            elif not (order * G).is_infinity:
                warnings.append("claimed order does not annihilate generator G")
    return warnings


# ---------------------------------------------------------------------------
# Smart's attack on anomalous curves
# ---------------------------------------------------------------------------


class _Padic:
    """A p-adic number stored as ``value * p**valuation`` modulo ``p**precision``."""

    __slots__ = ("precision", "prime", "valuation", "value")

    def __init__(
        self,
        value: int,
        valuation: int,
        prime: int,
        precision: int,
    ) -> None:
        self.prime = prime
        self.precision = precision
        modulus = prime**precision
        if value == 0:
            self.value = 0
            self.valuation = 0
            return
        value %= modulus
        while value % prime == 0:
            value //= prime
            valuation += 1
        self.value = value
        self.valuation = valuation

    @classmethod
    def of(cls, value: int, prime: int, precision: int) -> _Padic:
        return cls(value, 0, prime, precision)

    @property
    def is_zero(self) -> bool:
        return self.value == 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _Padic):
            return NotImplemented
        return self.value == other.value and self.valuation == other.valuation

    def __hash__(self) -> int:
        return hash((self.value, self.valuation))

    def __add__(self, other: _Padic) -> _Padic:
        if self.is_zero:
            return other
        if other.is_zero:
            return self
        low, high = (
            (self, other) if self.valuation <= other.valuation else (other, self)
        )
        shift = high.valuation - low.valuation
        if shift >= self.precision:
            return low
        modulus = self.prime**self.precision
        value = (low.value + high.value * self.prime**shift) % modulus
        return _Padic(value, low.valuation, self.prime, self.precision)

    def __neg__(self) -> _Padic:
        if self.is_zero:
            return self
        modulus = self.prime**self.precision
        return _Padic(-self.value % modulus, self.valuation, self.prime, self.precision)

    def __sub__(self, other: _Padic) -> _Padic:
        return self + (-other)

    def __mul__(self, other: _Padic) -> _Padic:
        if self.is_zero or other.is_zero:
            return _Padic(0, 0, self.prime, self.precision)
        modulus = self.prime**self.precision
        return _Padic(
            self.value * other.value % modulus,
            self.valuation + other.valuation,
            self.prime,
            self.precision,
        )

    def __truediv__(self, other: _Padic) -> _Padic:
        if other.is_zero:
            raise ValueError("p-adic division by zero")
        modulus = self.prime**self.precision
        inverse = _Padic(
            modinv(other.value, modulus), -other.valuation, self.prime, self.precision
        )
        return self * inverse

    def unit(self) -> int:
        """Return ``value * p**valuation mod p`` (requires valuation 0)."""
        if self.valuation != 0:
            raise ValueError("value is not a p-adic unit")
        return self.value % self.prime


def _padic_lift(
    curve: EllipticCurve,
    point: Point,
    precision: int,
) -> tuple[_Padic, _Padic]:
    p = curve.p
    if point.x is None or point.y is None:
        raise AttackNotApplicable("cannot lift the point at infinity")
    x, y = point.x, point.y
    modulus = p**precision
    rhs = (pow(x, 3, modulus) + curve.a * x + curve.b) % modulus
    difference = (rhs - y * y) % modulus
    if difference % p:
        raise AttackNotApplicable("point does not lift to the p-adics")
    try:
        slope = difference // p * modinv(2 * y % p, p) % p
    except ValueError as exc:
        raise AttackNotApplicable("point has y == 0 and cannot be lifted") from exc
    lifted = y + p * slope
    if (lifted * lifted - rhs) % modulus:
        raise AttackNotApplicable("Hensel lift failed")
    return (
        _Padic.of(x, p, precision),
        _Padic.of(lifted, p, precision),
    )


def _padic_add(
    left: tuple[_Padic, _Padic] | None,
    right: tuple[_Padic, _Padic] | None,
    a: _Padic,
    precision: int,
) -> tuple[_Padic, _Padic] | None:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    prime = x1.prime
    if x1 == x2:
        if (y1 + y2).is_zero:
            return None
        slope = (_Padic.of(3, prime, precision) * x1 * x1 + a) / (
            _Padic.of(2, prime, precision) * y1
        )
    else:
        slope = (y2 - y1) / (x2 - x1)
    x3 = slope * slope - x1 - x2
    y3 = slope * (x1 - x3) - y1
    return (x3, y3)


def _padic_mul(
    scalar: int,
    point: tuple[_Padic, _Padic],
    a: _Padic,
    precision: int,
) -> tuple[_Padic, _Padic] | None:
    result: tuple[_Padic, _Padic] | None = None
    addend: tuple[_Padic, _Padic] | None = point
    while scalar:
        if scalar & 1:
            result = _padic_add(result, addend, a, precision)
        addend = _padic_add(addend, addend, a, precision)
        scalar >>= 1
    return result


def smart_attack(
    curve: EllipticCurve,
    P: Point,
    Q: Point,
    *,
    precision: int = 2,
) -> int:
    """Smart's attack: recover ``d`` with ``Q = d * P`` on an anomalous curve.

    An anomalous curve has ``#E(F_p) == p``.  Lifting the points to the
    ``p``-adics and using the formal logarithm turns the discrete logarithm into
    a single division modulo ``p``.

    Args:
        curve: The curve both points live on.
        P: Base point of order ``p``.
        Q: Target point.
        precision: p-adic precision; two digits are enough.

    Returns:
        The scalar ``d`` in ``[0, p)``.

    Raises:
        AttackNotApplicable: if the curve is not anomalous for ``P`` or the
            recovered scalar does not verify.

    Example:
        >>> curve = EllipticCurve(1009, 2, 45)
        >>> P = curve.point(1, 413)
        >>> Q = 357 * P
        >>> smart_attack(curve, P, Q)
        357
    """
    if precision < 2:
        raise ValueError("precision must be at least 2")
    if P.curve != curve or Q.curve != curve:
        raise ValueError("points must lie on the supplied curve")
    if P.is_infinity or Q.is_infinity:
        raise AttackNotApplicable("Smart's attack needs two finite points")
    if not (curve.p * P).is_infinity:
        raise AttackNotApplicable("curve is not anomalous for this point (p*P != O)")

    p = curve.p
    lifted_p = _padic_lift(curve, P, precision)
    lifted_q = _padic_lift(curve, Q, precision)
    a = _Padic.of(curve.a, p, precision)
    multiple_p = _padic_mul(p, lifted_p, a, precision)
    multiple_q = _padic_mul(p, lifted_q, a, precision)
    if multiple_p is None or multiple_q is None:
        raise AttackNotApplicable("p-adic multiple is the point at infinity")
    x_p, y_p = multiple_p
    x_q, y_q = multiple_q
    if x_p.is_zero or y_p.is_zero or x_q.is_zero or y_q.is_zero:
        raise AttackNotApplicable("p-adic point has a zero coordinate")
    ratio = x_q * y_p / (y_q * x_p)
    if ratio.valuation != 0:
        raise AttackNotApplicable("formal logarithm ratio is not a unit")
    scalar = ratio.unit()
    if scalar * P != Q:
        raise AttackNotApplicable("recovered scalar does not verify")
    return scalar


_MOV_SCRIPT = """
import sys
p = ZZ(sys.argv[1]); a = ZZ(sys.argv[2]); b = ZZ(sys.argv[3])
px = ZZ(sys.argv[4]); py = ZZ(sys.argv[5])
qx = ZZ(sys.argv[6]); qy = ZZ(sys.argv[7])
max_degree = ZZ(sys.argv[8])
E = EllipticCurve(GF(p), [a, b])
P = E(px, py); Q = E(qx, qy)
n = P.order()
m = 1
while m <= max_degree and (p**m - 1) % n != 0:
    m += 1
if m > max_degree:
    print("EMBEDDING_TOO_LARGE")
else:
    K = GF(p**m, 'z')
    EK = E.change_ring(K)
    Pk = EK(P); Qk = EK(Q)
    order = EK.order()
    cofactor = order // n
    beta = None
    alpha = None
    for i in range(1, 200):
        try:
            R = cofactor * EK.lift_x(K(i))
        except Exception:
            continue
        if R == EK(0):
            continue
        try:
            candidate = Pk.weil_pairing(R, n)
        except Exception:
            continue
        if candidate != 1:
            beta = candidate
            alpha = Qk.weil_pairing(R, n)
            break
    if beta is None:
        print("PAIRING_FAILED")
    else:
        print(discrete_log(alpha, beta))
"""


def mov_attack(
    curve: EllipticCurve,
    P: Point,
    Q: Point,
    *,
    max_degree: int = 6,
    timeout: float = 300.0,
) -> int:
    """MOV/Frey-Rück attack: move the discrete log to a finite field.

    When the embedding degree ``m`` (the smallest ``m`` with
    ``n | p**m - 1``) is small, the Weil pairing maps the problem into
    ``GF(p**m)`` where an index-calculus discrete log is feasible.

    Args:
        curve: Curve defined over ``GF(p)``.
        P: Base point.
        Q: Target point.
        max_degree: Largest embedding degree to attempt.
        timeout: Seconds allowed for the Sage subprocess.

    Returns:
        The scalar ``d`` with ``Q = d * P``.

    Raises:
        MissingDependencyError: if SageMath is not on ``PATH``.
        AttackNotApplicable: if the embedding degree is too large or Sage
            cannot finish.

    Note:
        Requires a SageMath installation; install it separately and make sure
        ``sage`` is on ``PATH``.
    """
    from .backends import run_sage

    if P.curve != curve or Q.curve != curve:
        raise ValueError("points must lie on the supplied curve")
    if P.is_infinity or Q.is_infinity:
        raise AttackNotApplicable("MOV needs two finite points")
    if max_degree < 1:
        raise ValueError("max_degree must be at least 1")
    output = run_sage(
        _MOV_SCRIPT,
        timeout=timeout,
        params=(
            curve.p,
            curve.a,
            curve.b,
            P.x,
            P.y,
            Q.x,
            Q.y,
            max_degree,
        ),
    )
    text = output.strip().splitlines()
    if not text or text[-1] == "EMBEDDING_TOO_LARGE":
        raise AttackNotApplicable(
            f"embedding degree above {max_degree}; MOV does not apply"
        )
    if text[-1] == "PAIRING_FAILED":
        raise AttackNotApplicable("could not build a non-degenerate pairing")
    try:
        scalar = int(text[-1])
    except ValueError as exc:
        raise AttackNotApplicable(f"unexpected Sage output: {text[-1]!r}") from exc
    if scalar * P != Q:
        raise AttackNotApplicable("Sage returned a scalar that does not verify")
    return scalar


# ---------------------------------------------------------------------------
# Curve model conversions
# ---------------------------------------------------------------------------


def montgomery_to_weierstrass(A: int, B: int, p: int) -> tuple[int, int]:
    """Convert ``B*y**2 = x**3 + A*x**2 + x`` to short Weierstrass form.

    Returns ``(a, b)`` for ``y**2 = x**3 + a*x + b`` using the substitution
    ``x = B*X - A/3``, ``y = B*Y``.

    Example:
        >>> from fermentanyl.numtheory import modular_sqrt
        >>> p = 2**255 - 19
        >>> y = modular_sqrt(9**3 + 486662 * 9 * 9 + 9, p)
        >>> x, y = montgomery_point_to_weierstrass(9, y, 486662, 1, p)
        >>> a, b = montgomery_to_weierstrass(486662, 1, p)
        >>> (y * y - (x * x * x + a * x + b)) % p
        0
    """
    if B % p == 0:
        raise ValueError("B must be invertible modulo p")
    inv_b = modinv(B, p)
    inv_three = modinv(3, p)
    a = (3 - A * A) * inv_b * inv_b * inv_three % p
    b = (2 * A**3 - 9 * A) * pow(inv_b, 3, p) * pow(inv_three, 3, p) % p
    return a, b


def montgomery_point_to_weierstrass(
    x: int,
    y: int,
    A: int,
    B: int,
    p: int,
) -> tuple[int, int]:
    """Map a Montgomery point to its Weierstrass image."""
    if B % p == 0:
        raise ValueError("B must be invertible modulo p")
    inv_b = modinv(B, p)
    inv_three = modinv(3, p)
    return ((x + A * inv_three) * inv_b % p, y * inv_b % p)


def weierstrass_to_montgomery(
    a: int,
    b: int,
    p: int,
    root: int,
) -> tuple[int, int]:
    """Convert a Weierstrass curve to a Montgomery model using a 2-torsion root.

    Args:
        a: Weierstrass ``a`` coefficient.
        b: Weierstrass ``b`` coefficient.
        p: Field prime.
        root: A root of ``x**3 + a*x + b`` modulo ``p``.

    Returns:
        ``(A, B)`` for a Montgomery curve birational to the input.

    Raises:
        ValueError: if ``root`` is not a 2-torsion abscissa or the required
            square root does not exist.

    Example:
        >>> p = 2**255 - 19
        >>> a, b = montgomery_to_weierstrass(486662, 1, p)
        >>> weierstrass_to_montgomery(a, b, p, 486662 * pow(3, -1, p))
        (486662, 1)
    """
    root %= p
    if (pow(root, 3, p) + a * root + b) % p:
        raise ValueError("root is not a 2-torsion abscissa")
    c = (3 * root * root + a) % p
    if c == 0:
        raise ValueError("curve is singular at this root")
    try:
        square = modular_sqrt(c, p)
    except ValueError as exc:
        raise ValueError("the curve has no rational Montgomery model here") from exc
    inv_square = modinv(square, p)
    A = 3 * root * inv_square % p
    B = pow(inv_square, 3, p)
    return A, B


def montgomery_to_twisted_edwards(A: int, B: int, p: int) -> tuple[int, int]:
    """Return ``(a, d)`` of the birationally equivalent twisted Edwards curve.

    ``a*x**2 + y**2 = 1 + d*x**2*y**2`` with ``a = (A + 2)/B`` and
    ``d = (A - 2)/B``.

    Example:
        >>> montgomery_to_twisted_edwards(486662, 1, 2**255 - 19)[0]
        486664
    """
    if B % p == 0:
        raise ValueError("B must be invertible modulo p")
    inv_b = modinv(B, p)
    return (A + 2) * inv_b % p, (A - 2) * inv_b % p


def twisted_edwards_to_montgomery(a: int, d: int, p: int) -> tuple[int, int]:
    """Inverse of :func:`montgomery_to_twisted_edwards`.

    Returns ``(A, B)`` with ``A = 2*(a + d)/(a - d)`` and ``B = 4/(a - d)``.

    Example:
        >>> p = 2**255 - 19
        >>> a, d = montgomery_to_twisted_edwards(486662, 1, p)
        >>> twisted_edwards_to_montgomery(a, d, p)
        (486662, 1)
    """
    difference = (a - d) % p
    if difference == 0:
        raise ValueError("a == d gives a singular Edwards curve")
    inv = modinv(difference, p)
    return 2 * (a + d) * inv % p, 4 * inv % p
