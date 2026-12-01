# `fermentanyl.ecc`

Short-Weierstrass curve arithmetic, ECDSA, and common ECC attacks.

## Custom curves

```python
from fermentanyl.ecc import EllipticCurve

curve = EllipticCurve(p=97, a=2, b=3)
P = curve.point(3, 6)
Q = curve.point(0, 10)

P + Q
2 * P
-P
curve.infinity
curve.is_on_curve(3, 6)
curve.lift_x(3)
curve.is_singular()
curve.discriminant()
curve.j_invariant()
```

`Point` instances carry their curve, so adding points from different curves
raises `ValueError` instead of producing nonsense.

## Standard curves

```python
from fermentanyl.ecc import SECP256K1, SECP256K1_G, SECP256K1_N, P256, P256_G, P256_N

assert SECP256K1_N * SECP256K1_G == SECP256K1.infinity
```

## ECDSA

```python
from fermentanyl.ecc import ecdsa_sign, ecdsa_verify, ecdsa_known_nonce, ecdsa_nonce_reuse

d = 0xCAFEBABE12345678
pub = d * SECP256K1_G
sig = ecdsa_sign(b"message", d, SECP256K1_G, SECP256K1_N)
ecdsa_verify(b"message", sig, pub, SECP256K1_G, SECP256K1_N)

# Nonce reuse
sig1 = ecdsa_sign(b"one", d, SECP256K1_G, SECP256K1_N, k=4242)
sig2 = ecdsa_sign(b"two", d, SECP256K1_G, SECP256K1_N, k=4242)
ecdsa_nonce_reuse(b"one", sig1, b"two", sig2, SECP256K1_N)

# Known nonce
ecdsa_known_nonce(b"one", sig1, 4242, SECP256K1_N)
```

## Discrete logs

```python
from fermentanyl.ecc import ec_dlog_bsgs, pohlig_hellman_ecc, singular_curve_dlog

ec_dlog_bsgs(P, Q, order)
pohlig_hellman_ecc(P, Q, order)  # good for smooth orders
singular_curve_dlog(curve, P, Q)  # singular curve -> F_p+ or F_p*
```

`singular_curve_dlog` is the standard singular-curve attack: a node maps to the
multiplicative group of `F_p`, a cusp maps to the additive group, and the
resulting discrete log is solved with BSGS.

## Oracle attacks

```python
from fermentanyl.ecc import small_subgroup_attack, invalid_curve_attack

d_mod, modulus = small_subgroup_attack(oracle, [(P2, 2), (P5, 5)])
d_mod, modulus = invalid_curve_attack(oracle, invalid_points)
```

The oracle callback should perform scalar multiplication with the secret scalar.
`invalid_curve_attack` uses points on curves that share `(p, a)` but have a
different `b`; the point-addition formulas ignore `b`, so an implementation that
skips the on-curve check leaks `d` modulo the point order.

## Weakness checks

```python
from fermentanyl.ecc import check_curve_weaknesses

check_curve_weaknesses(curve, order=known_order, G=G)
```

Warnings cover non-prime fields, singular curves, anomalous curves
(`order == p`), small fields/orders, smooth/composite orders, and generator-order
mismatches.

## Smart's attack on anomalous curves

```python
from fermentanyl.ecc import EllipticCurve, smart_attack

curve = EllipticCurve(1009, 2, 45)
P = curve.point(1, 413)
d = smart_attack(curve, P, 357 * P)   # 357
```

An anomalous curve has `#E(F_p) == p`. Lifting to the `p`-adics and using the
formal logarithm turns the discrete log into one division modulo `p`. The
function checks `p * P == O` and verifies the recovered scalar before returning.

## MOV/Frey-Rück reduction

```python
from fermentanyl.ecc import mov_attack

d = mov_attack(curve, P, Q, max_degree=6)
```

When the embedding degree `m` (the smallest `m` with `n | p**m - 1`) is small,
the Weil pairing moves the discrete log to `GF(p**m)`. This runs SageMath in a
subprocess, so it needs a `sage` binary on `PATH`; missing Sage raises
`MissingDependencyError`.

## Curve model conversions

```python
from fermentanyl.ecc import (
    montgomery_to_weierstrass, montgomery_point_to_weierstrass,
    weierstrass_to_montgomery, montgomery_to_twisted_edwards,
    twisted_edwards_to_montgomery,
)

a, b = montgomery_to_weierstrass(A, B, p)
wx, wy = montgomery_point_to_weierstrass(x, y, A, B, p)
A, B = weierstrass_to_montgomery(a, b, p, root)
a, d = montgomery_to_twisted_edwards(A, B, p)
A, B = twisted_edwards_to_montgomery(a, d, p)
```

The Montgomery forms use `B*y**2 = x**3 + A*x**2 + x`; the Edwards form is
`a*x**2 + y**2 = 1 + d*x**2*y**2`. Conversions raise `ValueError` when a
required inverse, square root, or non-singularity condition fails.
