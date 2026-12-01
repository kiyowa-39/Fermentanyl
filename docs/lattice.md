# `fermentanyl.lattice`

Lattice reduction and the lattice attacks that show up in CTF crypto:
Coppersmith small roots, the hidden number problem, and ECDSA/DSA nonce leaks.
Everything here needs `fpylll`:

```bash
pip install "fermentanyl[lattice]"
```

Without it each function raises `MissingDependencyError` with that command in
the message. There is no hand-written LLL fallback.

## Reduction primitives

```python
from fermentanyl import lattice

reduced = lattice.lll_reduce([[1, 0], [1, 100]])          # delta=0.99
stronger = lattice.bkz_reduce([[1, 0, 0], [0, 1, 0], [7, 7, 7]], block_size=20)
closest = lattice.cvp_closest_vector([[1, 0], [0, 1]], [3, 4])  # [3, 4]
```

`lll_reduce` and `bkz_reduce` return a basis of the same lattice. `cvp_closest_vector`
LLL-reduces a square basis first and then asks fpylll for the nearest lattice
vector.

## Coppersmith

```python
from fermentanyl import lattice, rsa

# Small root modulo N: f(x) = x + 31337 has root -31337.
roots = lattice.coppersmith([-31337 % n, 1], n, 1 << 40)

# Factor with a known high half of p (beta = 0.5).
p, q = rsa.factor_with_known_bits(n, p_high, unknown_bits)
```

`coppersmith(coefficients, modulus, bound, *, beta=1.0, m=None, t=None)` takes
coefficients in ascending order, requires a monic polynomial, and returns the
verified small roots. Use `beta=1.0` for `f(x) == 0 (mod N)` and `beta<1` when
the root only vanishes modulo an unknown divisor of `N`.

## Hidden number problem

```python
from fermentanyl import lattice

alpha = lattice.hidden_number_problem(samples, order, bound)
```

Each sample is `(t_i, u_i)` with `u_i = t_i * alpha - e_i (mod order)` and
`|e_i| < bound`. More samples tolerate a larger `bound`; every `t_i` must be
invertible modulo the order.

## Biased ECDSA/DSA nonces

```python
from fermentanyl import lattice

d = lattice.ecdsa_biased_nonce(signatures, order, bound=2**32)
```

A signature is `(r, s, z, k_high)` where the nonce is `k = k_high + e` with
`|e| < bound`; the three-tuple form `(r, s, z)` means `k_high = 0` (the classic
"small nonce" challenge). The recovered key is checked against every signature
before it is returned.

The same construction applies to DSA: pass the group order as `order` and the
signature's hash value as `z`.

## Failure behavior

- Invalid bases, bounds, moduli, and signature tuples raise `ValueError`.
- A lattice that does not produce a verified answer raises `AttackNotApplicable`;
  the functions never return a plausible but unchecked value.
- Missing `fpylll` raises `MissingDependencyError`.
