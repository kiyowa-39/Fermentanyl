# `fermentanyl.secretsharing`

Shamir threshold sharing and XOR secret splitting.

## Shamir shares

```python
from fermentanyl import secretsharing as ss

shares = ss.shamir_split(42, 2, 4, prime=257, coefficients=[7])
# [(1, 49), (2, 56), (3, 63), (4, 70)]

ss.shamir_combine(shares[:2], 257)   # 42
```

`shamir_split(secret, threshold, shares, *, prime=None, coefficients=None)`
evaluates `secret + a1*x + ... + a(t-1)*x**(t-1)` in `GF(prime)`. Any
`threshold` distinct shares interpolate the constant term; fewer shares reveal
nothing when the coefficients are random.

If `prime` is omitted the next prime larger than both the secret and the share
count is used. `coefficients` is an optional deterministic list of the
non-constant coefficients; it is useful for tests and reproducible challenges.
The default random source is :mod:`secrets`.

```python
shares = ss.shamir_split(31337, 3, 5)
prime = 31357                     # nextprime(max(secret, shares) + 1)
ss.shamir_combine(shares[:3], prime)
```

Use the explicit `prime=` argument whenever possible. A share is just `(x, y)`,
so the prime is not embedded in the list.

## XOR shares

```python
parts = ss.xor_split(b"flag{xor}", 3)
ss.xor_combine(parts)             # b'flag{xor}'
```

Every share has the secret's length. The first `n-1` shares are random and the
last is chosen so that XORing all shares returns the secret; unlike Shamir,
there is no threshold smaller than the total.

## Failure behavior

- Impossible thresholds, duplicate share coordinates, a composite modulus and
  out-of-range shares raise `ValueError`.
- `shamir_combine(..., threshold=t)` raises `AttackNotApplicable` when fewer
  than `t` shares are supplied.
