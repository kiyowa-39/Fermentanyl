# `fermentanyl.dh`

Diffie-Hellman and ElGamal helpers over prime fields.

## Diffie-Hellman

```python
from fermentanyl.dh import dh_shared_secret

p, g, a, b = 23, 5, 6, 15
A, B = pow(g, a, p), pow(g, b, p)

dh_shared_secret(a, B, p)  # same value as dh_shared_secret(b, A, p)
```

## ElGamal

```python
from fermentanyl.dh import elgamal_encrypt, elgamal_decrypt

p, g, x = 23, 5, 6
y = pow(g, x, p)

c1, c2 = elgamal_encrypt(7, y, p, g)
elgamal_decrypt(c1, c2, x, p)  # 7
```

Pass `k=` to fix the ephemeral exponent for tests or for demonstrating nonce
reuse.

## Small-subgroup attack

If a Diffie-Hellman endpoint accepts arbitrary group elements, send elements of
small order and solve each resulting discrete log. `pohlig_hellman` handles the
small subgroup and CRT combines the residues:

```python
from fermentanyl.dh import dh_small_subgroup_attack

def oracle(element: int) -> int:
    return pow(element, secret_exponent, p)

d_mod, modulus = dh_small_subgroup_attack(oracle, [(22, 2), (2, 11)], p)
```

The callback must return an integer. Failures are wrapped in `OracleError`; an
unsolvable subgroup raises `AttackNotApplicable`.
