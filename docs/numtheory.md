# `fermentanyl.numtheory`

Number-theory primitives with pure-Python fallbacks.

## CRT

`crt` handles non-coprime moduli and returns a solution modulo the LCM:

```python
from fermentanyl.numtheory import crt

crt([2, 3, 2], [3, 5, 7])  # (23, 105)
crt([2, 6], [4, 8])        # (6, 8)
crt([1, 0], [2, 4])        # ValueError: inconsistent CRT system
```

## Modular roots

```python
from fermentanyl.numtheory import is_quadratic_residue, modular_sqrt, iroot, nth_root

is_quadratic_residue(4, 7)  # True
r = modular_sqrt(4, 7)      # one root; the other is 7 - r
iroot(27, 3)                # (3, True)
iroot(28, 3)                # (3, False)
nth_root(10**18, 2)         # 10**9
```

`iroot` uses `gmpy2.iroot` when installed and otherwise falls back to binary
search.

## Discrete logs

```python
from fermentanyl.numtheory import dlog_bsgs, dlog_rho

dlog_bsgs(2, 8, 11)  # 3
dlog_rho(2, 8, 11)   # 3
```

- Use `dlog_bsgs` when the group order is up to roughly `2**40`; it is
  deterministic but uses `O(sqrt(n))` memory.
- Use `dlog_rho` when memory is tighter or the group is somewhat larger. It
  assumes a near-prime-order group; smooth composite orders need Pohlig-Hellman
  in each subgroup.

## Smooth-order discrete logs

```python
from fermentanyl.numtheory import pohlig_hellman

p, g, x = 1009, 11, 123
pohlig_hellman(g, pow(g, x, p), p, order=1008)  # 123
```

`pohlig_hellman` factors the order, solves each prime-power subgroup with BSGS,
and recombines the residues with CRT. Pass `factors={p: e, ...}` when the
factorization is already known. The cost is dominated by the largest prime
factor of the order, not by the order itself.

## Factoring helpers

```python
from fermentanyl.numtheory import egcd, modinv, is_prime, factorint

egcd(240, 46)     # (2, -9, 47)
modinv(3, 11)     # 4
is_prime(101)     # True
factorint(60)     # {2: 2, 3: 1, 5: 1}
```
