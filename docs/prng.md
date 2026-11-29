# `fermentanyl.prng`

Recover toy pseudo-random generators from their outputs.

## LCG

A linear congruential generator follows `x[n+1] = a*x[n] + b (mod m)`. Given
consecutive outputs, the second differences reveal a multiple of `m`; the helper
then tries divisors until the recurrence explains every value.

```python
from fermentanyl.prng import lcg_recover, lcg_next

values = [7, 10, 25, 4, 27]
a, b, m = lcg_recover(values, modulus=32)
# (5, 7, 32)

lcg_next(values, modulus=32)  # 14
```

Pass `modulus=` when it is known. With an unknown modulus the function factors a
second-difference gcd, which can be slow for large parameters.

Raises `AttackNotApplicable` when the outputs do not fit an LCG.

## MT19937

Python's `random.Random` uses MT19937. Each 32-bit output is a tempered state
word; `mt19937_untemper` inverts that transform.

```python
import random
from fermentanyl.prng import mt19937_clone

original = random.Random(1234)
observed = [original.getrandbits(32) for _ in range(624)]

clone = mt19937_clone(observed)
clone.getrandbits(32) == original.getrandbits(32)  # True
```

With 624 consecutive outputs the helper assumes the capture starts at state word
zero, which is the usual case after seeding. With 1248 or more outputs it also
searches for the correct starting offset, so a capture taken mid-cycle still
works.

`mt19937_temper` and `mt19937_untemper` are exposed for tests and for challenges
that use a custom output transform.

`mt19937_clone` returns a `random.Random` object. It raises `ValueError` for
fewer than 624 outputs and `AttackNotApplicable` when 1248 outputs do not match
any MT19937 state.
