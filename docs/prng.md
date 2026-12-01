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

### Truncated outputs

Python's `getrandbits(31)` and PHP's `mt_rand()` expose
`temper(state) >> 1`. Discarding the low bit leaves a GF(2) system that is still
linear, so `mt19937_clone_partial(outputs, bits=31)` solves it directly:

```python
import random
from fermentanyl.prng import mt19937_clone_partial, php_mt_rand_clone

original = random.Random(2026)
observed = [original.getrandbits(31) for _ in range(1248)]

clone = mt19937_clone_partial(observed, bits=31)
clone.getrandbits(31) == original.getrandbits(31)  # True

php_mt_rand_clone(observed).getrandbits(31)        # same stream
```

Both need 1248 outputs and return a `random.Random` whose `getrandbits(bits)`
matches the truncated stream. The clone is accepted only after it reproduces a
held-out block, so an under-determined system raises `AttackNotApplicable`
instead of returning a plausible wrong state.

`mt19937_clone_z3` solves the same problem symbolically. It is slower than the
GF(2) path for 31 bits and exists for experiments with fewer retained bits; it
needs `pip install "fermentanyl[symbolic]"` and honours a `timeout=` deadline.

## Java `java.util.Random`

`java.util.Random` is a 48-bit LCG. `nextInt()` returns the top 32 bits, so two
consecutive outputs determine the state exactly.

```python
from fermentanyl.prng import java_random_recover, java_random_seed, java_random_values

state = 1234 ^ 0x5DEECE66D
observed = java_random_values(state, 2)

java_random_recover(observed) == state   # True
java_random_seed(state) == 1234          # True
java_random_values(state, 3)             # next outputs
```

`java_random_recover` returns the 48-bit internal state *before* `outputs[0]`.
Pass `bits=` to `java_random_values` when a challenge uses `nextInt(bound)` or a
shifted output, and keep in mind that recovery from `nextInt(bound)` values is a
different (rejection-sampling) problem.

## glibc `rand()`

glibc's `rand()` is an additive feedback generator over 31 state words:
`x[n] = x[n-3] + x[n-31] (mod 2**32)`, and `rand()` returns `x[n] >> 1`.
`glibc_rand_values(seed, count)` reproduces the stream exactly, and
`glibc_rand_recover(outputs)` solves for the state with z3.

```python
from fermentanyl.prng import glibc_rand_next, glibc_rand_recover, glibc_rand_values

observed = glibc_rand_values(12345, 110)
state = glibc_rand_recover(observed)
glibc_rand_next(state, 5) == glibc_rand_values(12345, 115)[110:]  # True
```

Recovery needs at least 100 outputs. Truncated outputs can leave low bits
unconstrained, so the helper asks the solver for a second model and raises
`AttackNotApplicable` when the two models disagree about the future; supply more
outputs in that case.

## xorshift128+

`xorshift128plus_next(state, count)` advances the 64-bit state. Three outputs
are enough to recover it with z3, because each output is `s0 + s1`.

```python
from fermentanyl.prng import xorshift128plus_next, xorshift128plus_recover

state = (0x123456789ABCDEF0, 0xFEDCBA9876543210)
observed = xorshift128plus_next(state, 3)
xorshift128plus_recover(observed) == state  # True
```

## Seed search

`seed_search(generator, observed, *, max_seed=2**32, workers=None,
chunk_size=2**16, progress=None, checkpoint_path=None)` tries every seed in
`[0, max_seed)` and verifies the whole observed prefix before returning.

```python
import random
from fermentanyl.prng import seed_search

rng = random.Random(42)
observed = [rng.getrandbits(32) for _ in range(3)]
seed_search("python", observed, max_seed=100)  # 42
```

Supported generators: `java`, `mt19937`, `php_mt_rand`, `python`, `glibc_rand`.
`workers=` splits the range across processes, `progress=` receives
`(done, total, elapsed, eta)`, and `checkpoint_path=` resumes an interrupted
search (the checkpoint is keyed by generator and observations). The native
extension accelerates `java`, `mt19937` and `php_mt_rand`; the other generators
use pure Python.

The zoo of recovery helpers is deliberately small and exact: each one either
reproduces the observed outputs and a held-out block, or raises. None of them
guess.
