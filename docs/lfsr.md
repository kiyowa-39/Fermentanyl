# `fermentanyl.lfsr`

Linear-feedback shift registers and the Berlekamp-Massey algorithm.

```python
from fermentanyl import lfsr

state, bit = lfsr.lfsr_step([1, 0, 0, 1], [0, 1])
# ([0, 0, 1, 1], 1)

bits = lfsr.lfsr_sequence([1, 0, 0, 1], [0, 1], 6)
# [1, 0, 0, 1, 1, 0]

lfsr.lfsr_sequence("1001", [0, 1], 6)   # strings and bytes work too
```

The convention is oldest bit first. `state[0]` is the output; the state then
shifts left and the new bit is the XOR of the positions named in `taps`:

```text
output = state[0]
state  = state[1:] + [xor(state[tap] for tap in taps)]
```

## Berlekamp-Massey

```python
observed = lfsr.lfsr_sequence([1, 1, 0, 1, 0], [0, 2, 4], 80)
connection, complexity = lfsr.berlekamp_massey(observed)
future = lfsr.lfsr_predict(observed, 20)
```

`berlekamp_massey` returns `[1, c1, ..., cL]` and the linear complexity `L`,
satisfying `s[n] = c1*s[n-1] + ... + cL*s[n-L] (mod 2)`. In CTF terms, that is
the smallest register that explains the leaked keystream.

`lfsr_predict` extrapolates the sequence. It requires at least `2L` observed
bits by default, because a shorter prefix can fit a larger accidental
recurrence; pass `strict=False` to extrapolate anyway. When the bits are
constant it predicts zeros without needing a sample bound.

A real LFSR keystream is trivially predictable once `2L` bits leak. That is why
stream ciphers use non-linear combination or filtering functions; this module
models the linear building block, not a secure cipher.
