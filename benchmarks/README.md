# Benchmarks

Non-gating timing scripts for the attack hot paths. They are development aids,
not a performance contract: CI runs a single-sample smoke pass to catch import
errors and accidental quadratic blow-ups, and never compares timings between
runs.

## Running

```bash
python benchmarks/attacks.py
python benchmarks/attacks.py --smoke
python benchmarks/attacks.py --filter aes
python benchmarks/attacks.py --filter rsa --json
python benchmarks/seed_search.py
```

| Flag | Meaning |
| --- | --- |
| `--smoke` | One sample per benchmark, for CI. |
| `--filter TEXT` | Case-insensitive match on benchmark name or category. |
| `--json` | Machine-readable output with best/median/samples in milliseconds. |

Each benchmark is measured with `time.perf_counter` and reports the best and
median of its samples plus a derived `ops/s`. The default is five samples per
benchmark; a few deliberately expensive cases use three.

## What is covered

`attacks.py` measures:

- RSA Fermat factoring, Wiener's attack and exact small-`e` roots.
- AES ECB encryption, the CBC padding oracle and the ECB byte-at-a-time oracle.
- Caesar brute force, Vigenere breaking and repeating-key XOR breaking.
- Decoder chain peeling, SHA-256 length extension, Berlekamp-Massey.
- LCG recovery, Java `Random` recovery, integer factoring.
- P-256 ECDSA signing and one DES block.

`seed_search.py` compares the native seed-search kernel with the pure-Python
fallback. It needs a wheel built with `SKBUILD_WHEEL_CMAKE=true`; without the
extension it reports the fallback only.

## Adding a benchmark

Append a `Benchmark` to `_build_benchmarks()` in `attacks.py`:

```python
Benchmark(
    "rsa.known_phi",
    "rsa",
    lambda: rsa.known_phi(n, phi),
    "256-bit primes",
),
```

Keep inputs deterministic and small enough for a smoke run to finish in a few
seconds. Anything that needs an optional extra should be imported lazily inside
the callable so the smoke job works on the base install.
