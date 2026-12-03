# Benchmarks

`benchmarks/` holds non-gating timing scripts for the attack hot paths. They are
development aids, not a performance contract. CI runs a one-sample smoke pass to
catch import errors and accidental quadratic blow-ups; it never compares timings
between runs.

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
| `--json` | Best, median and per-sample timings in milliseconds. |

Each benchmark runs `time.perf_counter` around a deterministic input and reports
the best and median sample plus `ops/s`. The default is five samples; a few
expensive cases use three.

## Coverage

`attacks.py` measures RSA Fermat/Wiener/small-`e`, AES ECB plus the CBC padding
and ECB byte-at-a-time oracles, classical breaking, decoder peeling, SHA-256
length extension, Berlekamp-Massey, LCG and Java `Random` recovery, integer
factoring, P-256 signing and one DES block.

`seed_search.py` compares the native seed-search kernel with the pure-Python
fallback. It needs a wheel built with `SKBUILD_WHEEL_CMAKE=true`; without the
extension it reports the fallback only.

## Adding a benchmark

Append a `Benchmark` to `_build_benchmarks()` in `benchmarks/attacks.py` with a
deterministic, small input:

```python
Benchmark(
    "rsa.known_phi",
    "rsa",
    lambda: rsa.known_phi(n, phi),
    "256-bit primes",
),
```

Anything that needs an optional extra should import it lazily inside the
callable so the smoke job works on the base install. See
[`benchmarks/README.md`](../benchmarks/README.md) for the full workflow.
