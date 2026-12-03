# Regression corpus

The repository ships a deterministic corpus of 31 small CTF-style challenges.
Each case is a directory under `corpus/cases/` with its own input files and a
`solve.py` that uses the public API to recover the expected flag. The corpus is
a development and CI asset, not part of the installed wheel.

The fixtures are generated recreations inspired by public challenge families
(Cryptopals sets, textbook RSA exercises, common CTF patterns). No third-party
challenge files are copied. `scripts/build_corpus.py` regenerates the inputs
deterministically.

## Running it

```bash
ferm corpus
ferm corpus --list
ferm corpus --filter rsa
ferm corpus --filter aes --json
ferm corpus --strict
```

`--strict` returns a non-zero status when a case is skipped, which is useful in
a job that installs the optional extras. Without it, skipped cases are reported
but do not fail the run.

The same runner is available as a library:

```python
from fermentanyl import corpus

result = corpus.run_corpus()
assert result.ok
print(result.passed, result.failed, result.skipped)
```

Set `FERMENTANYL_CORPUS=/path/to/corpus` or pass `--path` to run a different
set. A run returns exit status `0` when at least one case ran and nothing failed.

## Layout

```text
corpus/
  manifest.json
  cases/
    rsa-fermat-close-primes/
      challenge.json
      solve.py
    aes-cbc-padding-oracle/
      challenge.json
      solve.py
    ...
```

`manifest.json` lists every case:

```json
{
  "version": 1,
  "cases": [
    {
      "id": "rsa-fermat-close-primes",
      "title": "RSA with close primes",
      "category": "rsa",
      "difficulty": "easy",
      "expected": "flag{close_primes_make_fermat_happy}",
      "description": "The two RSA primes differ by a few thousand.",
      "inspired_by": "RsaCtfTool's Fermat attack and classic close-prime CTF tasks",
      "solver": "solve.py",
      "timeout": 30.0,
      "requires": []
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | Unique id and case directory name. |
| `title` | Human-readable label. |
| `category` | Domain, used by `--filter`. |
| `difficulty` | `easy`, `medium` or `hard`. |
| `expected` | Exact string the solver must return. |
| `description` | What the challenge exercises. |
| `inspired_by` | Provenance note; the data is generated, not copied. |
| `solver` | Solver file inside the case directory. Defaults to `solve.py`. |
| `timeout` | Per-case wall-clock limit in seconds. Defaults to 30. |
| `requires` | Importable modules needed by the case. Missing modules skip it. |

The runner validates the manifest, rejects duplicate ids, rejects absolute or
`..` solver paths, and runs each solver in a worker process so a stuck attack
cannot hang the suite.

## Solver contract

A solver file must define a module-level `solve()` that returns the expected
string. It may read files relative to `__file__`, build local oracle callbacks,
and raise on a failed verification:

```python
from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import rsa


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    n, e, c = int(data["n"]), int(data["e"]), int(data["c"])
    p, q = rsa.fermat_factor(n)
    d = pow(e, -1, (p - 1) * (q - 1))
    message = pow(c, d, n)
    return message.to_bytes((message.bit_length() + 7) // 8, "big").decode()
```

Return `str`, `bytes` (decoded as UTF-8) or any object with a stable `str()`
representation. A mismatch is reported with both the expected and recovered
values.

## Adding a case

1. Pick an id and create `corpus/cases/<id>/`.
2. Add the challenge input and a `solve.py` following the contract above.
3. Add the metadata entry to `corpus/manifest.json`.
4. Run `ferm corpus --filter <id>` and then the full suite.
5. If the input is generated, add a builder to `scripts/build_corpus.py` and
   re-run it; keep the builder deterministic.

Cases that need an optional extra should list it in `requires` and must pass in
the full-extra CI job, which runs `ferm corpus --strict`. A case without a
`requires` entry must pass with the base dependencies only.

## What the corpus covers

| Category | Cases |
| --- | --- |
| RSA | close primes, small `e`, Håstad broadcast, Wiener, leaked totient, leaked `dp`, ROCA fingerprint triage, ROCA residue Coppersmith, Boneh-Durfee, ECM factorisation |
| AES | ECB byte-at-a-time, CBC padding oracle, CTR nonce reuse, CBC bit flip, GCM tag forgery |
| Classical | Caesar, Vigenere |
| Encodings | Base64/gzip/hex chain |
| Hashes | SHA-256 length extension, CRC-32 forgery |
| PRNG | LCG prediction, Java `Random` state recovery, xorshift128+ recovery |
| ECC | ECDSA nonce reuse, Smart's attack |
| LFSR | Berlekamp-Massey keystream recovery |
| Secret sharing | Shamir threshold reconstruction |
| XOR | repeating-key XOR |
| JWT | `alg=none` forgery |
| DES | double-DES meet-in-the-middle |
| DH | small-subgroup exponent recovery |

Cases that need an optional extra list it in `requires`:

| Case | Extra | Module |
| --- | --- | --- |
| `rsa-roca-coppersmith` | `lattice` | `fpylll` |
| `rsa-boneh-durfee` | `lattice` | `fpylll` |
| `rsa-ecm-factor` | `flint` | `flint` |
| `aes-gcm-tag-forgery` | `gcm` | `galois` |
| `prng-xorshift128plus` | `symbolic` | `z3` |

A missing module turns the case into a skip. The CI corpus job installs the
full extra set and runs `ferm corpus --strict`, so a skipped optional case is a
failure there; the base-dependency jobs run without `--strict` and still cover
the pure-Python cases.

The cases are intentionally small: they are regression tests for the public API
and for the documented workflows, not a benchmark of the attacks' limits.
