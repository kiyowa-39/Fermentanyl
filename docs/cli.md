# `fermentanyl.cli`

`ferm` is the command-line front end. Installing the package creates the
console script; no extra dependency is needed.

```bash
pip install -e .
ferm --version
```

## Triage a file

```bash
ferm solve challenge.txt
ferm solve challenge.txt --json
ferm solve challenge.txt --verbose
ferm solve challenge.txt --explain
ferm solve - --no-classical          # read standard input
```

`ferm solve` prints the detected `kind`, the recovered value and, with
`--verbose` or `--explain`, the detection details. `--json` emits a
JSON-safe object (bytes become hex). `--explain` also prints the classifier's
best guess and lists the detection order. The exit status is `0` when something
other than raw bytes was identified and `1` for raw input.

## Run RSA attacks

```bash
ferm rsa --n 3233 --e 17 --c 2790
ferm rsa --n 3233 --json
ferm rsa --n 3233 --verbose --explain
ferm rsa --n 3233 --e 17 --c 2790 --jobs 2
```

The `rsa` subcommand selects every registered attack whose inputs are present,
runs the cheapest first and verifies each recovered value against the supplied
numbers before accepting it. `--c1/--e1/--c2/--e2` supply a common-modulus
pair; repeated `--n` and `--c` supply the moduli and ciphertexts for Håstad.

Options:

| Option | Meaning |
| --- | --- |
| `--timeout SECONDS` | Per-attack limit. With `--jobs > 1` it becomes the batch deadline. |
| `--budget SECONDS` | Total limit for the whole sweep. |
| `--jobs N` | Run attacks in `N` worker processes. |
| `--max-cost COST` | `cheap`, `moderate` or `expensive`. |
| `--json` | Emit the `AttackResult` dictionary, including every attempt. |
| `--verbose` | Show every attempt, including failures and skips. |
| `--explain` | Show the matching catalogue and why each attack ran or was skipped. |

`--json --explain` adds a `catalogue` list to the JSON object. The exit status is
`0` when an attack succeeded, `1` when nothing worked and `2` for a usage or
runtime error.

## Python API

The runner is importable for scripts and tests:

```python
from fermentanyl.cli import run_attacks
from fermentanyl.results import Budget

result = run_attacks(
    {"n": 1009 * 1013, "e": 17, "c": 2790},
    budget=Budget(total=10, per_attack=2),
    workers=2,
)
result.attack, result.value     # ('fermat_factor', (1009, 1013))
```

Attacks that need an optional dependency are recorded as skipped instead of
stopping the sweep. Callback-driven oracle attacks are excluded by default
because the CLI cannot invent an oracle.
