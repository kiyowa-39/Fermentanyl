# `fermentanyl.cli`

`ferm` is the command-line front end. Installing the package creates the
console script; no extra dependency is needed.

```bash
pip install -e .
ferm --version
```

## Help and flag shortcuts

```bash
ferm help                  # overview, commands and quick start
ferm help rsa              # one command's options and examples
ferm help flags            # every flag, alias and shortest prefix
ferm help attacks          # registry catalogue with optional dependencies
ferm help examples         # recipes grouped by command
ferm help flags --json     # machine-readable help
```

Every long flag accepts any unambiguous prefix, so `--v` and `--verbose` are
the same flag. Ambiguous prefixes are rejected with the candidate list, for
example `--j` in `ferm rsa` matches both `--jobs` and `--json`; use `--jo` or
`--js` instead. Common flags also have short aliases such as `-j`/`--json`,
`-v`/`--verbose`, `-w`/`--jobs` and `-t`/`--timeout`.

Commands have short aliases too: `s` (solve), `r` (rsa), `p` (prng), `c`
(crack), `j` (jwt), `co` (corpus) and `h` (help). For example, `ferm r --n 3233`
runs the RSA sweep.

The front end uses 🍇 as its only emoji: section headings and result markers are
grape-branded so the output stays consistent in terminals and logs.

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

| Option | Short | Meaning |
| --- | --- | --- |
| `--n INT` | `-n` | Modulus; repeat for Håstad broadcast. |
| `--e INT` | `-e` | Public exponent. |
| `--c INT` | `-c` | Ciphertext; repeat for Håstad broadcast. |
| `--timeout SECONDS` | `-t` | Per-attack limit. With `--jobs > 1` it becomes the batch deadline. |
| `--budget SECONDS` | `-b` | Total limit for the whole sweep. |
| `--jobs N` | `-w` | Run attacks in `N` worker processes. |
| `--max-cost COST` | `-m` | `cheap`, `moderate` or `expensive`. |
| `--json` | `-j` | Emit the `AttackResult` dictionary, including every attempt. |
| `--verbose` | `-v` | Show every attempt, including failures and skips. |
| `--explain` | `-x` | Show the matching catalogue and why each attack ran or was skipped. |

`--json --explain` adds a `catalogue` list to the JSON object. The exit status is
`0` when an attack succeeded, `1` when nothing worked and `2` for a usage or
runtime error.

## Recover PRNG state

```bash
ferm prng java 1019800440 3683314421
ferm prng mt19937 outputs.txt --next 10 --json
ferm prng glibc_rand values.txt --next 5
ferm prng xorshift128plus 14952619425359064499 3668201511080300883 --json
ferm prng python outputs.txt --search-seed --max-seed 1000000 --jobs 4
```

`outputs` accepts integers (decimal by default, or `0x...`; `--hex` parses every
token as hexadecimal) or a path to a file containing whitespace/comma-separated
values. `--next` controls how many future values to print. `--search-seed`
brute-forces the seed instead of recovering the state, with `--max-seed`,
`--jobs` and `--checkpoint` for long sweeps. Generators that need z3 report a
`MissingDependencyError` naming the `symbolic` extra.

## Crack a digest

```bash
ferm crack 7902699be4... --mask "?d?d?d"
ferm crack 7902699be4... --wordlist words.txt --rules u --rules 'u$1'
ferm crack 7902699be4... --mask "?a?a?a?a?a?a" --hashcat
ferm crack 7902699be4... --wordlist words.txt --john --algorithm md5
```

Without `--hashcat`/`--john` the pure-Python mask, rule or dictionary engine
runs. `--checkpoint` makes a mask sweep resumable; `--timeout` bounds an
external cracker.

## JWT

```bash
ferm jwt "$TOKEN" --wordlist secrets.txt
ferm jwt "$TOKEN" --mask "?d?d?d?d" --jobs 4
ferm jwt "$TOKEN" --forge-none
ferm jwt "$TOKEN" --public-key public.pem
```

The token is read from the argument; `--forge-none` rewrites the header with
`alg=none`, while `--public-key` performs the RSA→HS256 algorithm-confusion
forgery.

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
