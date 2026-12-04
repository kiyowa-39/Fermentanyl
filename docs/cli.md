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

Commands have short aliases too: `s` (solve), `ex` (extract), `r` (rsa), `p`
(prng), `c` (crack), `j` (jwt), `co` (corpus), `doc` (doctor), `comp`
(completion), `x`/`invoke` (call), `fn`/`f`/`api` (functions) and `h` (help).
For example, `ferm r --n 3233` runs the RSA sweep.

The front end uses 🍇 as its only emoji: section headings and result markers are
grape-branded so the output stays consistent in terminals and logs.

## Call any library function

`ferm call` exposes the public Python API without a bespoke subcommand for
every function:

```bash
ferm functions                         # every callable function
ferm functions rsa                     # one module
ferm functions fermat                  # search names and summaries
ferm functions --module ecc --signatures
ferm functions --json                  # machine-readable catalogue

ferm call numtheory.modinv --a 17 --m 3120
ferm call classical.caesar_decrypt KHOOR 3
ferm call aes.cbc_encrypt --plaintext hello --key 000102...0f
ferm call rsa.fermat_factor 1022117 --json
ferm call ecc.ec_dlog_bsgs --args-json '{"P": "3,6,97,2,3", ...}'
ferm call aes.cbc_encrypt --help       # function-specific help
```

Arguments can be positional, in signature order, or passed as `--name value`.
Any unambiguous parameter prefix works, and boolean parameters accept
`--pad`/`--no-pad`. Values are converted from the annotated signature:

| Prefix | Meaning |
| --- | --- |
| `hex:0011ff` | Hexadecimal bytes. |
| `b64:QUI=` | Base64 bytes. |
| `str:hello` | Literal text, even if it starts with a prefix. |
| `@path` | Read a file (bytes for byte parameters, text for strings). |
| `json:...` | Structured JSON for lists, mappings and dataclasses. |

Plain text becomes `str` or UTF-8 bytes depending on the parameter. Lists can
be comma-separated, JSON arrays, or repeated options for sequence parameters.
Points accept `x,y,p,a,b` or a JSON object with a nested `curve`; curves accept
`p,a,b`. `--args-json` passes a whole JSON object, which is convenient for
dataclasses and nested values.

`--json` prints `{"function": ..., "result": ...}`. `--raw` writes a bytes or
text result without decoration, and `--output PATH` (or `-o`) writes to a file.
The exit status is `0` for a successful call, `1` when the function returns
`None`, and `2` for a bad invocation.

Functions whose signatures contain a `Callable` are listed with a `[callback]`
marker but cannot be called from the CLI: oracle-driven attacks still need a
Python callback. See [`api.md`](api.md) for the module API.

## Triage a file

```bash
ferm solve challenge.txt
ferm solve challenge.txt --json
ferm solve challenge.txt --verbose
ferm solve challenge.txt --explain
ferm solve - --no-classical          # read standard input
cat challenge.txt | ferm solve       # omitted path also reads standard input
```

`ferm solve` prints the detected `kind`, the recovered value and, with
`--verbose` or `--explain`, the detection details. `--json` emits a
JSON-safe object (bytes become hex). `--explain` also prints the classifier's
best guess and lists the detection order. The exit status is `0` when something
other than raw bytes was identified and `1` for raw input.

## Inspect extracted material

```bash
ferm extract challenge.txt
ferm extract public.pem --json
cat challenge.txt | ferm extract
```

`ferm extract` runs `extract.extract` without an attack sweep. It reports
`rsa_private_key`/`rsa_public_key` for PEM or DER keys, `json` for a JSON (or
Base64-wrapped JSON) object, `values` for labelled `n`/`e`/`c` text and `raw`
otherwise. `--json` serialises key dataclasses as plain objects and bytes as
hex. The exit status is `0` when structured material was found and `1` for raw
bytes.

## Check the installation

```bash
ferm doctor
ferm doctor --json
```

`ferm doctor` prints the package version, interpreter, platform, package path,
native-extension status and the required/optional dependency matrix, including
the install command for anything missing. It also reports the bundled corpus
when run from a checkout. The exit status is `1` if either required dependency
(`pycryptodome`, `sympy`) cannot be imported. The same data is available from
Python through [`fermentanyl.diagnostics`](diagnostics.md).

## Shell completion

```bash
ferm completion                 # guess the shell from $SHELL
ferm completion bash            # eval "$(ferm completion bash)"
ferm completion zsh > ~/.zfunc/_ferm
ferm completion fish | source
ferm completion bash --output ~/.ferm-completion.bash
```

The generated scripts complete command names, aliases and every long/short
option, and fall back to file completion for arguments. `zsh` expects the file
to live in an `$fpath` directory (for example `~/.zfunc`).

## Decode encoding layers

```bash
ferm decode challenge.txt
ferm decode challenge.txt --max-depth 20
ferm decode challenge.txt --all            # rank single-layer candidates
ferm decode challenge.txt --all --json
ferm decode challenge.txt --raw > payload.bin
cat challenge.txt | ferm decode
```

`ferm decode` calls the recursive `decoders.auto_decode` pipeline and prints the
decoded value plus the decoder names in order. `--all` instead lists every
plausible single-layer decoding with its score, which is useful when the
automatic ranking prefers the wrong branch. `--raw` writes the decoded bytes
without decoration. The exit status is `0` when at least one layer was peeled
(or a candidate was found with `--all`) and `1` otherwise.

## Extract flags

```bash
ferm flag challenge.txt
ferm flag challenge.txt --all
ferm flag output.txt --prefix HTB --prefix picoCTF
ferm flag notes.txt --pattern 'KEY=[A-Za-z0-9]+' --no-defaults
ferm flag challenge.txt --all --json
```

`ferm flag` uses `flags.find_flags`, so it recognises `flag{...}`, `CTF{...}`
and event prefixes such as `picoCTF{...}`. By default it prints the first match;
`--all` prints every distinct match in document order. `--prefix` adds a literal
prefix and `--pattern` adds a regular expression; combine either with
`--no-defaults` to search only for your own shapes. `--case-sensitive` disables
the default case-insensitive matching. The exit status is `0` when a flag was
found and `1` otherwise.

## Run RSA attacks

```bash
ferm rsa --n 3233 --e 17 --c 2790
ferm rsa --file challenge.txt
ferm rsa --file public.pem --json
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
| `--file PATH` | `-f` | Parse `n`/`e`/`c`/... from a text, JSON, PEM or DER challenge file; `-` reads stdin. Explicit flags override parsed values. |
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
