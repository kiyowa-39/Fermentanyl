# `fermentanyl.bruteforce`

Hashcat-style masks and rules, optional wrappers around installed `hashcat` and
`john` binaries, and the usual JWT attacks.

The pure-Python engine is for CTF-sized keyspaces. When a job is larger than a
Python loop should handle, the wrappers hand it to the real cracker; both
binaries are optional and the module never installs or downloads anything.

## Masks

A mask is a hashcat-style pattern: `?l` lowercase, `?u` uppercase, `?d` digits,
`?s` symbols, `?a` all printable ASCII, `?b` all bytes. `??` is a literal `?`
and any other character is itself. Custom position sets use `?1` to `?4`.

```python
from fermentanyl.bruteforce import iter_mask, mask_attack, mask_keyspace
from fermentanyl.hashes import hash_data

mask_keyspace("?d?d")                  # 100
list(iter_mask("?d"))[:3]              # [b'0', b'1', b'2']

mask_attack(hash_data("7"), "?d")      # b'7'
mask_attack(hash_data("ab"), "?l?l", custom_charsets={"1": "ab"})
```

`mask_attack` hashes each candidate in chunks. Pass `workers=` to split the
keyspace across processes (the parallel path is used when no progress callback
or checkpoint is configured), and `checkpoint_path=` to resume a sequential
sweep after a crash. A checkpoint records the next index and the found value; it
is rejected when the mask, algorithm or target digest changes.

## Rules

`apply_rule` implements the common hashcat rule subset: `:`, `l`, `u`, `c`,
`C`, `t`, `r`, `d`, `f`, `q`, `sXY`, `^X`, `$X` and `pN`.

```python
from fermentanyl.bruteforce import apply_rule, rule_attack

apply_rule(b"abc", "u$1")                       # b'ABC1'
rule_attack(target, "words.txt", ["u", "u$1"])  # first matching candidate
```

`rule_attack` counts `len(words) * len(rules)` candidates and parallelises the
same way as the mask engine.

## External crackers

`hashcat_crack` and `john_crack` locate the binary on `PATH` (override with
`$HASHCAT` / `$JOHN`, or pass `binary=`). They use a temporary potfile and
outfile, never invoke a shell, and return the plaintext or `None`.

```python
from fermentanyl.bruteforce import hashcat_crack, john_crack

hashcat_crack(digest, mask="?a?a?a?a?a?a", algorithm="sha256")
john_crack(digest, wordlist="rockyou.txt", algorithm="md5")
```

Mode and format names come from `hashcat_mode()` and `john_format()`; the
algorithm names are the same ones `fermentanyl.hashes` uses. A missing binary
raises `MissingDependencyError`, a bad argument combination raises
`ValueError`, and a non-zero cracker exit status raises `FermentanylError`.

## JWT

`jwt_crack` checks an HS256/HS384/HS512 token against a wordlist or mask. The
signature is verified with `hmac.compare_digest` on the raw signing input, so it
does not depend on the hash-cracking helpers.

```python
from fermentanyl.bruteforce import jwt_crack, jwt_forge_none, jwt_alg_confusion

jwt_crack(token, wordlist="secrets.txt")
jwt_crack(token, mask="?d?d?d?d")            # small keyspaces only

jwt_forge_none(token)                       # alg=none, empty signature
jwt_forge_none(token, claims={"admin": True})
jwt_alg_confusion(token, public_key_pem)    # HS256 signed with the PEM bytes
```

`jwt_crack` raises `AttackNotApplicable` for a non-HMAC `alg` header, which is
the signal to try `jwt_alg_confusion` instead. `jwt_forge_none` and
`jwt_alg_confusion` only rewrite the header and re-sign; they do not claim the
server accepts the result.

## Progress and budgets

`mask_attack` accepts a `progress(done, total, elapsed, eta)` callback on the
sequential path. The external wrappers accept `timeout=`. For the same
interface on PRNG seed searches, see [`prng`](prng.md).
