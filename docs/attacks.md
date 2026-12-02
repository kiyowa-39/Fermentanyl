# Which attack applies?

Use this page as a triage map: start from the shape of the challenge data, then
open the module page for the exact callback or parameter contract. Every attack
in this table is also registered in `fermentanyl.registry`, so the CLI can list
the candidates for a set of fields:

```bash
ferm solve challenge.txt --explain
ferm rsa --n 3233 --e 17 --c 2790 --explain
```

```python
from fermentanyl.registry import find

[attack.name for attack in find(inputs=["n", "e", "c"], max_cost="cheap")]
```

## First move

1. Run `ferm solve challenge.txt --explain`. It peels encoding chains, recognises
   hashes and PEM keys, and reports a likely domain.
2. If the file contains labelled integers (`n = ...`, `e = ...`, `c = ...`),
   `ferm rsa` runs every matching RSA attack cheapest-first.
3. If the challenge gives a live service, wrap the query in a Python callable and
   use the oracle attack in the matching module.
4. If the challenge is a code-review task (a custom PRNG, a flawed MAC, a curve
   with a suspicious order), go straight to the relevant module page.

## RSA and integer factorisation

| What you have | Try first | Notes |
| --- | --- | --- |
| `n` only | `fermat_factor`, `pollard_rho`, `pollard_p_minus_1`, `williams_p_plus_1` | Close primes, small factors, smooth `p-1` or `p+1`. |
| `n` only, larger factors | `ecm_factor` | Needs the `flint` extra; practical for factors up to roughly 60 bits. |
| `n` only, Infineon fingerprint | `roca_detect` | Detects ROCA; it does not factor the key space. |
| Several `n` values | `batch_gcd` | A shared prime across generated keys. |
| `n`, `phi(n)` | `known_phi` | Solves the quadratic for `p` and `q`. |
| `n`, `e`, `d` | `factor_with_private_exponent` | Handles multi-prime moduli. |
| `n`, `e`, `dp` or `dq` | `known_private_crt_exponent` | A leaked CRT exponent is enough. |
| `n`, high bits of `p` | `factor_with_known_bits` | Coppersmith; needs `fpylll`. |
| `n`, `e`, `c`, small `e` | `small_e_root` | `m**e` never wrapped the modulus. |
| `n`, `e`, `c`, small `d` | `wiener_attack`, then `boneh_durfee` | `small_private_exponent_attack` chains them. |
| One `n`, two exponents and ciphertexts | `common_modulus_attack` | `gcd(e1, e2) == 1`. |
| `e` ciphertexts, `e` coprime moduli | `hastad_broadcast` | CRT then an exact `e`-th root. |
| Two related plaintexts | `franklin_reiter` | `m2 = a*m1 + b`. |
| An LSB or parity oracle | `lsb_oracle_attack` | Callback receives an integer ciphertext. |
| A PKCS#1 v1.5 validity oracle | `bleichenbacher_attack` | Callback returns `True` for `00 02` blocks. |
| A faulty CRT signature | `crt_fault_attack` | `gcd(sig^e - m, n)` splits `n`. |
| A lax e=3 signature verifier | `small_e_signature_forgery` | Classic Bleichenbacher '06 forgery. |
| Rabin ciphertext and factors | `rabin_decrypt` | Returns all four square roots. |
| Paillier private values | `paillier_decrypt` | `n`, `lambda`, `mu`. |

## AES and other block/stream ciphers

| What you have | Try first | Notes |
| --- | --- | --- |
| Repeated 16-byte blocks | `detect_ecb`, `ecb_repeated_blocks` | ECB leaks structure. |
| An ECB encryption oracle | `ecb_byte_at_a_time` | Callback returns `encrypt(attacker_bytes)`. |
| A CBC padding oracle | `cbc_padding_oracle` | Callback returns whether the block decrypts to valid PKCS#7. |
| A CBC cookie you can edit | `cbc_bit_flip`, `cbc_bit_flip_iv` | Change `user` to `admin` without the key. |
| Two CTR messages with one nonce | `ctr_nonce_reuse`, `ctr_recover`, `ctr_forge` | The keystream cancels. |
| Many XOR/CTR messages with one pad | `many_time_pad_crib_drag` | Drag a known fragment across the set. |
| GCM nonce reuse | `gcm_nonce_reuse` | Recovers plaintext XOR without extra dependencies. |
| GCM nonce reuse plus tags | `gcm_recover_hash_key`, `gcm_forge_tag` | Needs the `gcm` extra (`galois`). |
| ChaCha20-Poly1305 nonce reuse | `chacha20_poly1305_nonce_reuse` | Recovers plaintext XOR. |
| An unpadded fixed-length CBC-MAC | `cbc_mac_length_extension` | Extend a single-block MAC. |
| RC4 keystream | `rc4`, `rc4_keystream` | Encrypt and decrypt are the same operation. |

## Classical ciphers and encodings

| Symptom | Try first |
| --- | --- |
| Single shift, English-looking | `caesar_bruteforce` |
| Repeating-key polyalphabetic | `vigenere_break`, `beaufort_break` |
| Letter substitution | `substitution_break` |
| Affine parameters | `affine_bruteforce` |
| Transposition with rails | `rail_fence_bruteforce` |
| Known plaintext and a matrix | `hill_recover_key` |
| Atbash, Playfair, Bifid, Polybius, ADFGVX, columnar | The matching `*_decrypt` helper |
| Nested Base64/hex/Morse/compression | `decoders.auto_decode`, `solve` |
| Base58/62/85/91, binary, octal, ROT47, HTML, uuencode | The matching decoder in `fermentanyl.decoders` |

## Hashes, MACs and passwords

| Symptom | Try first |
| --- | --- |
| Hex digest of unknown type | `identify_hash` |
| Secret-prefix MAC and a length | `sha256_length_extension` (also MD5/SHA-1/SHA-512) |
| CRC-32 treated as a checksum | `crc32_forge` |
| Dictionary attack | `crack_hash`, `ferm crack --wordlist` |
| Mask or rule attack | `mask_attack`, `rule_attack`, `ferm crack --mask/--rules` |
| External GPU tooling | `hashcat_crack`, `john_crack` |

## PRNGs

| What you have | Try first | Notes |
| --- | --- | --- |
| Consecutive LCG outputs | `lcg_recover`, `lcg_next` | The modulus can be inferred or supplied. |
| 624 MT19937 outputs | `mt19937_clone` | Python's `random` module. |
| Truncated 31-bit MT outputs | `mt19937_clone_partial`, `php_mt_rand_clone` | Needs 1248 outputs. |
| Sparse partial MT outputs | `mt19937_clone_z3` | Needs the `symbolic` extra. |
| Java `nextInt()` values | `java_random_recover`, `java_random_seed` | Two outputs are enough. |
| glibc `rand()` outputs | `glibc_rand_recover` | Needs z3 and about 100 outputs. |
| xorshift128+ outputs | `xorshift128plus_recover` | Needs z3. |
| A small seed space | `seed_search`, `ferm prng ... --search-seed` | Supports resumable checkpoints. |

## Elliptic curves and Diffie-Hellman

| What you have | Try first | Notes |
| --- | --- | --- |
| Two ECDSA signatures with one nonce | `ecdsa_nonce_reuse` | Sony PS3-style failure. |
| A known nonce | `ecdsa_known_nonce` | Recovers `d` directly. |
| Biased nonces | `lattice.ecdsa_biased_nonce` | Needs `fpylll`. |
| Curve order equals `p` | `smart_attack` | Anomalous curve. |
| Small embedding degree | `mov_attack` | Needs SageMath. |
| Singular curve | `singular_curve_dlog` | Maps to `F_p+` or `F_p*`. |
| A curve without subgroup validation | `small_subgroup_attack`, `invalid_curve_attack` | Callback computes `d*P`. |
| Smooth group order | `pohlig_hellman_ecc`, `ec_dlog_bsgs` | Generic ECDLP helpers. |
| DH without subgroup validation | `dh_small_subgroup_attack` | Callback computes `element**d mod p`. |
| ElGamal ciphertext | `elgamal_decrypt` | Needs the private exponent. |

## Other challenge families

| Symptom | Try first |
| --- | --- |
| LFSR keystream prefix | `lfsr_predict`, `berlekamp_massey` |
| Shamir shares | `shamir_combine` |
| XOR secret splitting | `xor_combine` |
| JWT HMAC secret | `jwt_crack` |
| JWT accepting `alg=none` | `jwt_forge_none` |
| JWT algorithm confusion | `jwt_alg_confusion` |
| Double DES with a small key set | `double_des_mitm` |
| 3DES with a known middle key | `triple_des_mitm_known_middle` |
| DES weak or semi-weak keys | `des_is_weak_key`, `des_is_semiweak_key` |
| Small subset-sum instance | `subset_sum_mitm` |
| XOR key split | `meet_in_the_middle_xor` |
| Small polynomial roots modulo a divisor | `lattice.coppersmith` |
| Hidden-number samples | `lattice.hidden_number_problem` |

## Cost and optional dependencies

The registry ranks attacks as `cheap`, `moderate` or `expensive`. The CLI runs
cheap attacks first and stops when a verified result appears:

```bash
ferm rsa --n "$N" --e 3 --c "$C" --max-cost moderate --timeout 10 --budget 60
```

| Extra | Unlocks |
| --- | --- |
| `fast` (`gmpy2`) | Faster big-integer roots and modular arithmetic |
| `lattice` (`fpylll`) | Boneh-Durfee, Coppersmith, HNP, biased-nonce ECDSA |
| `symbolic` (`z3-solver`) | Symbolic MT19937, glibc and xorshift128+ recovery |
| `flint` (`python-flint`) | ECM factorisation |
| `gcm` (`galois`) | GCM tag forgery and GHASH key recovery |
| SageMath on `PATH` | `mov_attack` |

A missing optional dependency raises `MissingDependencyError` with the install
command; it never silently skips to a wrong answer.

## Worked examples

The [regression corpus](corpus.md) contains 25 small challenges that follow
these branches end to end. `ferm corpus --list` shows the categories, and each
case's `solve.py` is a copy-pasteable example of the intended workflow.

Per-module details and callback signatures live in the module pages linked from
the [documentation index](index.md).
