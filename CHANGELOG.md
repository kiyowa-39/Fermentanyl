# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-04

### Added

- `fermentanyl.diagnostics` and `ferm doctor`: version, interpreter, platform,
  required/optional dependency availability, native-extension status and corpus
  summary, with `--json` output.
- `ferm completion bash|zsh|fish`: generated shell completion for commands,
  aliases and every option, with `--output` and `$SHELL` detection.
- `ferm extract PATH`: inspect structured RSA values, JSON and key material
  without running the attack sweep.
- `python -m fermentanyl` runs the same CLI as the `ferm` console script.
- `aes.poly1305_verify`, `aes.chacha20_poly1305_mac_data` and
  `aes.chacha20_poly1305_forge_tag` for constant-time tag checks, RFC 8439 MAC
  framing and tag forgery when the one-time Poly1305 key is known.
- `ferm decode` peels encoding/compression layers, lists ranked single-layer
  candidates with `--all`, and writes raw bytes with `--raw`.
- `ferm flag` extracts `flag{...}`/`CTF{...}` tokens, supports `--all`,
  custom `--prefix`/`--pattern` values and JSON output.
- `ferm rsa --file PATH` parses `n`/`e`/`c`/... from text, JSON, PEM or DER
  challenge files (and `-` for stdin) before running the attack sweep.
- `ferm solve`, `ferm decode` and `ferm flag` read standard input when the path
  is omitted, so `cat challenge.txt | ferm solve` works.
- `decoders.base32_encode`/`base32_decode` and `decoders.url_encode`/
  `url_decode`, matching the existing `base32` and `url` auto-detection steps.
- `extract_rsa` now reads PEM/DER keys in addition to labelled text and JSON.

### Fixed

- CLI JSON output now serialises dataclasses (RSA keys), sets and paths through
  `api.to_jsonable`, so `ferm extract` and `ferm solve --json` no longer print
  Python `repr` strings for key objects.
- The attack registry now maps logical challenge fields to real function
  parameters, so `ferm rsa` runs `small_e_root`, `hastad_broadcast`,
  `rabin_decrypt`, `paillier_decrypt`, `hill_recover_key`, `mask_attack`,
  `rule_attack` and `seed_search` instead of failing with `TypeError`.
- `factor_with_known_bits` now declares its required `unknown_bits` input, and
  `hastad_broadcast` reports a single-value call as `AttackNotApplicable`
  instead of leaking a `TypeError`.
- `extract_rsa` no longer emits a Base64 deprecation warning for PEM text.

## [0.3.5] - 2026-12-03

### Added

- `ferm help`, `ferm help <command>`, `ferm help flags`, `ferm help attacks`
  and `ferm help examples`, with `--json` output for scripting.
- Grape-branded help and result output. 🍇 is the only emoji the CLI prints.
- Short aliases for common flags (`-j/--json`, `-v/--verbose`, `-w/--jobs`,
  `-t/--timeout`, ...) and for commands (`s`, `r`, `p`, `c`, `j`, `co`, `h`).
- Unambiguous long-flag prefixes are documented and surfaced in
  `ferm help flags`; ambiguous prefixes report their candidates.
- `ferm` with no arguments prints the overview instead of a usage error, and
  `ferm --help`/`ferm <command> --help` use the rich help renderer.
- `ferm functions` lists and searches every public library function, with
  `--module`, `--signatures`, `--callbacks` and `--json` filters.
- `ferm call <module.function>` invokes almost the whole Python API, with
  positional or `--name` arguments, unambiguous parameter prefixes,
  `hex:`/`b64:`/`str:`/`@file`/`json:` values, `--args-json`, `--raw`,
  `--json` and `--output`.
- New `fermentanyl.api` module: function catalogue, name resolution, value
  parsing and JSON-safe result serialisation.

### Changed

- CLI usage errors now carry grape-branded hints, typo suggestions and the
  relevant subcommand usage.

## [0.3.0] - 2026-12-03

### Added

- `fermentanyl.classical` gained the remaining textbook ciphers: Polybius
  squares (`polybius_square`, `polybius_encode`, `polybius_decode`), Hill with
  known-plaintext key recovery (`hill_encrypt`, `hill_decrypt`,
  `hill_recover_key`), Vigenere autokey, Beaufort with `beaufort_break`,
  Bifid, columnar transposition and ADFGVX.
- `fermentanyl.des`: DES/3DES block and ECB helpers, parity normalization,
  weak/semi-weak key detection, 3DES component/strength inspection, double-DES
  meet-in-the-middle and the known-middle-key 3DES meet-in-the-middle.
- `fermentanyl.lfsr`: LFSR stepping/keystream generation, Berlekamp-Massey
  recurrence recovery and verified keystream prediction.
- `fermentanyl.secretsharing`: Shamir split/combine over a prime field plus
  all-or-nothing XOR secret splitting.
- `fermentanyl.mitm`: generic XOR key-split meet-in-the-middle and subset-sum
  meet-in-the-middle with a memory guard.
- Registry entries and known-answer tests for Hill key recovery, Beaufort
  breaking, Berlekamp-Massey, Shamir reconstruction, double/3DES
  meet-in-the-middle, subset sum and XOR key splitting.
- `fermentanyl.prng` gained generator-specific recovery: `java_random_recover`
  (`java.util.Random`), `mt19937_clone_partial` / `php_mt_rand_clone` (truncated
  31-bit MT19937), `mt19937_clone_z3` (symbolic MT), `glibc_rand_recover` and
  `xorshift128plus_recover` (z3), plus `seed_search` with parallel chunks,
  progress callbacks and resumable checkpoints.
- `fermentanyl.bruteforce`: hashcat-style masks (`parse_mask`, `iter_mask`,
  `mask_attack`), a practical rule subset (`apply_rule`, `rule_attack`), optional
  `hashcat`/`john` subprocess wrappers with mode mapping and timeouts, and JWT
  `jwt_crack`, `jwt_forge_none` and `jwt_alg_confusion`.
- `ferm prng`, `ferm crack` and `ferm jwt` subcommands.
- `symbolic` extra (`z3-solver`) for the z3-backed recovery helpers.
- A `z3` backend probe in `fermentanyl.backends`.
- Native seed-search scaffold (`src/fermentanyl/native/`, `fermentanyl._native`)
  with a pure-Python fallback and parity tests. The extension is opt-in: the
  default wheel stays pure Python, and `scripts/build_native.py` builds a wheel
  with `SKBUILD_WHEEL_CMAKE=true`.
- `benchmarks/seed_search.py` compares the native seed-search kernel with the
  pure-Python fallback (non-gating).
- The solver now recognises integer output sequences and JWT-shaped inputs.
- Registry entries and known-answer tests for the new PRNG and brute-force
  attacks.
- `fermentanyl.lattice`: `lll_reduce`, `bkz_reduce`, `cvp_closest_vector`,
  `coppersmith`, `hidden_number_problem` and `ecdsa_biased_nonce` (fpylll; the
  `lattice` extra also installs cysignals, which fpylll omits from its metadata).
- RSA additions: `known_phi`, `known_private_crt_exponent`,
  `factor_with_known_bits` (Coppersmith), `small_e_signature_forgery`,
  `pollard_rho`, `ecm_factor` (python-flint), `roca_detect`, `rabin_encrypt`,
  `rabin_decrypt`, and Paillier `paillier_keygen` / `paillier_encrypt` /
  `paillier_decrypt`.
- ECC additions: `smart_attack` for anomalous curves, `mov_attack` via the Sage
  subprocess, and Montgomery/Weierstrass/twisted-Edwards model conversions.
- AES additions: `gcm_recover_hash_key` and `gcm_forge_tag` (galois),
  `poly1305`, ChaCha20-Poly1305 encrypt/decrypt and nonce reuse,
  `many_time_pad_crib_drag`, `cbc_mac` and `cbc_mac_length_extension`.
- `flint` (`python-flint`) and `gcm` (`galois`) optional extras, with a CI matrix
  that installs each extra independently.
- `fermentanyl.corpus`: a deterministic 31-case regression suite of CTF-style
  challenges under `corpus/`, with a manifest loader, per-case worker-process
  timeouts, skip-on-missing-extra handling and the `ferm corpus` subcommand.
  The suite now includes ROCA fingerprint triage and residue Coppersmith,
  Boneh-Durfee, ECM factorisation, GCM tag forgery and xorshift128+ recovery;
  cases that need
  fpylll, python-flint, galois or z3 declare it in `requires`, and the
  full-extra CI job runs them with `--strict`.
  `scripts/build_corpus.py` regenerates the fixtures.
- `docs/attacks.md`: a "which attack applies?" triage map from challenge shape
  to module function, plus `docs/corpus.md`, `docs/benchmarks.md` and
  `docs/docker.md`.
- `benchmarks/attacks.py`: non-gating microbenchmarks for the RSA, AES,
  classical, decoder, hash, LFSR, PRNG, ECC and DES hot paths.
- A `Dockerfile` (Python 3.12-slim, non-root, `FERMENTANYL_EXTRAS` build arg,
  `ferm` entrypoint) and `.dockerignore`.

### Changed

- The build backend is now `scikit-build-core` instead of `hatchling`, which is
  the prerequisite for the optional C++ extension. The version still comes from
  `__version__` in `src/fermentanyl/__init__.py` (via the
  `scikit_build_core.metadata.regex` dynamic-metadata provider), the wheel is
  still `py3-none-any`, and the sdist contents are unchanged; `python -m build`
  and `scripts/release.py` keep working without edits.

### Fixed

- `scripts/release.py` now runs the gate first, then bumps the version, then
  builds and checks the bumped artifacts; stale `dist/` files are removed
  before building.
- `ferm corpus` treats a `requires` module that is installed but fails to
  import (for example `fpylll` without `cysignals`) as missing instead of
  failing the case, and the native all-extras CI job installs every extra from
  `pyproject.toml` rather than a hand-picked subset.

## [0.2.0] - 2026-11-30

### Added

- `scripts/release.py`: one-command release helper that runs the gate, bumps
  `__version__`, updates `CHANGELOG.md`, tags the commit, pushes and creates
  the GitHub release; `docs/releasing.md` documents PyPI trusted publishing,
  the manual fallback and troubleshooting.
- `fermentanyl.results`: `Attempt` and `AttackResult` records with confidence,
  elapsed time and failure reasons, plus a `Budget` that combines a global
  deadline with a per-attack timeout.
- `fermentanyl.registry`: a declarative `Attack` catalogue (name, category,
  inputs, cost, preconditions, optional dependencies, `needs_oracle`) seeded
  with the five RSA attacks that already have known-answer tests, and
  `find`/`select` filters for the solver.
- `fermentanyl.backends`: capability probing for `gmpy2`, `fpylll`,
  `python-flint` and SageMath, `load()` with install hints, process-based
  `run_with_timeout`/`map_parallel` that kill runaway workers, and a
  `run_sage` subprocess bridge that passes numbers as argv instead of code.
- `AttackTimeout`, raised when an attack, budget or backend call runs out of
  time.
- `fermentanyl.extract`: `parse_values` for `n = 0x...`-style text,
  `extract_rsa` for JSON and Base64-wrapped JSON, PEM/DER key parsing, and
  `extract`/`extract_file` triage that never raises on unparseable bytes.
- `fermentanyl.flags`: `find_flags`, `first_flag` and `has_flag` for
  `flag{}`/`CTF{}`/event prefixes and custom regular expressions.
- `fermentanyl.cli`: the `ferm` console script with `ferm solve` and
  `ferm rsa`, `--json`/`--verbose`/`--explain`, verified cheapest-first attack
  sweeps, per-attack and global budgets, and process-parallel execution.
- `fermentanyl.decoders`: Base58/62/85/91, binary, octal, Morse, ROT47, HTML,
  gzip/bzip2/zlib and uuencode decoders, plus `decode_candidates`,
  `auto_decode`, `quadgram_score`, `shannon_entropy` and `text_score` ranking.
- `fermentanyl.solve`: `classify` ranks RSA, encoding, hash, ECC, symmetric,
  PRNG, classical, text and raw inputs; `solve` now peels the new decoder
  layers, stops on flags and reports the recovered flag in `details`.
- `fermentanyl.classical.auto_decode` now delegates to the extended decoder
  chain while keeping its original signature and return value.

### Changed

- The `Publish` workflow verifies that the release tag matches the built
  version, can be run manually with a tag, publishes PEP 740 attestations,
  and refuses to cancel an upload already in progress.

## [0.1.0] - 2026-11-28

### Added

- `fermentanyl.utils`: forgiving int/bytes/hex conversions, XOR helpers,
  repeating-key XOR breaking, block splitting, and English scoring.
- `fermentanyl.numtheory`: extended GCD, modular inverse, CRT with non-coprime
  moduli, Tonelli-Shanks, integer roots, BSGS/Pollard-rho discrete logs, and
  sympy-backed primality/factoring helpers.
- `fermentanyl.rsa`: PEM key loading, raw key wrappers, common-modulus and
  Hastad broadcast attacks, small-e root, Wiener and Boneh-Durfee small-`d`
  attacks, Fermat, Pollard p-1, Williams p+1, batch GCD, Franklin-Reiter, CRT
  fault recovery, multi-prime factoring from `(n, e, d)`, Bleichenbacher, and
  LSB-oracle attacks.
- `fermentanyl.aes`: PKCS#7 helpers, ECB/CBC/CTR/GCM wrappers, ECB detection,
  CBC padding-oracle decryption, ECB byte-at-a-time recovery, CBC bit-flipping,
  CTR/GCM nonce-reuse recovery, CTR forgery, and RC4.
- `fermentanyl.ecc`: short-Weierstrass curves, secp256k1 and P-256 parameters,
  ECDSA signing/verification, nonce-reuse and known-nonce recovery, BSGS,
  Pohlig-Hellman, singular-curve mapping, small-subgroup and invalid-curve
  attacks.
- `fermentanyl.classical`: Caesar, Vigenere, substitution breaking, affine,
  Atbash, rail fence, Playfair, Bacon, Base16/Base32/Base64/URL helpers, and
  nested encoding detection.
- `fermentanyl.hashes`: hash identification, MD5/SHA-1/SHA-256/SHA-512 length
  extension, CRC-32 forging, dictionary cracking, and brute-force cracking.
- `fermentanyl.prng`: LCG parameter recovery and MT19937 state cloning.
- `fermentanyl.dh`: Diffie-Hellman shared secrets, ElGamal, and small-subgroup
  exponent recovery.
- `fermentanyl.solve`: heuristic auto-detection for RSA material, encodings,
  hashes, Caesar shifts, single-byte XOR, and raw data.
- Type hints throughout and a `py.typed` marker.
- Per-module documentation under `docs/`, including a full README function
  reference with signatures, return values, aliases, and failure behavior.

[Unreleased]: https://github.com/kiyowa-39/fermentanyl/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/kiyowa-39/fermentanyl/compare/v0.3.5...v0.4.0
[0.3.5]: https://github.com/kiyowa-39/fermentanyl/compare/v0.3.0...v0.3.5
[0.3.0]: https://github.com/kiyowa-39/fermentanyl/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kiyowa-39/fermentanyl/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kiyowa-39/fermentanyl/releases/tag/v0.1.0
