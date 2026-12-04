# fermentanyl documentation

Short, task-focused notes for each module. The [README](../README.md) has the
full function table and installation instructions.

| Module | What it covers |
| --- | --- |
| [`utils`](utils.md) | Forgiving conversions, XOR, block splitting, text scoring |
| [`numtheory`](numtheory.md) | CRT, modular roots, discrete logs, factoring |
| [`rsa`](rsa.md) | Key parsing, factoring, Coppersmith/partial-key and RSA attacks |
| [`aes`](aes.md) | AES modes, PKCS#7, GCM forgery, Poly1305/ChaCha20 and CBC-MAC |
| [`dh`](dh.md) | Diffie-Hellman, ElGamal and small-subgroup attacks |
| [`ecc`](ecc.md) | Curve arithmetic, ECDSA, Smart/MOV and model conversions |
| [`lattice`](lattice.md) | LLL/BKZ/CVP, Coppersmith, HNP and biased-nonce ECDSA |
| [`classical`](classical.md) | Caesar, Vigenere, autokey/Beaufort, Hill, Bifid, Polybius, ADFGVX, transposition, Playfair, encodings |
| [`decoders`](decoders.md) | Base58/62/85/91, binary, octal, Morse, ROT47, compression, uuencode, ranking |
| [`des`](des.md) | DES/3DES block helpers, weak keys, double-DES meet-in-the-middle |
| [`lfsr`](lfsr.md) | Linear-feedback shift registers, Berlekamp-Massey, keystream prediction |
| [`mitm`](mitm.md) | XOR key-split and subset-sum meet-in-the-middle searches |
| [`secretsharing`](secretsharing.md) | Shamir threshold shares and XOR secret splitting |
| [`hashes`](hashes.md) | Hash identification, length extension, CRC forging, cracking |
| [`prng`](prng.md) | LCG, MT19937 (full and truncated), Java, glibc, xorshift128+, seed search |
| [`bruteforce`](bruteforce.md) | Hashcat-style masks and rules, hashcat/john wrappers, JWT attacks |
| [`solve`](solve.md) | Heuristic challenge-data triage |
| [`extract`](extract.md) | RSA material from labelled text, JSON/Base64 JSON, PEM/DER |
| [`diagnostics`](diagnostics.md) | Version, interpreter, optional-dependency and corpus diagnostics |
| [`flags`](flags.md) | Flag-prefix and custom-regex extraction |
| [`cli`](cli.md) | `ferm solve`, `ferm extract`, `ferm decode`, `ferm flag`, `ferm rsa --file`, `ferm prng`, `ferm crack`, `ferm jwt`, `ferm corpus`, `ferm doctor`, `ferm completion`, `ferm call`/`ferm functions`, `ferm help`/`ferm help flags`, stdin, JSON/explain output, budgets and parallel sweeps |
| [`api`](api.md) | Function catalogue, `module.function` resolution and command-line value parsing behind `ferm call` |
| [`errors`](errors.md) | Exception hierarchy, optional-dependency errors and timeout behavior |
| [`registry`](registry.md) | Attack catalogue: categories, inputs, cost, oracle and dependency flags |
| [`results`](results.md) | Attempt records, confidence, per-attack and global time budgets |
| [`backends`](backends.md) | Optional accelerators, process-based timeouts, SageMath subprocess |
| [`corpus`](corpus.md) | Regression corpus of CTF-style challenges, runner and `ferm corpus` |

## General conventions

- Bytes-like inputs are accepted almost everywhere; strings are UTF-8 unless a
  function explicitly documents a hex mode.
- Attacks that need a live challenge take a plain Python callback. Exceptions
  from the callback are wrapped in `OracleError` where the attack can continue
  meaningfully.
- Precondition failures raise `AttackNotApplicable`, a subclass of `ValueError`.
- Optional dependencies raise `MissingDependencyError` with the install command
  in the message.
- Oracle callbacks that fail or contradict themselves raise `OracleError`.
- `auto_solve`, `dictionary_attack`, and `brute_force_attack` are aliases for
  `solve`, `crack_hash`, and `brute_force_hash` respectively.

## Project

- [Which attack applies?](attacks.md): a triage map from challenge shape to API
- [Regression corpus](corpus.md): the 31-case `ferm corpus` suite
- [Benchmarks](benchmarks.md): non-gating timing scripts
- [Docker](docker.md): build and run the `ferm` image
- [Installation and quickstart](../README.md)
- [Changelog](../CHANGELOG.md)
- [Releasing](releasing.md)
- [Contributing](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)
