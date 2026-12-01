# `fermentanyl.solve`

`solve` is a triage helper for raw challenge data. It is intentionally
heuristic; use the module-specific attacks once you know what you are looking at.

```python
from fermentanyl import classify, solve

result = solve("ZmxhZ3tmZXJtZW50YW55bH0=")
# {'kind': 'encoding', 'value': b'flag{fermentanyl}', 'details': {'steps': ['base64']}}

result = solve("5d41402abc4b2a76b9719d911017c592")
# {'kind': 'hash',
#  'value': '5d41402abc4b2a76b9719d911017c592',
#  'details': {'candidates': ['MD5', 'NTLM', 'MD4']}}

classify("n = 3233\ne = 17")
# {'kind': 'rsa', 'score': 85.0, 'candidates': [...]}
```

## Return value

Every `solve` call returns a dictionary with:

- `kind`: one of `flag`, `rsa_private_key`, `rsa_public_key`,
  `rsa_parameters`, `encoding`, `hash`, `prng`, `jwt`, `caesar`, `xor`, `text`,
  or `raw`.
- `value`: the recovered object. This is a key object for RSA keys, bytes for
  encodings/XOR/raw data, and text for flags/text/Caesar/hash input.
- `details`: extra context such as encoding steps, the recovered flag, hash
  candidates, shift, XOR key, or score.

When an encoding chain produces a flag, `details["flag"]` is set and decoding
stops early.

## Detection order

1. An already-visible flag.
2. RSA PEM keys.
3. JSON objects with RSA-style fields (`n`, `e`, `c`, ...).
4. JSON, comma-separated or line-separated integer sequences (PRNG outputs).
5. JWT-shaped tokens (three Base64URL parts with a JSON header).
6. Nested URL/HTML, binary, octal, Morse, ROT47, hex, Base32, Base58, Base62,
   Base85, Base91, Base64, uuencode, gzip, bzip2 and zlib layers.
7. Hash digests.
8. Caesar and single-byte XOR candidates, ranked by English/quadgram score.

Set `try_classical=False` to skip the Caesar/XOR heuristics:

```python
solve(data, try_classical=False)
```

## Classification

`classify` ranks likely challenge types without running a full solve. It
recognises `flag`, `rsa`, `encoding`, `hash`, `ecc`, `symmetric`, `prng`, `jwt`,
`classical`, `text` and `raw`, and returns every candidate so close alternatives
stay visible:

```python
classify("AES-GCM nonce reuse")
# {'kind': 'symmetric', 'score': 60.0, 'candidates': [...]}
```

The classifier is keyword- and shape-based. It is a hint for choosing a module,
not a guarantee.

## Limitations

`solve` does not raise when it cannot identify the input; it returns `kind` of
`text` or `raw` instead. It is a convenience, not a guarantee: a hash-shaped
string may be a random token, and a Caesar candidate may be a false positive.
`auto_solve` is an alias for scripts that prefer the explicit name.
