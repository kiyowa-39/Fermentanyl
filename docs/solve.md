# `fermentanyl.solve`

`solve` is a triage helper for raw challenge data. It is intentionally
heuristic; use the module-specific attacks once you know what you are looking at.

```python
from fermentanyl import solve

result = solve("ZmxhZ3tmZXJtZW50YW55bH0=")
# {'kind': 'encoding', 'value': b'flag{fermentanyl}', 'details': {'steps': ['base64']}}

result = solve("5d41402abc4b2a76b9719d911017c592")
# {'kind': 'hash',
#  'value': '5d41402abc4b2a76b9719d911017c592',
#  'details': {'candidates': ['MD5', 'NTLM', 'MD4']}}
```

## Return value

Every call returns a dictionary with:

- `kind`: one of `rsa_private_key`, `rsa_public_key`, `rsa_parameters`,
  `encoding`, `hash`, `caesar`, `xor`, `text`, or `raw`.
- `value`: the recovered object. This is a key object for RSA keys, bytes for
  encodings/XOR/raw data, and text for text/Caesar/hash input.
- `details`: extra context such as encoding steps, hash candidates, shift, XOR
  key, or score.

## Detection order

1. RSA PEM keys.
2. JSON objects with RSA-style fields (`n`, `e`, `c`, ...).
3. Nested URL/hex/Base32/Base64 layers.
4. Hash digests.
5. Caesar and single-byte XOR candidates, ranked by English score.
6. Plain text or raw bytes.

Set `try_classical=False` to skip the Caesar/XOR heuristics:

```python
solve(data, try_classical=False)
```

`solve` does not raise when it cannot identify the input; it returns `kind` of
`text` or `raw` instead. It is a convenience, not a guarantee: a hash-shaped
string may be a random token, and a Caesar candidate may be a false positive.
`auto_solve` is an alias for scripts that prefer the explicit name.
