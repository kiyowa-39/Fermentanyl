# `fermentanyl.extract`

Pull RSA integers and keys out of the formats challenges actually use.

```python
from fermentanyl.extract import (
    extract, extract_file, extract_key, extract_rsa, parse_values,
)

parse_values("n = 0x0ca1\ne = 65537\nct = 2790")
# {'n': 3233, 'e': 65537, 'c': 2790}

extract_rsa('{"n": "3233", "e": 17}')
# {'n': 3233, 'e': 17}
```

## Labelled values

`parse_values` scans text for `key = value` and `key: value` pairs. Values may be
decimal or `0x` hexadecimal. Keys are case-insensitive and a few aliases are
folded in: `ct`, `cipher` and `ciphertext` become `c`; `modulus` becomes `n`;
`prime1`/`prime2` become `p`/`q`. A repeated field keeps its last value.

`extract_rsa` also understands JSON objects, Base64-wrapped JSON and PEM/DER
keys, and keeps the RSA fields in `RSA_FIELDS`. A public key contributes `n` and
`e`; a private key also contributes `d`, `p` and `q` when present. Text values
override JSON values when both are present.

```python
extract_rsa(public_pem)   # {"n": ..., "e": ...}
extract_rsa(private_pem)  # {"n": ..., "e": ..., "d": ..., "p": ..., "q": ...}
```

## Keys

`extract_key` accepts PEM text, PEM bytes or raw DER bytes and returns an
`RSAPublicKey` or `RSAPrivateKey` from `fermentanyl.rsa`. Private keys are tried
first, so a private PEM never degrades to its public half.

```python
from fermentanyl import rsa
from fermentanyl.extract import extract_key

public, private = rsa.generate_keypair(512)
extract_key(private.to_pem())   # RSAPrivateKey(...)
extract_key(b"not a key")       # None
```

## One-call triage

`extract` returns a dictionary with `kind`, `value` and `details`. `kind` is one
of `rsa_private_key`, `rsa_public_key`, `json`, `values` or `raw`. Base64 JSON
sets `details["source"] == "base64_json"`; PEM and DER keys set `"pem"` or
`"der"`.

```python
extract("n=3233 e=17")
# {'kind': 'values', 'value': {'n': 3233, 'e': 17}, 'details': {'source': 'text'}}

extract_file("output.txt")
# same shape, with details["path"] added
```

`extract` never raises for unparseable content; it returns `kind="raw"` with the
input bytes instead.
