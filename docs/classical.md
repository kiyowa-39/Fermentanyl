# `fermentanyl.classical`

Classical ciphers and encoding-chain helpers.

## Caesar

```python
from fermentanyl.classical import caesar_encrypt, caesar_decrypt, caesar_bruteforce

caesar_encrypt("Hello, World!", 3)   # "Khoor, Zruog!"
caesar_decrypt("Khoor", 3)           # "Hello"
caesar_bruteforce(ciphertext)[0]     # (shift, plaintext, score)
```

## Vigenere

```python
from fermentanyl.classical import vigenere_encrypt, vigenere_decrypt, vigenere_break

vigenere_encrypt("Attack at dawn!", "LEMON")
vigenere_decrypt(ciphertext, "LEMON")
key, plaintext, score = vigenere_break(ciphertext)[0]
```

`vigenere_break` ranks candidate key lengths by Index of Coincidence, solves each
column, then refines the key with full-text English scoring. It expects a
reasonable amount of text; short ciphertexts are ambiguous by nature.

## Substitution

```python
from fermentanyl.classical import substitution_encrypt, substitution_decrypt, substitution_break

key = "qwertyuiopasdfghjklzxcvbnm"
ct = substitution_encrypt(plaintext, key)
substitution_decrypt(ct, key)
enc_key, plaintext, score = substitution_break(ct)
```

The solver seeds from letter frequencies and uses simulated annealing with a
deterministic default seed. Longer texts (a few hundred letters) work best.

## Encodings

```python
from fermentanyl.classical import (
    b64_encode, b64_decode, b32_encode, b32_decode, b16_encode, b16_decode,
    url_encode, url_decode, auto_decode,
)

b64_decode(b64_encode(b"flag{...}"))
b32_decode(b32_encode(b"flag{...}").rstrip("=").lower())
b16_decode("0x666c6167")
url_decode(url_encode("a b+c=d"))

decoded, steps = auto_decode(layered_text)
```

`auto_decode` peels URL/HTML, binary, octal, Morse, ROT47, hex, Base32,
Base58, Base62, Base85, Base91, Base64, uuencode and compressed layers
repeatedly and returns `(decoded_bytes, steps)` with steps listed outermost
first. It avoids decoding plain English into random bytes and stops early when a
flag appears. See [`decoders`](decoders.md) for the individual functions.

## Affine and Atbash

```python
from fermentanyl.classical import (
    affine_encrypt, affine_decrypt, affine_bruteforce, atbash,
)

affine_encrypt("hello", 5, 8)     # 'rclla'
affine_decrypt("rclla", 5, 8)     # 'hello'
affine_bruteforce(ciphertext)[0]  # (a, b, plaintext, score)
atbash("Hello, World!")           # 'Svool, Dliow!'
```

`a` must be coprime to 26. `affine_bruteforce` tries all 12 valid multipliers and
26 shifts, then ranks the results by English score.

## Rail fence and Playfair

```python
from fermentanyl.classical import (
    rail_fence_encrypt, rail_fence_decrypt, rail_fence_bruteforce,
    playfair_encrypt, playfair_decrypt,
)

rail_fence_encrypt("WEAREDISCOVEREDFLEEATONCE", 3)
rail_fence_decrypt(ciphertext, 3)
rail_fence_bruteforce(ciphertext)[0]  # (rails, plaintext, score)

ct = playfair_encrypt("HELLO", "MONARCHY")
playfair_decrypt(ct, "MONARCHY")
```

Playfair merges `J` with `I`, inserts an `X` filler for repeated digraph letters,
and pads an odd trailing letter. Decryption leaves those fillers in place.

## Bacon

```python
from fermentanyl.classical import bacon_encode, bacon_decode

bacon_encode("HI", variant="01")      # '0011101000'
bacon_decode("AABBB ABAAA")            # 'HI'
```

The 26-letter variant uses five bits per letter. `variant` is `"ab"` or `"01"`.
Non-alphabet characters are copied by the encoder and ignored by the decoder.
