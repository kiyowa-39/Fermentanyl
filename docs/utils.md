# `fermentanyl.utils`

Data conversion, XOR and block helpers used by the rest of the package.

## Forgiving conversions

```python
from fermentanyl.utils import to_bytes, to_int, to_hex, from_hex

to_bytes("abc")                  # b"abc"          (UTF-8 by default)
to_bytes("ff", encoding="hex")   # b"\xff"
to_bytes(0x1234)                 # b"\x12\x34"
to_bytes(5, length=4)            # b"\x00\x00\x00\x05"

to_int(b"\x01\x00")              # 256
to_int("0xff", encoding="hex")   # 255
to_hex(b"\x00\xff")              # "00ff"

from_hex("0xde:ad be ef")        # b"\xde\xad\xbe\xef"
```

The only implicit assumption is that a string is UTF-8. Pass
`encoding="hex"` (or `"base16"`) when the string is a hex literal. `from_hex`
tolerates whitespace, colons, hyphens, an optional `0x`, and odd digit counts.

## XOR

```python
from fermentanyl.utils import (
    xor_bytes, repeating_key_xor, single_byte_xor,
    single_byte_xor_bruteforce, break_repeating_key_xor,
)

repeating_key_xor(b"attack at dawn", b"wine")
single_byte_xor(b"ABC", 1)                     # b"@CB"
single_byte_xor_bruteforce(ciphertext, top=5)  # [(key, plaintext, score), ...]
break_repeating_key_xor(ciphertext, key_size=None)
```

`xor_bytes` repeats the shorter operand, so it doubles as repeating-key XOR.
The brute-forcers rank candidates with an English-likelihood heuristic; always
inspect the top few results rather than trusting rank zero blindly.

## Blocks and text checks

```python
from fermentanyl.utils import chunks, hamming_distance, printable_ratio, looks_like_text

chunks(b"abcdefgh", 3)                         # [b"abc", b"def", b"gh"]
hamming_distance(b"this is a test", b"wokka wokka!!!")
printable_ratio(b"flag{hello}")                 # 1.0
looks_like_text(b"flag{hello}")                 # True
```
