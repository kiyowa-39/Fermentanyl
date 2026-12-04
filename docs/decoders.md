# `fermentanyl.decoders`

Encoding, compression and text-layer decoders plus the ranking helpers that
`solve` uses to decide which decoding is worth keeping.

## Base encodings

```python
from fermentanyl.decoders import (
    base32_encode, base32_decode,
    base58_encode, base58_decode,
    base62_encode, base62_decode,
    base85_encode, base85_decode,
    base91_encode, base91_decode,
)

base32_decode(base32_encode(b"flag")) == b"flag"
base32_decode("mzwgczy")          # b"flag"; case-insensitive and unpadded
base58_encode(b"hello")          # "Cn8eVZg"
base58_decode("Cn8eVZg")         # b"hello"
base62_decode(base62_encode(b"flag")) == b"flag"
base85_decode(base85_encode(b"flag")) == b"flag"
base91_decode(base91_encode(b"flag")) == b"flag"
```

Base58 uses the Bitcoin alphabet (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`).
Base62 defaults to digits then uppercase then lowercase; pass `alphabet=` to use
another 62-character alphabet. Leading zero bytes are preserved as leading zero
characters, so encode/decode round-trips exactly.

## Text transforms

```python
from fermentanyl.decoders import (
    binary_decode, binary_encode,
    html_decode, morse_decode, morse_encode,
    octal_decode, octal_encode, rot47,
    url_decode, url_encode,
)

binary_decode("01100110 01101100 01100001 01100111")  # b"flag"
octal_decode("146 154 141 147")                       # b"flag"
morse_decode("..-. .-.. .- --. / -.-. - ..-.")         # "FLAG CTF"
html_decode("flag&#123;html&#125;")                    # "flag{html}"
url_decode("flag%7Burl%7D")                           # "flag{url}"
url_encode("flag{url}")                               # "flag%7Burl%7D"
rot47("w6==@[ (@C=5P")                                # "Hello, World!"
```

`binary_decode` accepts whitespace-separated groups (including 7-bit ASCII) or
one continuous bit string. `octal_decode` accepts whitespace-separated byte
values or a continuous string whose length is a multiple of three. Morse uses
spaces between letters and `/` between words.

## Compression and uuencode

```python
import gzip
from fermentanyl.decoders import decompress, gzip_decompress, uu_decode

decompress(gzip.compress(b"flag")) == b"flag"
uu_decode("begin 644 data\n...\nend\n")
```

`decompress` picks gzip, bzip2 or zlib from the magic bytes. Dedicated
`gzip_decompress`, `bz2_decompress` and `zlib_decompress` functions are also
available.

## Ranking decoded candidates

```python
from fermentanyl.decoders import (
    auto_decode, decode_candidates, quadgram_score,
    shannon_entropy, text_score,
)

decode_candidates("ZmxhZ3t4fQ==")[0].kind   # "base64"
decode_candidates("plain English text")     # []
auto_decode("ZmxhZ3t4fQ==")                 # (b"flag{x}", ["base64"])
```

`decode_candidates` tries every decoder on one layer and returns plausible
results sorted by `text_score`. `auto_decode` repeats that process until no
decoder improves the result or a flag appears, and returns
`(decoded_bytes, steps)`.

`text_score` combines quadgram statistics from a small built-in English corpus,
printable ratio, Shannon entropy and a large bonus for flag-shaped tokens.
`quadgram_score` and `shannon_entropy` are exposed separately when you want to
rank your own candidates.

## Heuristics

The auto-detector is intentionally conservative: a decoder is only accepted when
its output is printable, looks like another encoding, or carries a compression
magic number. This keeps plain English from being "decoded" as Base62 noise, but
it also means unusual challenge formats may need an explicit decoder call.
