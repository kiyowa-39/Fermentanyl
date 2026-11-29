# `fermentanyl.hashes`

Hash identification, length extension, and simple cracking helpers.

## Identification

```python
from fermentanyl.hashes import identify_hash

identify_hash("5d41402abc4b2a76b9719d911017c592")
# ['MD5', 'NTLM', 'MD4']

identify_hash("$6$rounds=5000$salt$hash")
# ['SHA-512 crypt']

identify_hash(raw_sha256_digest)
# ['SHA-256', 'SHA3-256', 'BLAKE2s-256']
```

A 32-character hex digest is inherently ambiguous; the result is a ranked list
of likely algorithms, not a definitive identification.

## Length extension

```python
import hashlib
from fermentanyl.hashes import sha256_length_extension

secret = b"pepper"
message = b"user=guest"
old = hashlib.sha256(secret + message).hexdigest()

forged, new_digest = sha256_length_extension(message, old, b"&admin=1", len(secret))
assert hashlib.sha256(secret + forged).hexdigest() == new_digest
```

The returned `forged` message already contains the Merkle-Damgard glue padding,
so it can be sent directly to the vulnerable verifier. `length_extension` also
accepts `algorithm="md5"`, `"sha1"`, `"sha256"`, and `"sha512"`, or use the
named wrappers. The secret length is a guess; try the plausible range when it is
unknown.

## CRC forging

CRC-32 is linear over GF(2), so a four-byte suffix can force any target value:

```python
from fermentanyl.hashes import crc32, crc32_forge

crc32(b"123456789")                 # 0xCBF43926
suffix = crc32_forge(b"user=guest", 0x12345678)
crc32(b"user=guest" + suffix)       # 0x12345678
```

This is not a cryptographic MAC. Use it only against challenges that incorrectly
treat CRC as authentication.

## Cracking

```python
from fermentanyl.hashes import crack_hash, brute_force_hash, hash_data

target = hash_data(b"hello")
crack_hash(target, ["wine", "hello"])              # b'hello'
crack_hash(target, "/usr/share/wordlists/rockyou.txt", workers=8)

brute_force_hash(target, "abcdefghijklmnopqrstuvwxyz", 5, workers=4)
```

`crack_hash` accepts a path or any iterable of words. `brute_force_hash` walks
candidates by length, up to `max_length`. Both use a process pool for large
searches and fall back to in-process work for small inputs or `workers=1`.
