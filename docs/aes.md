# `fermentanyl.aes`

AES mode wrappers, PKCS#7 utilities, and callback-driven block-cipher attacks.

## Modes

```python
from fermentanyl import aes

key = b"0" * 16
msg = b"fermenting grapes"

ecb = aes.ecb_encrypt(msg, key)
aes.ecb_decrypt(ecb, key)

cbc = aes.cbc_encrypt(msg, key)       # returns iv || ciphertext
aes.cbc_decrypt(cbc, key)

iv = b"1" * 16
raw_cbc = aes.cbc_encrypt(msg, key, iv=iv)
aes.cbc_decrypt(raw_cbc, key, iv=iv)

ctr = aes.ctr_encrypt(msg, key)
aes.ctr_decrypt(ctr, key)

nonce, ct, tag = aes.gcm_encrypt(msg, key, aad=b"header")
aes.gcm_decrypt(ct, key, nonce, tag, aad=b"header")
```

When an IV or nonce is omitted, the wrapper prepends a random one to the
ciphertext. When you supply it explicitly, only the raw ciphertext is returned.

## PKCS#7 and ECB detection

```python
padded = aes.pkcs7_pad(b"YELLOW SUBMARINE")
aes.pkcs7_unpad(padded)
aes.is_pkcs7_padded(padded)

aes.detect_ecb(aes.ecb_encrypt(b"A" * 64, key))
aes.ecb_repeated_blocks(ciphertext)
```

## Padding oracle

The callback receives the forged ciphertext and returns whether the server
reports valid padding:

```python
def check_padding(ciphertext: bytes) -> bool:
    # Send ciphertext to the challenge.
    return server_says_valid

plaintext = aes.cbc_padding_oracle(ciphertext, check_padding)
```

If `ciphertext` already includes the IV, omit `iv=`. If the IV is separate, pass
`iv=...`; the solver handles the first block too.

## ECB byte-at-a-time

The callback should compute `AES_ECB(prefix || payload || secret)`:

```python
def encrypt(payload: bytes) -> bytes:
    return aes.ecb_encrypt(fixed_prefix + payload + secret, key)

secret = aes.ecb_byte_at_a_time(encrypt)
```

The solver detects block size, verifies ECB mode, aligns a fixed prefix, and
recovers the secret byte by byte. It raises `AttackNotApplicable` when the oracle
is not ECB.

## CBC bit flipping

```python
forged = aes.cbc_bit_flip(ciphertext_with_iv, offset, b"user", b"admn")
new_iv, new_ct = aes.cbc_bit_flip_iv(iv, ciphertext, offset, b"guest", b"admin")
```

Flipping a ciphertext block corrupts the preceding plaintext block; target a
later block when you need clean output.

## Nonce and keystream reuse

CTR and GCM encrypt with a stream, so two messages under the same nonce share a
keystream. The XOR of the ciphertexts is the XOR of the plaintexts:

```python
c1 = aes.ctr_encrypt(b"hello", key, nonce)
c2 = aes.ctr_encrypt(b"world", key, nonce)

aes.ctr_nonce_reuse(c1, c2)          # b"hello" XOR b"world"
aes.ctr_recover(c1, c2, b"hello")    # b"world"
```

If one plaintext is known, `ctr_keystream` recovers the keystream, and
`ctr_forge` rewrites a ciphertext to a chosen plaintext:

```python
stream = aes.ctr_keystream(c1, b"hello")
forged = aes.ctr_forge(ct, b"role=guest", b"role=admin")
```

`gcm_nonce_reuse` provides the same plaintext-recovery step for GCM. It does not
recover the GHASH authentication key or forge tags; that requires polynomial
root finding over GF(2**128).

## Poly1305 and ChaCha20-Poly1305

```python
tag = aes.poly1305(key32, message)
aes.poly1305_verify(key32, message, tag)
ct, tag = aes.chacha20_poly1305_encrypt(message, key, nonce, aad=b"hdr")
aes.chacha20_poly1305_decrypt(ct, tag, key, nonce, aad=b"hdr")
aes.chacha20_poly1305_nonce_reuse(ct1, ct2)
```

`poly1305` is a standalone RFC 8439 implementation with the standard test
vector in its docstring. Reusing a ChaCha20-Poly1305 nonce reuses the keystream,
so `chacha20_poly1305_nonce_reuse` recovers `plaintext1 XOR plaintext2` (or one
plaintext when the other is supplied).

If a challenge leaks the one-time Poly1305 key (the first 32 bytes of the
ChaCha20 block-zero keystream), `chacha20_poly1305_forge_tag` produces a valid
tag for arbitrary ciphertext and AAD. `chacha20_poly1305_mac_data` exposes the
exact RFC 8439 MAC framing, and `poly1305_verify` checks a tag in constant time:

```python
data = aes.chacha20_poly1305_mac_data(aad, forged_ciphertext)
tag = aes.chacha20_poly1305_forge_tag(forged_ciphertext, leaked_poly_key, aad=aad)
assert aes.poly1305_verify(leaked_poly_key, data, tag)
```

## RC4

```python
aes.rc4(b"Key", b"Plaintext").hex()   # 'bbf316e8d940af0ad3'
aes.rc4_keystream(b"Key", 16)
```

RC4 is symmetric: the same call encrypts and decrypts.

## Failure behavior

Bad key sizes, mismatched lengths, and invalid padding raise `ValueError`. The
padding oracle raises `OracleError` when the callback stalls or contradicts
itself. `ecb_byte_at_a_time` raises `AttackNotApplicable` when the oracle is not
ECB.

## GCM tag forgery

Encrypting two messages under the same GCM nonce exposes the GHASH key `H`:

```python
from fermentanyl import aes

records = [(aad1, ct1, tag1), (aad2, ct2, tag2)]
H = aes.gcm_recover_hash_key(records)
forged_tag = aes.gcm_forge_tag(records, chosen_ciphertext, aad=b"header")
```

Both functions need `galois` (`pip install "fermentanyl[gcm]"`). Recovery takes
a few seconds because it factors a degree-`n` polynomial over `GF(2**128)`;
the forged tag is verified with PyCryptodome's GCM implementation.

## Many-time pad crib dragging

```python
candidates = aes.many_time_pad_crib_drag(ciphertexts, b"secret", top=5)
offset, fragments = candidates[0]
```

All ciphertexts must use the same XOR pad. The function aligns the crib against
the reference message, decrypts every other message at that offset, and ranks
the result by English-likeness.

## CBC-MAC

```python
mac = aes.cbc_mac(key, block)
extension = aes.cbc_mac_length_extension(mac, target_block)
```

For a fixed-length, unpadded CBC-MAC, appending `mac XOR target_block` to the
original message makes the MAC equal to `CBC-MAC(target_block)`. The MAC input
must be a non-empty multiple of the block size.
