# `fermentanyl.des`

DES and Triple-DES helpers, weak-key checks and meet-in-the-middle recovery.

```python
from fermentanyl import des

key = bytes.fromhex("133457799bbcdff1")
block = bytes.fromhex("0123456789abcdef")
ct = des.des_encrypt_block(block, key)        # 85e813540f0ab405
des.des_decrypt_block(ct, key) == block       # True
```

`des_ecb_encrypt` / `des_ecb_decrypt` add PKCS#7 padding for messages that are
not a multiple of eight bytes. The lower-level block helpers never pad.

## Weak keys and parity

```python
des.des_key_parity(b"\x00" * 8)               # b'\x01' * 8
des.des_is_weak_key(des.DES_WEAK_KEYS[0])     # True
des.des_is_semiweak_key(des.DES_SEMIWEAK_KEYS[0])
```

DES drops the eighth bit of every key byte for parity, so the effective key is
56 bits. `DES_WEAK_KEYS` lists the four self-inverse keys and
`DES_SEMIWEAK_KEYS` the twelve keys that pair up into involutions. They are
dangerous because encryption and decryption coincide, not because they are
easier to guess than any other 56-bit key.

## Triple DES

```python
two_key = b"12345678" + b"abcdefgh"
three_key = b"12345678" + b"abcdefgh" + b"87654321"

des.des3_key_components(two_key)      # (b'12345678', b'abcdefgh')
des.des3_effective_key(two_key)       # K1 || K2 || K1
des.des3_effective_bits(two_key)      # 112
des.des3_effective_bits(three_key)    # 168
```

`des3_encrypt_block` / `des3_decrypt_block` use EDE mode. PyCryptodome rejects a
schedule whose adjacent components match, because it collapses to single DES;
`des3_is_degenerate` and `des3_effective_bits` explain that case before the
exception.

## Double DES meet-in-the-middle

Double DES computes `C = E_k2(E_k1(P))`. With a known block and a restricted
candidate set, encrypt the plaintext under every `k1`, store the intermediate
values, and decrypt the ciphertext under every `k2` looking for a match:

```python
keys = [b"00000001", b"00000002", b"00000003"]
block = b"12345678"
ct = des.des_encrypt_block(des.des_encrypt_block(block, keys[1]), keys[2])

k1, k2 = des.double_des_mitm(block, ct, keys)
des.des_encrypt_block(des.des_encrypt_block(block, k1), k2) == ct   # True
```

This is why double DES offers roughly 57 bits of security, not 112. The
function always verifies the pair and raises `AttackNotApplicable` when the
candidate set contains no match. Candidate keys can be 8-byte values, integers
or strings.

Triple DES avoids the direct double-DES attack, but a leaked middle key reduces
the search to the outer halves. `triple_des_mitm_known_middle` implements that
case for a three-key schedule.

## Failure behavior

- Wrong block or key lengths raise `ValueError`.
- Invalid PKCS#7 padding raises `ValueError`.
- No matching key pair raises `AttackNotApplicable`; a guess is never returned.
