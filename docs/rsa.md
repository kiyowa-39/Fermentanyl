# `fermentanyl.rsa`

Key handling and the RSA attacks that appear most often in CTFs.

## Keys

```python
from fermentanyl.rsa import (
    RSAPublicKey, RSAPrivateKey, generate_keypair,
    load_public_key, load_private_key,
)

public, private = generate_keypair(1024)
ciphertext = public.encrypt(b"hello")
private.decrypt(ciphertext)
public.to_pem()
load_public_key(public.to_pem())

raw_public = RSAPublicKey(n=3233, e=17)
raw_private = RSAPrivateKey(n=3233, e=17, d=2753)
raw_public.encrypt_int(65)
raw_private.decrypt_int(pow(65, 17, 3233))
```

`RSAPublicKey.encrypt` is raw RSA, not PKCS#1 encryption. It left-pads the
message to the modulus width so `decrypt` round-trips.

## Direct attacks

```python
from fermentanyl.rsa import (
    common_modulus_attack, hastad_broadcast, wiener_attack,
    boneh_durfee, small_private_exponent_attack,
    fermat_factor, close_prime_factor, crt_fault_attack,
    recover_primes, small_e_root, batch_gcd, franklin_reiter,
    pollard_p_minus_1, williams_p_plus_1, factor_with_private_exponent,
)

common_modulus_attack(c1, e1, c2, e2, n)
hastad_broadcast(ciphertexts, e, moduli)
small_e_root(ciphertext, e)            # m**e < n
wiener_attack(e, n)                    # d < n**0.25 / 3
small_private_exponent_attack(e, n)    # Wiener, then Boneh-Durfee
fermat_factor(n)                       # close primes
pollard_p_minus_1(n, bound=100_000)    # p - 1 is smooth
williams_p_plus_1(n, bound=100_000)    # p + 1 is smooth
batch_gcd(moduli)                      # shared prime across keys
franklin_reiter(c1, c2, e, n, a=1, b=1)  # m and a*m + b
crt_fault_attack(n, e, message, faulty_signature)
recover_primes(n, e, d)
```

All of these return the recovered integer plaintext, private exponent, or factor
tuple directly. They raise `AttackNotApplicable` instead of returning `None` when
the preconditions are not met.

`batch_gcd` returns a dictionary mapping each leaking modulus to a nontrivial
shared factor. `franklin_reiter` handles the common related-message case where
the second plaintext is `a*m + b (mod n)`. `factor_with_private_exponent`
recursively applies the `ed - 1` split, so it also factors multi-prime moduli
where `recover_primes` only returns one prime and the remaining composite.

`boneh_durfee` is best-effort and requires the optional `fpylll` dependency:

```bash
pip install "fermentanyl[lattice]"
```

Without it, the function raises `MissingDependencyError` with that command in
the message. It does not fall back to a hand-written LLL implementation.

## Oracle attacks

Callbacks receive and return integers, which matches most socket protocols:

```python
from fermentanyl.rsa import bleichenbacher_attack, lsb_oracle_attack

def padding_ok(ciphertext_int: int) -> bool:
    # Send ciphertext_int to the challenge; return True for a valid 00 02 block.
    ...

m = bleichenbacher_attack(c, e, n, padding_ok)

def lsb(ciphertext_int: int) -> int:
    # Return the decrypted least significant bit.
    ...

m = lsb_oracle_attack(c, e, n, lsb)
```

`bleichenbacher_attack` raises `OracleError` if the oracle stalls or contradicts
itself. `lsb_oracle_attack` returns the recovered integer representative; convert
it with `fermentanyl.utils.to_bytes`.

## PKCS#1 v1.5

```python
from fermentanyl.rsa import pkcs1_v15_pad, pkcs1_v15_unpad

block = pkcs1_v15_pad(b"secret", modulus_length)
pkcs1_v15_unpad(block)
```
