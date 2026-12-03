"""Regenerate the challenge files for the regression corpus.

The solver scripts and the manifest are maintained by hand; this script only
rebuilds the deterministic inputs (``challenge.json`` / ``challenge.txt``) and
prints a summary.  Run it from the repository root after changing a fixture::

    python scripts/build_corpus.py

Every value is deterministic, so re-running the script produces the same files.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from sympy import isprime, nextprime

from fermentanyl import (
    aes,
    classical,
    des,
    ecc,
    hashes,
    lfsr,
    prng,
    rsa,
    secretsharing,
    utils,
)

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"
CASES = CORPUS / "cases"

MANIFEST: list[dict[str, Any]] = []


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _write(case_id: str, files: dict[str, str | bytes]) -> None:
    directory = CASES / case_id
    directory.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = directory / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")


def _prime(bits: int, offset: int = 0) -> int:
    return int(nextprime((1 << (bits - 1)) + offset))


# ROCA (CVE-2017-15361) primes satisfy p = k*M + 65537**a (mod M), where M is
# the product of the small primes used by the Infineon key generator.
_ROCA_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59)
_ROCA_M = 1
for _prime_value in _ROCA_PRIMES:
    _ROCA_M *= _prime_value


def _roca_prime(bits: int, exponent: int, offset: int = 0) -> int:
    """Find a prime ``k * M + 65537**exponent (mod M)`` with the given size."""
    residue = pow(65537, exponent, _ROCA_M)
    multiplier = (1 << (bits - _ROCA_M.bit_length())) + offset
    while True:
        candidate = multiplier * _ROCA_M + residue
        if isprime(candidate):
            return int(candidate)
        multiplier += 1


def _add(
    case_id: str,
    *,
    title: str,
    category: str,
    difficulty: str,
    expected: str,
    description: str,
    inspired_by: str,
    files: dict[str, str | bytes],
    timeout: float = 30.0,
    requires: tuple[str, ...] = (),
) -> None:
    _write(case_id, files)
    MANIFEST.append(
        {
            "id": case_id,
            "title": title,
            "category": category,
            "difficulty": difficulty,
            "expected": expected,
            "description": description,
            "inspired_by": inspired_by,
            "solver": "solve.py",
            "timeout": timeout,
            "requires": list(requires),
        }
    )


def _flag(name: str) -> str:
    return f"flag{{{name}}}"


def build_rsa_cases() -> None:
    flag = _flag("close_primes_make_fermat_happy")
    p = _prime(256, 12_345)
    q = int(nextprime(p + 4_096))
    n, e = p * q, 65_537
    m = int.from_bytes(flag.encode(), "big")
    assert m < n
    _add(
        "rsa-fermat-close-primes",
        title="RSA with close primes",
        category="rsa",
        difficulty="easy",
        expected=flag,
        description="The two RSA primes differ by a few thousand; Fermat factors n.",
        inspired_by="RsaCtfTool's Fermat attack and classic close-prime CTF tasks",
        files={"challenge.json": _json({"n": str(n), "e": e, "c": str(pow(m, e, n))})},
    )

    flag = _flag("small_exponent_never_wrapped")
    p = _prime(512, 1_000)
    q = _prime(512, 2_000)
    n, e = p * q, 3
    m = int.from_bytes(flag.encode(), "big")
    assert pow(m, e) < n
    _add(
        "rsa-small-e-root",
        title="RSA with a small exponent",
        category="rsa",
        difficulty="easy",
        expected=flag,
        description="m**3 is smaller than n, so an integer cube root recovers m.",
        inspired_by="Textbook low-exponent RSA examples (e=3 without padding)",
        files={"challenge.json": _json({"n": str(n), "e": e, "c": str(pow(m, e, n))})},
    )

    flag = _flag("hastad_broadcast_crt")
    m = int.from_bytes(flag.encode(), "big")
    moduli = []
    for offset in (10_000, 20_000, 30_000):
        p = _prime(256, offset)
        q = _prime(256, offset + 777)
        moduli.append(p * q)
    assert m**3 < moduli[0] * moduli[1] * moduli[2]
    _add(
        "rsa-hastad-broadcast",
        title="Hastad broadcast RSA",
        category="rsa",
        difficulty="medium",
        expected=flag,
        description="One message, e=3, three coprime moduli; CRT recovers m**3.",
        inspired_by="Hastad's broadcast attack (textbook RSA exercise)",
        files={
            "challenge.json": _json(
                {
                    "e": 3,
                    "n": [str(item) for item in moduli],
                    "c": [str(pow(m, 3, item)) for item in moduli],
                }
            )
        },
    )

    flag = _flag("wiener_likes_small_d")
    base = 1 << 255
    p = int(nextprime(base + 5_000))
    while (p - 1) % 5 == 0:
        p = int(nextprime(p + 1))
    q = int(nextprime(p + 12_000))
    while (q - 1) % 5 == 0:
        q = int(nextprime(q + 1))
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 5
    e = pow(d, -1, phi)
    m = int.from_bytes(flag.encode(), "big")
    assert m < n
    _add(
        "rsa-wiener-small-d",
        title="RSA with a tiny private exponent",
        category="rsa",
        difficulty="medium",
        expected=flag,
        description="d is tiny, so Wiener's continued-fraction attack recovers it.",
        inspired_by="Wiener's attack (textbook RSA exercise)",
        files={
            "challenge.json": _json({"n": str(n), "e": str(e), "c": str(pow(m, e, n))})
        },
    )

    flag = _flag("leaked_phi_is_enough")
    p = _prime(256, 3_000)
    q = _prime(256, 9_000)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65_537
    m = int.from_bytes(flag.encode(), "big")
    assert m < n
    _add(
        "rsa-known-phi",
        title="RSA with a leaked totient",
        category="rsa",
        difficulty="easy",
        expected=flag,
        description="phi(n) is leaked; a quadratic split recovers p and q.",
        inspired_by="Classic RSA totient-leak CTF tasks",
        files={
            "challenge.json": _json(
                {
                    "n": str(n),
                    "e": e,
                    "phi": str(phi),
                    "c": str(pow(m, e, n)),
                }
            )
        },
    )

    flag = _flag("dp_leak_breaks_rsa")
    p = _prime(256, 4_000)
    q = _prime(256, 8_000)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65_537
    d = pow(e, -1, phi)
    dp = d % (p - 1)
    m = int.from_bytes(flag.encode(), "big")
    assert m < n
    _add(
        "rsa-dp-leak",
        title="RSA with a leaked CRT exponent",
        category="rsa",
        difficulty="medium",
        expected=flag,
        description="dp = d mod (p - 1) leaks enough to recover p by gcd.",
        inspired_by="Partial-key-exposure CTF tasks (dp/dq leaks)",
        files={
            "challenge.json": _json(
                {
                    "n": str(n),
                    "e": e,
                    "dp": str(dp),
                    "c": str(pow(m, e, n)),
                }
            )
        },
    )


def build_aes_cases() -> None:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    secret = _flag("ecb_oracles_leak_blocks")
    _add(
        "aes-ecb-byte-at-a-time",
        title="AES-ECB byte-at-a-time oracle",
        category="aes",
        difficulty="medium",
        expected=secret,
        description="A local ECB oracle appends the secret; recover it byte by byte.",
        inspired_by="Cryptopals Set 2, challenge 12 (ECB cut-and-paste style oracle)",
        files={
            "challenge.json": _json(
                {
                    "key": key.hex(),
                    "secret": secret,
                    "block_size": 16,
                    "note": (
                        "encrypt(attacker_bytes) = "
                        "AES-ECB(key, attacker_bytes || secret)"
                    ),
                }
            )
        },
    )

    key = b"0123456789abcdef"
    iv = b"fedcba9876543210"
    secret = _flag("padding_oracles_are_brutal")
    ciphertext = aes.cbc_encrypt(secret, key, iv)
    _add(
        "aes-cbc-padding-oracle",
        title="AES-CBC padding oracle",
        category="aes",
        difficulty="medium",
        expected=secret,
        description="A PKCS#7 oracle decrypts the CBC plaintext one byte at a time.",
        inspired_by="Cryptopals Set 3, challenge 17 (CBC padding oracle)",
        files={
            "challenge.json": _json(
                {
                    "key": key.hex(),
                    "iv": iv.hex(),
                    "ciphertext": ciphertext.hex(),
                    "note": "oracle(data) = data decrypts with valid PKCS#7 padding",
                }
            )
        },
    )

    key = b"reuse-reuse-reus"
    nonce = b"nonce123"
    secret = _flag("ctr_nonce_reuse_cancels")
    known = (b"known plaintext for the other ciphertext " * 3)[: len(secret)]
    c1 = aes.ctr_encrypt(secret, key, nonce)
    c2 = aes.ctr_encrypt(known, key, nonce)
    _add(
        "aes-ctr-nonce-reuse",
        title="AES-CTR nonce reuse",
        category="aes",
        difficulty="easy",
        expected=secret,
        description="Two CTR messages share a nonce; the keystream XOR cancels.",
        inspired_by="Cryptopals Set 3 (fixed-nonce CTR and many-time pad tasks)",
        files={
            "challenge.json": _json(
                {
                    "c1": c1.hex(),
                    "c2": c2.hex(),
                    "known": known.decode(),
                }
            )
        },
    )

    key = b"bitflip-key-1234"
    iv = b"initial-vector-1"
    secret = _flag("cbc_bit_flip_changes_roles")
    plaintext = b"user=guest;role=user;admin=0;flag=locked;"
    ciphertext = aes.cbc_encrypt(plaintext, key, iv)
    _add(
        "aes-cbc-bit-flip",
        title="AES-CBC bit flipping",
        category="aes",
        difficulty="easy",
        expected=secret,
        description="Flip admin=0 to admin=1 in a CBC cookie without the key.",
        inspired_by="Cryptopals Set 2, challenge 16 (CBC bit flipping)",
        files={
            "challenge.json": _json(
                {
                    "key": key.hex(),
                    "iv": iv.hex(),
                    "ciphertext": ciphertext.hex(),
                    "known": "admin=0",
                    "target": "admin=1",
                    "flag": secret,
                }
            )
        },
    )


def build_classical_cases() -> None:
    flag = _flag("caesar_salad")
    plaintext = (
        "the quick brown fox jumps over the lazy dog and then keeps running "
        "through the forest until it finds the hidden message "
        f"{flag} near the old oak tree where the treasure was buried long ago"
    )
    _add(
        "classical-caesar",
        title="Caesar shift",
        category="classical",
        difficulty="easy",
        expected=flag,
        description="A single alphabet shift hides an English message and a flag.",
        inspired_by="Classic Caesar cipher exercises",
        files={"challenge.txt": classical.caesar_encrypt(plaintext, 7) + "\n"},
    )

    flag = _flag("vigenere_frequency_analysis")
    plaintext = (
        "the secret meeting happens near the old bridge at midnight and the "
        "courier will bring the package with the hidden message "
        f"{flag} to the north gate before the guards change shifts and the "
        "lamps are lit along the river road through the quiet village"
    )
    _add(
        "classical-vigenere",
        title="Vigenere cipher",
        category="classical",
        difficulty="medium",
        expected=flag,
        description="A repeating-key Vigenere cipher falls to frequency analysis.",
        inspired_by="Cryptopals Set 1 (repeating-key XOR and Vigenere breaking)",
        files={"challenge.txt": classical.vigenere_encrypt(plaintext, "LEMON") + "\n"},
    )


def build_encoding_case() -> None:
    flag = _flag("nested_encodings_fall_like_onions")
    layer = base64.b64encode(gzip.compress(binascii.hexlify(flag.encode())))
    _add(
        "encoding-nested-chain",
        title="Nested encoding chain",
        category="encoding",
        difficulty="easy",
        expected=flag,
        description="Base64, gzip and hex layers hide the flag; solve() peels them.",
        inspired_by="Every CTF warm-up that stacks base64 and compression",
        files={"challenge.txt": layer.decode() + "\n"},
    )


def build_hash_case() -> None:
    flag = _flag("length_extension_forges_admin")
    secret = b"pepper"
    message = b"user=guest"
    append = b"&admin=1"
    digest = hashlib.sha256(secret + message).hexdigest()
    _add(
        "hash-length-extension",
        title="SHA-256 length extension",
        category="hashes",
        difficulty="medium",
        expected=flag,
        description="Forge user=guest&admin=1 from a MAC over user=guest.",
        inspired_by="Hash length-extension tasks and Cryptopals MAC forgeries",
        files={
            "challenge.json": _json(
                {
                    "message": message.decode(),
                    "append": append.decode(),
                    "digest": digest,
                    "secret_length": len(secret),
                    "secret": secret.decode(),
                    "flag": flag,
                }
            )
        },
    )


def build_prng_cases() -> None:
    flag = _flag("lcg_outputs_predict_the_future")
    modulus, a, b, seed = 256, 97, 13, 42
    state = seed
    outputs = []
    for _ in flag:
        state = (a * state + b) % modulus
        outputs.append(state)
    ciphertext = bytes(
        plain ^ stream for plain, stream in zip(flag.encode(), outputs, strict=True)
    )
    _add(
        "prng-lcg-prediction",
        title="LCG prediction",
        category="prng",
        difficulty="easy",
        expected=flag,
        description="Recover an LCG, predict its keystream and decrypt the flag.",
        inspired_by="Classic linear-congruential PRNG prediction tasks",
        files={
            "challenge.json": _json(
                {
                    "outputs": outputs[:6],
                    "modulus": modulus,
                    "ciphertext": ciphertext.hex(),
                }
            )
        },
    )

    seed = 12_345
    outputs = prng.java_random_values(seed ^ 0x5DEECE66D, 3)
    flag = _flag(f"java_random_seed_{seed}")
    _add(
        "prng-java-random",
        title="Java Random state recovery",
        category="prng",
        difficulty="medium",
        expected=flag,
        description="Recover a java.util.Random seed from three nextInt outputs.",
        inspired_by="Java Random seed-recovery CTF tasks",
        files={"challenge.json": _json({"outputs": outputs})},
    )


def build_ecc_cases() -> None:
    flag = _flag("ecdsa_nonce_reuse_reveals_d")
    d = 0x1234567890ABCDEF
    k = 0x0BADC0DE
    message1, message2 = b"nonce reuse one", b"nonce reuse two"
    sig1 = ecc.ecdsa_sign(message1, d, ecc.P256_G, ecc.P256_N, k=k)
    sig2 = ecc.ecdsa_sign(message2, d, ecc.P256_G, ecc.P256_N, k=k)
    key = hashlib.sha256(str(d).encode()).digest()[:16]
    nonce = b"ecdsa-nr"
    ciphertext = aes.ctr_encrypt(flag, key, nonce)
    _add(
        "ecc-ecdsa-nonce-reuse",
        title="ECDSA nonce reuse",
        category="ecc",
        difficulty="medium",
        expected=flag,
        description="Two signatures share k, revealing the P-256 private key.",
        inspired_by="ECDSA nonce-reuse CTF tasks (Sony PS3-style failure)",
        files={
            "challenge.json": _json(
                {
                    "messages": [message1.hex(), message2.hex()],
                    "signatures": [list(sig1), list(sig2)],
                    "order": str(ecc.P256_N),
                    "nonce": nonce.hex(),
                    "ciphertext": ciphertext.hex(),
                }
            )
        },
    )

    flag = _flag("smart_attack_anomalous_curve")
    curve = ecc.EllipticCurve(1009, 2, 45)
    P = curve.point(1, 413)
    d = 357
    Q = d * P
    key = hashlib.sha256(str(d).encode()).digest()[:16]
    nonce = b"smart-attack"
    ciphertext = aes.ctr_encrypt(flag, key, nonce)
    _add(
        "ecc-smart-attack",
        title="Smart's attack on an anomalous curve",
        category="ecc",
        difficulty="hard",
        expected=flag,
        description="The curve order equals p; Smart's p-adic attack solves the ECDLP.",
        inspired_by="Anomalous-curve CTF tasks (Smart's attack)",
        files={
            "challenge.json": _json(
                {
                    "p": curve.p,
                    "a": curve.a,
                    "b": curve.b,
                    "P": [P.x, P.y],
                    "Q": [Q.x, Q.y],
                    "nonce": nonce.hex(),
                    "ciphertext": ciphertext.hex(),
                }
            )
        },
    )


def build_lfsr_case() -> None:
    flag = _flag("berlekamp_massey_sees_everything")
    seed = [1, 0, 0, 1, 0, 1, 1, 0]
    taps = [0, 2, 3, 7]
    total_bits = 8 * len(flag)
    keystream = lfsr.lfsr_sequence(seed, taps, total_bits)
    flag_bits = [
        (byte >> shift) & 1 for byte in flag.encode() for shift in range(7, -1, -1)
    ]
    cipher_bits = [
        plain ^ stream for plain, stream in zip(flag_bits, keystream, strict=True)
    ]
    _add(
        "lfsr-berlekamp-massey",
        title="LFSR keystream recovery",
        category="lfsr",
        difficulty="medium",
        expected=flag,
        description="A leaked keystream prefix reveals the recurrence and the flag.",
        inspired_by="Berlekamp-Massey CTF tasks",
        files={
            "challenge.json": _json(
                {
                    "keystream": "".join(map(str, keystream[:48])),
                    "ciphertext_bits": "".join(map(str, cipher_bits)),
                    "total_bits": total_bits,
                }
            )
        },
    )


def build_secretsharing_case() -> None:
    flag = _flag("shamir_threshold_reconstruction")
    prime = int(nextprime(1 << 521))
    secret = int.from_bytes(flag.encode(), "big")
    assert secret < prime
    shares = secretsharing.shamir_split(
        secret, 3, 5, prime=prime, coefficients=[123_456_789, 987_654_321]
    )
    _add(
        "secretsharing-shamir",
        title="Shamir threshold sharing",
        category="secretsharing",
        difficulty="easy",
        expected=flag,
        description="Any three of five shares reconstruct the flag over a prime field.",
        inspired_by="Shamir secret-sharing CTF tasks",
        files={
            "challenge.json": _json(
                {
                    "prime": str(prime),
                    "threshold": 3,
                    "shares": [[x, y] for x, y in shares],
                }
            )
        },
    )


def build_xor_case() -> None:
    flag = _flag("repeating_key_xor_falls_to_frequency")
    plaintext = (
        "the quick brown fox jumps over the lazy dog and keeps running through "
        "the forest until it finds the hidden message "
        f"{flag} near the old oak tree where the treasure was buried long ago"
    ).encode()
    key = b"grapes"
    _add(
        "xor-repeating-key",
        title="Repeating-key XOR",
        category="utils",
        difficulty="easy",
        expected=flag,
        description="Recover a short repeating XOR key from English statistics.",
        inspired_by="Cryptopals Set 1, challenge 6 (break repeating-key XOR)",
        files={
            "challenge.json": _json(
                {"ciphertext": utils.repeating_key_xor(plaintext, key).hex()}
            )
        },
    )


def build_jwt_case() -> None:
    flag = _flag("jwt_alg_none_is_not_a_signature")
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"user": "guest", "admin": False}
    secret = b"jwt-secret"

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    encoded_header = b64(json.dumps(header, separators=(",", ":")).encode())
    encoded_payload = b64(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{encoded_header}.{encoded_payload}".encode()
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    token = f"{encoded_header}.{encoded_payload}.{b64(signature)}"
    _add(
        "jwt-alg-none",
        title="JWT alg=none forgery",
        category="jwt",
        difficulty="easy",
        expected=flag,
        description="Rewrite an HS256 token with alg=none and admin=true.",
        inspired_by="JWT alg=none CTF tasks and PortSwigger-style JWT labs",
        files={"challenge.json": _json({"token": token, "flag": flag})},
    )


def build_crc32_case() -> None:
    flag = _flag("crc32_is_not_a_mac")
    message = b"user=guest"
    target = hashes.crc32(b"user=admin")
    _add(
        "crc32-forge",
        title="CRC-32 forgery",
        category="hashes",
        difficulty="medium",
        expected=flag,
        description="Find a four-byte suffix that shifts a CRC-32 to a target.",
        inspired_by="CRC-as-a-checksum CTF tasks",
        files={
            "challenge.json": _json(
                {
                    "message": message.decode(),
                    "target_crc": target,
                    "flag": flag,
                }
            )
        },
    )


def build_des_case() -> None:
    flag = _flag("double_des_meet_in_the_middle")
    keys = [f"0000000{index}".encode() for index in range(1, 9)]
    block = b"12345678"
    k1, k2 = keys[2], keys[5]
    ciphertext = des.des_encrypt_block(des.des_encrypt_block(block, k1), k2)
    flag_cipher = des.des_ecb_encrypt(flag, k1)
    _add(
        "des-double-mitm",
        title="Double DES meet-in-the-middle",
        category="des",
        difficulty="hard",
        expected=flag,
        description="A restricted key set and one known block recover both DES keys.",
        inspired_by="Double-DES meet-in-the-middle textbook exercise",
        files={
            "challenge.json": _json(
                {
                    "keys": [item.hex() for item in keys],
                    "block": block.hex(),
                    "ciphertext": ciphertext.hex(),
                    "flag_cipher": flag_cipher.hex(),
                }
            )
        },
    )


def build_dh_case() -> None:
    flag = _flag("dh_small_subgroup_crt")
    p = 1009
    secret = 17
    base = 11
    factors = (2, 3, 7)
    generators = []
    for factor in factors:
        element = pow(base, (p - 1) // factor, p)
        generators.append([element, factor])
    _add(
        "dh-small-subgroup",
        title="Diffie-Hellman small-subgroup attack",
        category="dh",
        difficulty="medium",
        expected=flag,
        description="A careless oracle evaluates small-order elements, leaking d.",
        inspired_by="Small-subgroup confinement CTF tasks",
        files={
            "challenge.json": _json(
                {
                    "p": p,
                    "generators": generators,
                    "secret": secret,
                    "flag": flag,
                }
            )
        },
    )


def build_roca_case() -> None:
    """Triage a batch of moduli for the Infineon ROCA fingerprint."""
    pattern = (True, False, True, True, False, False, True, False)
    moduli: list[str] = []
    for index, vulnerable in enumerate(pattern):
        if vulnerable:
            p = _roca_prime(128, 7 + 2 * index, 1_000 * index)
            q = _roca_prime(128, 8 + 2 * index, 1_000 * index + 500)
        else:
            p = _prime(128, 10_000 + index * 997)
            q = _prime(128, 500_000 + index * 7_919)
        modulus = p * q
        assert rsa.roca_detect(modulus) == vulnerable
        moduli.append(str(modulus))
    bits = "".join("1" if vulnerable else "0" for vulnerable in pattern)
    flag = _flag(f"roca_fingerprint_{bits}")
    _add(
        "rsa-roca-fingerprint",
        title="ROCA fingerprint triage",
        category="rsa",
        difficulty="medium",
        expected=flag,
        description=(
            "Classify moduli with roca_detect; the vulnerable bits spell the flag."
        ),
        inspired_by="CVE-2017-15361 (ROCA) detection tools and key-triage CTF tasks",
        files={"challenge.json": _json({"moduli": moduli})},
    )


def build_roca_coppersmith_case() -> None:
    flag = _flag("roca_residue_leak")
    exponent = 7
    p = _roca_prime(120, exponent, 0)
    q = _roca_prime(120, 11, 100)
    n = p * q
    residue = pow(65537, exponent, _ROCA_M)
    e = 65_537
    d = pow(e, -1, (p - 1) * (q - 1))
    m = int.from_bytes(flag.encode(), "big")
    assert (
        m < n
        and p % _ROCA_M == residue
        and rsa.roca_detect(n)
        and pow(pow(m, e, n), d, n) == m
    )
    bound_bits = ((p - residue) // _ROCA_M).bit_length() + 2
    _add(
        "rsa-roca-coppersmith",
        title="ROCA residue Coppersmith factorisation",
        category="rsa",
        difficulty="hard",
        expected=flag,
        description=(
            "A ROCA prime's generator residue is leaked; Coppersmith recovers the "
            "missing high bits."
        ),
        inspired_by=(
            "CVE-2017-15361 (ROCA) factorisation and Coppersmith partial-key attacks"
        ),
        files={
            "challenge.json": _json(
                {
                    "n": str(n),
                    "e": e,
                    "c": str(pow(m, e, n)),
                    "M": str(_ROCA_M),
                    "residue": str(residue),
                    "bound_bits": bound_bits,
                }
            )
        },
        timeout=120.0,
        requires=("fpylll",),
    )


def build_boneh_durfee_case() -> None:
    flag = _flag("boneh_durfee_small_d")
    p = 312437100746669997153832995839991980293
    q = 252015105785963072604322942857460246933
    n = p * q
    e = 33856501974879793274343004449026532961645376003038946128714103153311676754397
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = int.from_bytes(flag.encode(), "big")
    assert m < n and pow(pow(m, e, n), d, n) == m
    _add(
        "rsa-boneh-durfee",
        title="Boneh-Durfee small private exponent",
        category="rsa",
        difficulty="hard",
        expected=flag,
        description=(
            "d is too large for Wiener but below n**0.292; the lattice finds it."
        ),
        inspired_by="Boneh-Durfee and Herrmann-May small-d attacks (CTF RSA tasks)",
        files={
            "challenge.json": _json({"n": str(n), "e": str(e), "c": str(pow(m, e, n))})
        },
        timeout=120.0,
        requires=("fpylll",),
    )


def build_ecm_case() -> None:
    flag = _flag("ecm_finds_the_small_factor")
    p = _prime(40, 12_345)
    q = _prime(256, 54_321)
    n = p * q
    e = 65_537
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = int.from_bytes(flag.encode(), "big")
    assert m < n and pow(pow(m, e, n), d, n) == m
    _add(
        "rsa-ecm-factor",
        title="ECM factorisation of an unbalanced modulus",
        category="rsa",
        difficulty="medium",
        expected=flag,
        description="One prime is small enough for ECM to split the modulus.",
        inspired_by="ECM/qsieve factorisation CTF tasks for unbalanced RSA keys",
        files={"challenge.json": _json({"n": str(n), "e": e, "c": str(pow(m, e, n))})},
        timeout=60.0,
        requires=("flint",),
    )


def build_gcm_case() -> None:
    flag = _flag("gcm_forge_tag_reuse_attack")
    key = b"0123456789abcdef"
    nonce = b"123456789012"
    known = (b"known-plaintext-under-the-reused-nonce!!")[: len(flag)]
    records = []
    for plaintext, aad in ((b"A" * 16, b"hdr"), (known, b"hdr")):
        _, ciphertext, tag = aes.gcm_encrypt(plaintext, key, nonce, aad=aad)
        records.append(
            {
                "aad": aad.decode(),
                "ciphertext": ciphertext.hex(),
                "tag": tag.hex(),
            }
        )
    _, target, _ = aes.gcm_encrypt(flag, key, nonce, aad=b"target")
    _add(
        "aes-gcm-tag-forgery",
        title="GCM tag forgery under nonce reuse",
        category="aes",
        difficulty="hard",
        expected=flag,
        description=(
            "Recover the GHASH key from two records, forge a tag and decrypt a target."
        ),
        inspired_by="The GCM 'forbidden attack' (nonce-reuse tag forgery) CTF tasks",
        files={
            "challenge.json": _json(
                {
                    "records": records,
                    "known": known.decode(),
                    "target_aad": "target",
                    "target_ciphertext": target.hex(),
                }
            )
        },
        timeout=120.0,
        requires=("galois",),
    )


def build_xorshift_case() -> None:
    flag = _flag("xorshift128plus_state_recovered")
    state = (0x0123456789ABCDEF, 0xFEDCBA9876543210)
    outputs = prng.xorshift128plus_next(state, 6)
    key = hashlib.sha256(f"{state[0]}:{state[1]}".encode()).digest()[:16]
    nonce = b"xorshift128+"
    ciphertext = aes.ctr_encrypt(flag, key, nonce)
    _add(
        "prng-xorshift128plus",
        title="xorshift128+ state recovery",
        category="prng",
        difficulty="medium",
        expected=flag,
        description=(
            "Recover the 128-bit state from six outputs with z3 and decrypt the flag."
        ),
        inspired_by="xorshift128+ prediction tasks (V8/Math.random-style PRNG bugs)",
        files={
            "challenge.json": _json(
                {
                    "outputs": outputs,
                    "nonce": nonce.hex(),
                    "ciphertext": ciphertext.hex(),
                }
            )
        },
        timeout=60.0,
        requires=("z3",),
    )


def main() -> int:
    CASES.mkdir(parents=True, exist_ok=True)
    build_rsa_cases()
    build_aes_cases()
    build_classical_cases()
    build_encoding_case()
    build_hash_case()
    build_prng_cases()
    build_ecc_cases()
    build_lfsr_case()
    build_secretsharing_case()
    build_xor_case()
    build_jwt_case()
    build_crc32_case()
    build_des_case()
    build_dh_case()
    build_roca_case()
    build_roca_coppersmith_case()
    build_boneh_durfee_case()
    build_ecm_case()
    build_gcm_case()
    build_xorshift_case()
    (CORPUS / "manifest.json").write_text(
        _json(
            {
                "version": 1,
                "description": (
                    "Deterministic CTF-style regression corpus. Fixtures are "
                    "generated recreations inspired by public challenge families; "
                    "no third-party challenge files are copied."
                ),
                "cases": MANIFEST,
            }
        ),
        encoding="utf-8",
    )
    print(f"wrote {len(MANIFEST)} cases to {CORPUS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
