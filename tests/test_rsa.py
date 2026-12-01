import hashlib
import sys

import pytest

from fermentanyl import rsa
from fermentanyl.errors import AttackNotApplicable, MissingDependencyError


@pytest.fixture(scope="module")
def keypair():
    return rsa.generate_keypair(1024)


def test_keypair_encrypt_decrypt_and_sign(keypair):
    public, private = keypair
    message = b"fermenting grapes"
    ciphertext = public.encrypt(message)
    assert private.decrypt(ciphertext).endswith(message)
    assert public.encrypt_int(12345) == pow(12345, public.e, public.n)
    assert private.decrypt_int(pow(12345, public.e, public.n)) == 12345
    assert private.sign_int(12345) == private.decrypt_int(12345)
    signature = private.sign(message)
    assert public.encrypt_int(int.from_bytes(signature, "big")) == int.from_bytes(
        message.rjust(len(signature), b"\x00"), "big"
    )


def test_pem_roundtrip(keypair):
    public, private = keypair
    public_pem = public.to_pem()
    private_pem = private.to_pem()
    assert rsa.load_public_key(public_pem) == public
    assert rsa.load_private_key(private_pem) == private
    assert rsa.RSAPublicKey.from_pem(public_pem) == public
    assert rsa.RSAPrivateKey.from_pem(private_pem) == private
    with pytest.raises(ValueError):
        rsa.load_private_key(public_pem)
    with pytest.raises(ValueError):
        rsa.load_public_key(b"not a key")


def test_private_key_export_without_factors(keypair):
    _, private = keypair
    bare = rsa.RSAPrivateKey(private.n, private.e, private.d)
    recovered = rsa.load_private_key(bare.to_pem())
    assert recovered.n == private.n
    assert recovered.d == private.d


def test_recover_primes(keypair):
    _, private = keypair
    p, q = rsa.recover_primes(private.n, private.e, private.d)
    assert p * q == private.n
    with pytest.raises(AttackNotApplicable):
        rsa.recover_primes(private.n, private.e, 3)


def test_factor_with_private_exponent_handles_multiprime_moduli():
    p, q, r = 1009, 1013, 1019
    n = p * q * r
    e = 65537
    d = pow(e, -1, 1008 * 1012 * 1018 // 4)
    assert rsa.factor_with_private_exponent(n, e, d) == [p, q, r]
    assert rsa.factor_with_private_exponent(p * q, e, pow(e, -1, 1008 * 1012 // 4)) == [
        p,
        q,
    ]
    with pytest.raises(ValueError):
        rsa.factor_with_private_exponent(1, e, d)
    with pytest.raises(AttackNotApplicable):
        rsa.factor_with_private_exponent(n, e, 3)


def test_common_modulus_attack():
    n, e1, e2, message = 3233, 17, 13, 65
    c1, c2 = pow(message, e1, n), pow(message, e2, n)
    assert rsa.common_modulus_attack(c1, e1, c2, e2, n) == message
    with pytest.raises(AttackNotApplicable, match="coprime"):
        rsa.common_modulus_attack(c1, 4, c2, 6, n)


def test_hastad_broadcast():
    moduli = [1009 * 1013, 1019 * 1021, 1031 * 1033]
    message = 424242
    ciphertexts = [pow(message, 3, n) for n in moduli]
    assert rsa.hastad_broadcast(ciphertexts, 3, moduli) == message
    with pytest.raises(AttackNotApplicable, match="at least"):
        rsa.hastad_broadcast(ciphertexts[:2], 3, moduli[:2])
    with pytest.raises(AttackNotApplicable, match="coprime"):
        rsa.hastad_broadcast([1, 1, 1], 3, [4, 6, 9])


def test_wiener_attack_recovers_small_d():
    p, q = 1009, 1013
    phi = (p - 1) * (q - 1)
    d = 5
    e = pow(d, -1, phi)
    assert rsa.wiener_attack(e, p * q) == d


def test_wiener_attack_refuses_large_d(keypair):
    public, _ = keypair
    with pytest.raises(AttackNotApplicable, match="no small private exponent"):
        rsa.wiener_attack(public.e, public.n)


def test_boneh_durfee_missing_dependency(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "fpylll", None)
    with pytest.raises(MissingDependencyError, match=r"fermentanyl\[lattice\]"):
        rsa.boneh_durfee(1009 * 1013, 65537)


def test_boneh_durfee_recovers_small_private_exponent():
    pytest.importorskip("fpylll")
    p = 312437100746669997153832995839991980293
    q = 252015105785963072604322942857460246933
    n = p * q
    e = 33856501974879793274343004449026532961645376003038946128714103153311676754397
    d = 815727200351045557
    assert rsa.boneh_durfee(n, e) == d


def test_small_private_exponent_attack(keypair):
    p, q = 1009, 1013
    phi = (p - 1) * (q - 1)
    d = 5
    e = pow(d, -1, phi)
    assert rsa.small_private_exponent_attack(e, p * q) == d
    public, _ = keypair
    with pytest.raises(AttackNotApplicable):
        rsa.small_private_exponent_attack(public.e, public.n)


def test_fermat_and_close_prime():
    assert rsa.fermat_factor(1009 * 1013) == (1009, 1013)
    assert rsa.fermat_factor(100) == (2, 50)
    assert rsa.close_prime_factor(1009 * 1013) == (1009, 1013)
    with pytest.raises(AttackNotApplicable, match="did not converge"):
        rsa.fermat_factor(1009 * 1000003, max_iterations=2)
    with pytest.raises(AttackNotApplicable, match="too far apart"):
        rsa.close_prime_factor(1009 * 1000003, max_iterations=2)
    with pytest.raises(ValueError):
        rsa.fermat_factor(3)


def test_crt_fault_attack():
    p, q, e = 1009, 1013, 65537
    n = p * q
    message = 12345
    faulty = pow(message, pow(e, -1, p - 1), p)
    factors = rsa.crt_fault_attack(n, e, message, faulty)
    assert factors[0] * factors[1] == n
    with pytest.raises(AttackNotApplicable):
        rsa.crt_fault_attack(n, e, message, pow(message, 1, n))


def test_pkcs1_padding():
    padded = rsa.pkcs1_v15_pad(b"hello", 32, randbytes=lambda n: b"\x01" * n)
    assert padded[:2] == b"\x00\x02"
    assert rsa.pkcs1_v15_unpad(padded) == b"hello"
    with pytest.raises(ValueError):
        rsa.pkcs1_v15_pad(b"x" * 30, 32)
    with pytest.raises(ValueError):
        rsa.pkcs1_v15_pad(b"x", 10)
    with pytest.raises(ValueError):
        rsa.pkcs1_v15_unpad(b"nope")


def test_bleichenbacher_attack():
    # Fixed 256-bit key so the oracle loop is deterministic across runs.
    n = 64457436333329538539593695294247450280405471990395336974370934695033962033373
    e = 65537
    p = 327180287927398483073103673811526522493
    q = 197008923556032462560509178632992584161
    d = 35732534590020835019637434483349926241945265798566435111922358970705358056833
    public = rsa.RSAPublicKey(n, e)
    private = rsa.RSAPrivateKey(n, e, d, p, q)
    k = (public.n.bit_length() + 7) // 8
    block = rsa.pkcs1_v15_pad(b"secret", k, randbytes=lambda n: b"\x02" * n)
    message = int.from_bytes(block, "big")
    ciphertext = pow(message, public.e, public.n)

    def oracle(value: int) -> bool:
        plaintext = pow(value, private.d, public.n).to_bytes(k, "big")
        return plaintext[:2] == b"\x00\x02"

    recovered = rsa.bleichenbacher_attack(
        ciphertext, public.e, public.n, oracle, max_iterations=200_000
    )
    assert recovered == message


def test_lsb_oracle_attack():
    n, e, message = 3233, 17, 65
    d = pow(e, -1, 3120)
    ciphertext = pow(message, e, n)
    assert (
        rsa.lsb_oracle_attack(
            ciphertext, e, n, lambda value: pow(value, d, n) & 1, iterations=12
        )
        == message
    )
    with pytest.raises(ValueError):
        rsa.lsb_oracle_attack(n, e, n, lambda value: 0)


def test_small_e_root():
    assert rsa.small_e_root(42**3, 3) == 42
    assert rsa.small_e_root((12345**5).to_bytes(32, "big"), 5) == 12345
    assert rsa.small_e_root(42**3, 3, modulus=3233) == 42
    with pytest.raises(AttackNotApplicable, match="exact"):
        rsa.small_e_root(42**3 + 1, 3)
    with pytest.raises(ValueError):
        rsa.small_e_root(8, 1)


def test_pollard_p_minus_1_and_williams_p_plus_1():
    n = 1009 * 1013
    # 1009 - 1 = 2**4 * 3**2 * 7 and 1009 + 1 = 2 * 5 * 101.
    assert rsa.pollard_p_minus_1(n, bound=20) == 1009
    assert rsa.williams_p_plus_1(n, bound=101) == 1009
    with pytest.raises(AttackNotApplicable):
        rsa.pollard_p_minus_1(n, bound=2)
    with pytest.raises(ValueError):
        rsa.pollard_p_minus_1(3)


def test_batch_gcd():
    moduli = [1009 * 1013, 1013 * 1019, 1021 * 1031]
    found = rsa.batch_gcd(moduli)
    assert found[moduli[0]] == 1013
    assert found[moduli[1]] == 1013
    assert moduli[2] not in found
    assert rsa.batch_gcd([1009 * 1013]) == {}


def test_franklin_reiter():
    n, e, message = 3233, 3, 42
    c1 = pow(message, e, n)
    c2 = pow(message + 1, e, n)
    assert rsa.franklin_reiter(c1, c2, e, n) == message
    assert (
        rsa.franklin_reiter(c1, pow(2 * message + 5, e, n), e, n, a=2, b=5) == message
    )
    with pytest.raises(AttackNotApplicable):
        rsa.franklin_reiter(c1, pow(message + 1, e, n) + 1, e, n)
    with pytest.raises(ValueError):
        rsa.franklin_reiter(c1, c2, 1, n)


def test_known_phi_recovers_the_primes():
    assert rsa.known_phi(3233, 3120) == (53, 61)
    with pytest.raises(AttackNotApplicable):
        rsa.known_phi(3233, 3121)
    with pytest.raises(AttackNotApplicable):
        rsa.known_phi(3233, 10000)


def test_known_private_crt_exponent_recovers_the_primes():
    n, e = 3233, 17
    d = pow(e, -1, 3120)
    dp, dq = d % 52, d % 60
    assert rsa.known_private_crt_exponent(n, e, dp) == (53, 61)
    assert rsa.known_private_crt_exponent(n, e, dp, dq) == (53, 61)
    with pytest.raises(AttackNotApplicable):
        rsa.known_private_crt_exponent(n, e, 7)
    with pytest.raises(ValueError):
        rsa.known_private_crt_exponent(n, 1, dp)


def test_factor_with_known_bits():
    pytest.importorskip("fpylll")
    public, private = rsa.generate_keypair(128)
    assert private.p is not None
    shift = 24
    known = private.p >> shift
    factors = rsa.factor_with_known_bits(public.n, known, shift)
    assert factors[0] * factors[1] == public.n
    with pytest.raises(ValueError):
        rsa.factor_with_known_bits(public.n, known, 0)
    with pytest.raises(AttackNotApplicable):
        rsa.factor_with_known_bits(public.n, public.n, shift)


def test_small_e_signature_forgery_against_a_lax_verifier():
    n = 1 << 2047
    signature = rsa.small_e_signature_forgery(b"hi", n, hash_name="sha256")
    block = pow(signature, 3, n).to_bytes(256, "big")
    assert block.startswith(b"\x00\x01\xff")
    assert hashlib.sha256(b"hi").digest() in block
    with pytest.raises(ValueError, match="e == 3"):
        rsa.small_e_signature_forgery(b"hi", n, e=17)
    with pytest.raises(ValueError, match="unsupported hash"):
        rsa.small_e_signature_forgery(b"hi", n, hash_name="blake2b")
    with pytest.raises(AttackNotApplicable, match="too small"):
        rsa.small_e_signature_forgery(b"hi", 1 << 512)


def test_pollard_rho_finds_small_factors():
    n = 1009 * 1013
    factor = rsa.pollard_rho(n)
    assert sorted((factor, n // factor)) == [1009, 1013]
    assert rsa.pollard_rho(2 * 1009) == 2
    with pytest.raises(ValueError):
        rsa.pollard_rho(3)


def test_ecm_factor_uses_flint_when_available(monkeypatch):
    monkeypatch.setitem(sys.modules, "flint", None)
    with pytest.raises(MissingDependencyError, match="python-flint"):
        rsa.ecm_factor(1009 * 1013)
    monkeypatch.undo()

    pytest.importorskip("flint")
    n = 1009 * 1013 * 1019
    factor, other = rsa.ecm_factor(n)
    assert factor * other == n
    assert factor in (1009, 1013, 1019)
    with pytest.raises(AttackNotApplicable):
        rsa.ecm_factor(1000003)


def test_roca_detect_recognises_the_infineon_fingerprint():
    modulus = 1
    for prime in rsa._ROCA_PRIMES:
        modulus *= prime
    p = 1000003 * modulus + pow(65537, 7, modulus)
    q = 1000033 * modulus + pow(65537, 11, modulus)
    assert rsa.roca_detect(p * q)
    assert not rsa.roca_detect(3233)
    with pytest.raises(ValueError):
        rsa.roca_detect(1)


def test_rabin_encrypt_and_decrypt():
    p, q = 61, 53
    n = p * q
    ciphertext = rsa.rabin_encrypt(42, n)
    assert ciphertext == 1764
    roots = rsa.rabin_decrypt(ciphertext, p, q)
    assert len(roots) == 4
    assert 42 in roots
    with pytest.raises(ValueError):
        rsa.rabin_encrypt(n, n)
    with pytest.raises(ValueError):
        rsa.rabin_decrypt(ciphertext, p, p)
    with pytest.raises(AttackNotApplicable):
        rsa.rabin_decrypt(2, 61, 53)


def test_paillier_homomorphic_encryption():
    n, g, lam, mu = rsa.paillier_keygen(256)
    c1 = rsa.paillier_encrypt(5, n, g, r=1)
    c2 = rsa.paillier_encrypt(9, n, g, r=1)
    assert rsa.paillier_decrypt(c1, n, lam, mu) == 5
    assert rsa.paillier_decrypt(c1 * c2 % n**2, n, lam, mu) == 14
    scaled = pow(c1, 3, n**2)
    assert rsa.paillier_decrypt(scaled, n, lam, mu) == 15
    with pytest.raises(ValueError):
        rsa.paillier_encrypt(n, n, g)
    with pytest.raises(ValueError):
        rsa.paillier_encrypt(5, n, g, r=n)
