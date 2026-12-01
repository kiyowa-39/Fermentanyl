import hashlib

import pytest

from fermentanyl import ecc
from fermentanyl.errors import AttackNotApplicable, OracleError


def test_curve_arithmetic_and_standard_curves():
    curve = ecc.EllipticCurve(p=97, a=2, b=3)
    P = curve.point(3, 6)
    assert P + curve.infinity == P
    assert curve.infinity + P == P
    assert P + (-P) == curve.infinity
    assert P + P == 2 * P
    assert (5 * P) == (2 * P) + (3 * P)
    assert (-3) * P == -(3 * P)
    assert 0 * P == curve.infinity
    assert P.is_infinity is False
    assert curve.infinity.is_infinity is True

    lifted = curve.lift_x(3)
    assert P in lifted

    with pytest.raises(ValueError):
        curve.point(3, 7)

    assert curve.discriminant() != 0
    assert 0 <= curve.j_invariant() < curve.p
    with pytest.raises(ValueError):
        ecc.EllipticCurve(p=101, a=0, b=0).j_invariant()

    # Verify secp256k1 and P256 base points satisfy the curves and orders.
    assert ecc.SECP256K1_N * ecc.SECP256K1_G == ecc.SECP256K1.infinity
    assert ecc.P256_N * ecc.P256_G == ecc.P256.infinity


def test_ecdsa_sign_verify_and_tamper():
    d = 0xCAFEBABE12345678
    pub = d * ecc.SECP256K1_G
    msg = b"fermentanyl ecdsa test"
    assert ecc.ecdsa_hash(msg) == int.from_bytes(hashlib.sha256(msg).digest(), "big")
    sig = ecc.ecdsa_sign(msg, d, ecc.SECP256K1_G, ecc.SECP256K1_N)
    assert ecc.ecdsa_verify(msg, sig, pub, ecc.SECP256K1_G, ecc.SECP256K1_N)
    assert not ecc.ecdsa_verify(b"other", sig, pub, ecc.SECP256K1_G, ecc.SECP256K1_N)
    assert not ecc.ecdsa_verify(
        msg,
        (sig[0], (sig[1] + 1) % ecc.SECP256K1_N),
        pub,
        ecc.SECP256K1_G,
        ecc.SECP256K1_N,
    )
    assert not ecc.ecdsa_verify(
        msg, sig, ecc.SECP256K1.infinity, ecc.SECP256K1_G, ecc.SECP256K1_N
    )


def test_ecdsa_nonce_reuse_and_known_nonce():
    d = 0x1337DEADBEEF
    k = 0x424242
    sig1 = ecc.ecdsa_sign(b"message one", d, ecc.P256_G, ecc.P256_N, k=k)
    sig2 = ecc.ecdsa_sign(b"message two", d, ecc.P256_G, ecc.P256_N, k=k)
    assert (
        ecc.ecdsa_nonce_reuse(b"message one", sig1, b"message two", sig2, ecc.P256_N)
        == d
    )
    assert ecc.ecdsa_known_nonce(b"message one", sig1, k, ecc.P256_N) == d

    sig3 = ecc.ecdsa_sign(b"message three", d, ecc.P256_G, ecc.P256_N, k=k + 1)
    with pytest.raises(AttackNotApplicable, match="different nonces"):
        ecc.ecdsa_nonce_reuse(b"message one", sig1, b"message three", sig3, ecc.P256_N)


def test_ec_dlog_and_pohlig_hellman():
    # Curve y^2 = x^3 + 2x + 3 mod 97 has order 100 = 2^2 * 5^2.
    # The point (3, 6) has order 5.
    curve = ecc.EllipticCurve(p=97, a=2, b=3)
    P = curve.point(3, 6)
    assert 5 * P == curve.infinity
    Q = 4 * P
    assert ecc.ec_dlog_bsgs(P, Q, 5) == 4
    assert ecc.pohlig_hellman_ecc(P, Q, 5) == 4

    # Find the order by checking divisors or testing Pohlig-Hellman on a smooth curve.
    curve2 = ecc.EllipticCurve(p=1009, a=1, b=1)
    # Find a point of small order via brute force in test
    R = curve2.lift_x(0)[0]
    order_R = 1
    cur = R
    while not cur.is_infinity:
        cur = cur + R
        order_R += 1
    target_k = order_R // 2 + 1
    assert ecc.pohlig_hellman_ecc(R, target_k * R, order_R) == target_k


def test_small_subgroup_attack():
    # On y^2 = x^3 + 2x + 3 mod 97, find a point of order 2 and a point of order 5.
    curve = ecc.EllipticCurve(p=97, a=2, b=3)
    P5 = curve.point(3, 6)  # order 5
    P2 = None
    for x in range(97):
        if (x**3 + 2 * x + 3) % 97 == 0:
            P2 = curve.point(x, 0)
            break
    assert P2 is not None and 2 * P2 == curve.infinity

    secret_d = 17
    recovered, mod = ecc.small_subgroup_attack(
        lambda pt: secret_d * pt, [(P2, 2), (P5, 5)]
    )
    assert mod == 10
    assert recovered == secret_d % 10


def test_invalid_curve_attack():
    target_curve = ecc.EllipticCurve(p=97, a=2, b=3)
    secret_d = 43

    # Build invalid curves sharing (p=97, a=2) with small prime-order points.
    samples: list[tuple[ecc.Point, int]] = []
    seen_mod = 1
    for b_prime in range(1, 30):
        if b_prime == 3:
            continue
        c_inv = ecc.EllipticCurve(97, 2, b_prime)
        if c_inv.is_singular():
            continue
        for x in range(1, 20):
            try:
                pt, _ = c_inv.lift_x(x)
            except ValueError:
                continue
            # Check small prime order in (3, 5, 7, 11, 13)
            for q in (3, 5, 7, 11, 13):
                if (q * pt).is_infinity and not pt.is_infinity:
                    # Verify invalid_curve_for_point helper matches c_inv
                    assert (
                        ecc.invalid_curve_for_point(target_curve, pt.x, pt.y) == c_inv
                    )
                    samples.append((pt, q))
                    seen_mod *= q
                    break
            if len(samples) >= 3 and seen_mod > 97:
                break
        if seen_mod > 97:
            break

    assert seen_mod > 97

    # The oracle naively computes d * P without checking b and returns
    # coordinates on the target curve.
    def leaky_oracle(pt: ecc.Point) -> ecc.Point:
        res = secret_d * pt
        return res

    d_rec, modulus = ecc.invalid_curve_attack(leaky_oracle, samples)
    assert d_rec % modulus == secret_d % modulus

    # Oracle that checks on-curve fails cleanly with OracleError
    def strict_oracle(pt: ecc.Point) -> ecc.Point:
        if not target_curve.is_on_curve(pt.x, pt.y):
            raise ValueError("point not on curve")
        return secret_d * pt

    with pytest.raises(OracleError):
        ecc.invalid_curve_attack(strict_oracle, samples)


def test_check_curve_weaknesses():
    # Singular curve: y^2 = x^3 (a=0, b=0)
    singular = ecc.EllipticCurve(p=101, a=0, b=0)
    assert singular.is_singular()
    warnings = ecc.check_curve_weaknesses(singular)
    assert any("singular" in w for w in warnings)

    # Anomalous + composite checks
    curve = ecc.EllipticCurve(p=101, a=2, b=3)
    w_anom = ecc.check_curve_weaknesses(curve, order=101)
    assert any("anomalous" in w for w in w_anom)

    w_comp = ecc.check_curve_weaknesses(curve, order=2 * 3 * 5)
    assert any("Pohlig-Hellman" in w for w in w_comp)

    # Strong standard curve produces no warnings
    assert (
        ecc.check_curve_weaknesses(
            ecc.SECP256K1, order=ecc.SECP256K1_N, G=ecc.SECP256K1_G
        )
        == []
    )


def test_smart_attack_on_an_anomalous_curve():
    curve = ecc.EllipticCurve(1009, 2, 45)
    P = curve.point(1, 413)
    assert ecc.smart_attack(curve, P, 357 * P) == 357
    assert ecc.smart_attack(curve, P, P) == 1
    with pytest.raises(ValueError):
        ecc.smart_attack(curve, P, 5 * P, precision=1)
    with pytest.raises(ValueError):
        ecc.smart_attack(ecc.EllipticCurve(97, 2, 3), P, 2 * P)
    other = ecc.EllipticCurve(97, 2, 3)
    with pytest.raises(AttackNotApplicable):
        ecc.smart_attack(other, other.point(3, 6), other.point(0, 10))


def test_mov_attack_reports_missing_sage_and_large_embeddings(monkeypatch):
    curve = ecc.EllipticCurve(101, 2, 3)
    P = curve.point(3, 6)
    Q = 5 * P
    from fermentanyl import backends

    monkeypatch.setattr(
        backends, "run_sage", lambda *args, **kwargs: "EMBEDDING_TOO_LARGE\n"
    )
    with pytest.raises(AttackNotApplicable, match="embedding degree"):
        ecc.mov_attack(curve, P, Q, max_degree=2)

    monkeypatch.setattr(
        backends, "run_sage", lambda *args, **kwargs: "PAIRING_FAILED\n"
    )
    with pytest.raises(AttackNotApplicable, match="pairing"):
        ecc.mov_attack(curve, P, Q)

    monkeypatch.setattr(backends, "run_sage", lambda *args, **kwargs: "not a number\n")
    with pytest.raises(AttackNotApplicable, match="Sage output"):
        ecc.mov_attack(curve, P, Q)

    monkeypatch.setattr(backends, "run_sage", lambda *args, **kwargs: "7\n")
    with pytest.raises(AttackNotApplicable, match="does not verify"):
        ecc.mov_attack(curve, P, Q)
    with pytest.raises(ValueError):
        ecc.mov_attack(curve, P, Q, max_degree=0)


def test_montgomery_weierstrass_roundtrip():
    p = 2**255 - 19
    A, B = 486662, 1
    a, b = ecc.montgomery_to_weierstrass(A, B, p)
    root = A * pow(3, -1, p) % p
    assert ecc.weierstrass_to_montgomery(a, b, p, root) == (A, B)
    # The standard Curve25519 base point maps onto the Weierstrass model.
    x = 9
    y = 14781619447589544791020593568409986887264606134616475288964881837755586237401
    wx, wy = ecc.montgomery_point_to_weierstrass(x, y, A, B, p)
    assert (wy * wy - (wx * wx * wx + a * wx + b)) % p == 0
    assert ((B * wx - A * pow(3, -1, p)) % p, B * wy % p) == (x, y)
    with pytest.raises(ValueError):
        ecc.montgomery_to_weierstrass(A, p, p)
    with pytest.raises(ValueError):
        ecc.weierstrass_to_montgomery(a, b, p, root + 1)


def test_twisted_edwards_conversions():
    p = 2**255 - 19
    A, B = 486662, 1
    a, d = ecc.montgomery_to_twisted_edwards(A, B, p)
    assert a == 486664
    assert ecc.twisted_edwards_to_montgomery(a, d, p) == (A, B)
    with pytest.raises(ValueError):
        ecc.montgomery_to_twisted_edwards(A, p, p)
    with pytest.raises(ValueError):
        ecc.twisted_edwards_to_montgomery(5, 5, p)
