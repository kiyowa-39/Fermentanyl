import pytest

from fermentanyl import numtheory as nt


def test_egcd_and_modinv():
    g, x, y = nt.egcd(240, 46)
    assert g == 2 and 240 * x + 46 * y == g
    assert nt.modinv(3, 11) == 4
    assert nt.modinv(5, 1) == 0
    with pytest.raises(ValueError):
        nt.modinv(2, 4)
    with pytest.raises(ValueError):
        nt.modinv(2, 0)


def test_gcd_lcm():
    assert nt.gcd(12, 18) == 6
    assert nt.lcm(4, 6) == 12


def test_crt_coprime():
    x, m = nt.crt([2, 3, 2], [3, 5, 7])
    assert m == 105
    assert (x % 3, x % 5, x % 7) == (2, 3, 2)


def test_crt_non_coprime():
    x, m = nt.crt([2, 6], [4, 8])
    assert m == 8
    assert x % 4 == 2 and x % 8 == 6


def test_crt_inconsistent_and_bad_input():
    with pytest.raises(ValueError, match="inconsistent"):
        nt.crt([1, 0], [2, 4])
    with pytest.raises(ValueError):
        nt.crt([1], [2, 3])
    with pytest.raises(ValueError):
        nt.crt([], [])


def test_modular_sqrt():
    for p in (2, 7, 11, 13, 17):
        for a in range(p):
            if nt.is_quadratic_residue(a, p):
                r = nt.modular_sqrt(a, p)
                assert r * r % p == a % p
    with pytest.raises(ValueError):
        nt.modular_sqrt(3, 7)


def test_iroot_and_nth_root():
    assert nt.iroot(27, 3) == (3, True)
    assert nt.iroot(28, 3) == (3, False)
    assert nt.iroot(0, 5) == (0, True)
    assert nt.iroot(-27, 3) == (-3, True)
    assert nt.nth_root(10**18, 2) == 10**9
    with pytest.raises(ValueError):
        nt.iroot(-4, 2)
    with pytest.raises(ValueError):
        nt.iroot(4, 0)


def test_dlog_bsgs():
    p = 101
    g = 2
    for x in (0, 1, 5, 37, 100):
        assert nt.dlog_bsgs(g, pow(g, x, p), p) == x % 100
    with pytest.raises(ValueError):
        nt.dlog_bsgs(2, 3, 7, order=3)


def test_dlog_rho_small_uses_bsgs_path():
    p = 1009
    x = 123
    assert nt.dlog_rho(2, pow(2, x, p), p) == x


def test_dlog_rho_large_path(monkeypatch):
    # Force the rho branch even for a small group so the test stays fast.
    monkeypatch.setattr(
        nt, "dlog_bsgs", lambda *a, **k: (_ for _ in ()).throw(AssertionError)
    )
    p = 1000003
    x = 4242
    assert nt.dlog_rho(2, pow(2, x, p), p) == x


def test_is_prime_and_factorint():
    assert nt.is_prime(101)
    assert not nt.is_prime(100)
    assert nt.factorint(60) == {2: 2, 3: 1, 5: 1}
    assert nt.factorint(-60) == {2: 2, 3: 1, 5: 1}
    with pytest.raises(ValueError):
        nt.factorint(0)


def test_pohlig_hellman():
    p, g, x = 1009, 11, 123
    assert nt.pohlig_hellman(g, pow(g, x, p), p, order=1008) == x
    # An explicit factorization skips the internal factorint call.
    assert (
        nt.pohlig_hellman(
            g,
            pow(g, x, p),
            p,
            order=1008,
            factors={2: 4, 3: 2, 7: 1},
        )
        == x
    )
    with pytest.raises(ValueError):
        nt.pohlig_hellman(g, 1, p, order=0)
    with pytest.raises(ValueError, match="does not divide"):
        nt.pohlig_hellman(g, 1, p, order=1008, factors={5: 1})
