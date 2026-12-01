"""Tests for the lattice reduction and lattice-cryptanalysis helpers."""

from __future__ import annotations

import random
import sys

import pytest

from fermentanyl import ecc, lattice, rsa
from fermentanyl.errors import AttackNotApplicable, MissingDependencyError


def test_missing_dependency_message(monkeypatch):
    monkeypatch.setitem(sys.modules, "fpylll", None)
    with pytest.raises(MissingDependencyError, match=r"fermentanyl\[lattice\]"):
        lattice.lll_reduce([[1, 0], [0, 1]])


def test_lll_reduce_keeps_the_lattice_and_finds_a_short_vector():
    pytest.importorskip("fpylll")
    # A deliberately bad basis of Z^2: e1 and e1 + 100*e2.
    reduced = lattice.lll_reduce([[1, 0], [1, 100]])
    assert sorted(map(tuple, reduced)) == [(0, 100), (1, 0)]
    shortest = min(reduced, key=lambda row: sum(value * value for value in row))
    assert shortest in ([1, 0], [-1, 0], [0, 1], [0, -1])


def test_lll_reduce_validates_input():
    pytest.importorskip("fpylll")
    with pytest.raises(ValueError, match="delta"):
        lattice.lll_reduce([[1]], delta=0.1)
    with pytest.raises(ValueError, match="non-empty"):
        lattice.lll_reduce([])
    with pytest.raises(ValueError, match="same length"):
        lattice.lll_reduce([[1, 2], [3]])
    with pytest.raises(TypeError, match="integers"):
        lattice.lll_reduce([[1.5]])


def test_bkz_reduce_returns_a_full_basis():
    pytest.importorskip("fpylll")
    basis = [[1, 0, 0], [0, 1, 0], [7, 7, 7]]
    reduced = lattice.bkz_reduce(basis, block_size=2)
    assert len(reduced) == 3
    assert all(len(row) == 3 for row in reduced)
    with pytest.raises(ValueError, match="block_size"):
        lattice.bkz_reduce(basis, block_size=1)


def test_cvp_finds_the_nearest_lattice_point():
    pytest.importorskip("fpylll")
    basis = [[1, 0], [0, 1]]
    assert lattice.cvp_closest_vector(basis, [3, 4]) == [3, 4]
    assert lattice.cvp_closest_vector(basis, [3, -4]) == [3, -4]
    with pytest.raises(AttackNotApplicable, match="square"):
        lattice.cvp_closest_vector([[1, 0, 0], [0, 1, 0]], [1, 1, 1])
    with pytest.raises(ValueError, match="entries"):
        lattice.cvp_closest_vector(basis, [1])


def test_hidden_number_problem_recovers_a_biased_secret():
    pytest.importorskip("fpylll")
    order = 2**61 - 1
    alpha = 0x123456789ABCDEF
    bound = 2**20
    generator = random.Random(2024)
    samples = []
    for _ in range(8):
        t = generator.randrange(1, order)
        error = generator.randrange(-bound + 1, bound)
        samples.append((t, (t * alpha - error) % order))
    assert lattice.hidden_number_problem(samples, order, bound) == alpha


def test_hidden_number_problem_validates_samples():
    pytest.importorskip("fpylll")
    with pytest.raises(ValueError, match="modulus"):
        lattice.hidden_number_problem([(1, 1)], 1, 1)
    with pytest.raises(ValueError, match="bound"):
        lattice.hidden_number_problem([(1, 1)], 101, 0)
    with pytest.raises(AttackNotApplicable, match="at least 2"):
        lattice.hidden_number_problem([(1, 1)], 101, 2)
    with pytest.raises(AttackNotApplicable, match="invertible"):
        lattice.hidden_number_problem([(101, 1), (202, 2)], 101, 2)


def test_ecdsa_biased_nonce_recovers_the_private_key():
    pytest.importorskip("fpylll")
    private_key = 0xABCDEF0123456789
    bound = 2**40
    signatures = []
    for index in range(6):
        nonce = 0x1000000000 + index  # comfortably below the bound
        z = 0xDEADBEEF + index
        r, s = ecc.ecdsa_sign(
            z, private_key, ecc.P256_G, ecc.P256_N, k=nonce, hash_bytes=False
        )
        signatures.append((r, s, z, 0))
    assert (
        lattice.ecdsa_biased_nonce(signatures, ecc.P256_N, bound=bound) == private_key
    )


def test_ecdsa_biased_nonce_validates_input():
    with pytest.raises(ValueError, match="order"):
        lattice.ecdsa_biased_nonce([], 1, bound=1)
    with pytest.raises(ValueError, match="each signature"):
        lattice.ecdsa_biased_nonce([(1, 2)], 101, bound=1)


def test_coppersmith_finds_a_small_root_modulo_n():
    pytest.importorskip("fpylll")
    modulus = 2**127 - 1
    secret = 123456789
    roots = lattice.coppersmith([(-secret) % modulus, 1], modulus, 1 << 40)
    assert secret in roots


def test_coppersmith_factors_with_known_high_bits():
    pytest.importorskip("fpylll")
    public, private = rsa.generate_keypair(128)
    assert private.p is not None and private.q is not None
    prime = private.p
    unknown_bits = 24
    known = prime >> unknown_bits
    constant = known << unknown_bits
    roots = lattice.coppersmith(
        [constant % public.n, 1], public.n, 1 << unknown_bits, beta=0.5
    )
    recovered = [constant + root for root in roots if 1 < constant + root < public.n]
    assert any(public.n % candidate == 0 for candidate in recovered)


def test_coppersmith_validates_parameters():
    pytest.importorskip("fpylll")
    with pytest.raises(ValueError, match="monic"):
        lattice.coppersmith([1, 2], 101)
    with pytest.raises(ValueError, match="beta"):
        lattice.coppersmith([0, 1], 101, beta=2)
    with pytest.raises(ValueError, match="degree"):
        lattice.coppersmith([1], 101)
