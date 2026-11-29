import random

import pytest

from fermentanyl import prng
from fermentanyl.errors import AttackNotApplicable


def test_lcg_recover_known_and_unknown_modulus():
    modulus = 32
    values = [7]
    for _ in range(8):
        values.append((5 * values[-1] + 7) % modulus)

    assert prng.lcg_recover(values, modulus) == (5, 7, modulus)
    assert prng.lcg_recover(values) == (5, 7, modulus)
    assert prng.lcg_next(values, modulus) == (5 * values[-1] + 7) % modulus
    assert prng.lcg_next(values) == (5 * values[-1] + 7) % modulus


def test_lcg_rejects_bad_inputs():
    with pytest.raises(ValueError):
        prng.lcg_recover([1, 2])
    with pytest.raises(AttackNotApplicable):
        prng.lcg_recover([1, 1, 2, 3], modulus=5)
    with pytest.raises(AttackNotApplicable):
        prng.lcg_recover([1, 1, 1, 1])


def test_mt19937_temper_roundtrip():
    for value in (0, 1, 0x12345678, 0xFFFFFFFF, 0xDEADBEEF):
        assert prng.mt19937_untemper(prng.mt19937_temper(value)) == value


def test_mt19937_clone_from_first_block():
    original = random.Random(1234)
    observed = [original.getrandbits(32) for _ in range(624)]
    clone = prng.mt19937_clone(observed)
    assert [clone.getrandbits(32) for _ in range(16)] == [
        original.getrandbits(32) for _ in range(16)
    ]


def test_mt19937_clone_from_mid_cycle():
    original = random.Random(99)
    prefix = [original.getrandbits(32) for _ in range(17)]
    observed = prefix + [original.getrandbits(32) for _ in range(1248)]
    clone = prng.mt19937_clone(observed[17:])
    assert [clone.getrandbits(32) for _ in range(16)] == [
        original.getrandbits(32) for _ in range(16)
    ]


def test_mt19937_clone_rejects_short_or_wrong_outputs():
    with pytest.raises(ValueError):
        prng.mt19937_clone([0] * 623)
    with pytest.raises(AttackNotApplicable):
        prng.mt19937_clone(list(range(1248)))
