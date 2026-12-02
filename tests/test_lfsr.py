import random

import pytest

from fermentanyl import lfsr
from fermentanyl.errors import AttackNotApplicable


def test_lfsr_step_and_sequence():
    assert lfsr.lfsr_step([1, 0, 0, 1], [0, 1]) == ([0, 0, 1, 1], 1)
    assert lfsr.lfsr_sequence([1, 0, 0, 1], [0, 1], 6) == [1, 0, 0, 1, 1, 0]
    assert lfsr.lfsr_sequence("1001", [0, 1], 6) == [1, 0, 0, 1, 1, 0]
    assert lfsr.lfsr_sequence(b"1001", [0, 1], 0) == []

    with pytest.raises(ValueError, match="empty"):
        lfsr.lfsr_step([], [0])
    with pytest.raises(ValueError, match="tap"):
        lfsr.lfsr_step([1, 0], [2])
    with pytest.raises(ValueError, match="0 or 1"):
        lfsr.lfsr_sequence([1, 2], [0], 3)
    with pytest.raises(ValueError, match="0 and 1"):
        lfsr.lfsr_sequence("10x1", [0], 3)


def test_berlekamp_massey_recovers_a_known_lfsr():
    seed = [1, 1, 0, 1, 0]
    taps = [0, 2, 4]
    observed = lfsr.lfsr_sequence(seed, taps, 80)
    connection, complexity = lfsr.berlekamp_massey(observed)
    assert 0 < complexity <= len(seed)
    assert connection[0] == 1
    assert lfsr.lfsr_predict(observed, 20) == lfsr.lfsr_sequence(seed, taps, 100)[80:]

    with pytest.raises(ValueError, match="at least one bit"):
        lfsr.berlekamp_massey([])


def test_lfsr_prediction_random_registers():
    rng = random.Random(7)
    for width in range(2, 9):
        for _ in range(10):
            seed = [rng.randrange(2) for _ in range(width)]
            taps = rng.sample(range(width), rng.randint(1, width))
            observed = lfsr.lfsr_sequence(seed, taps, 64)
            predicted = lfsr.lfsr_predict(observed, 16)
            assert predicted == lfsr.lfsr_sequence(seed, taps, 80)[64:]


def test_lfsr_prediction_strict_and_constant_sequences():
    assert lfsr.lfsr_predict("0000000000", 5) == [0] * 5
    short = lfsr.lfsr_sequence("10110", [0, 2], 6)
    with pytest.raises(AttackNotApplicable):
        lfsr.lfsr_predict(short, 4)
    assert isinstance(lfsr.lfsr_predict(short, 4, strict=False), list)

    with pytest.raises(ValueError, match="negative"):
        lfsr.lfsr_predict("1010", -1)
