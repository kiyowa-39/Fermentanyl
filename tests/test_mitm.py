import pytest

from fermentanyl import mitm


def test_meet_in_the_middle_xor():
    target = b"\x01\x02\x03"
    left = [b"\x00\x00\x00", b"\x10\x20\x30"]
    right = [b"\x01\x02\x03", b"\x11\x22\x33"]
    result = mitm.meet_in_the_middle_xor(target, left, right)
    assert result is not None
    first, second = result
    assert bytes(a ^ b for a, b in zip(first, second, strict=True)) == target

    assert mitm.meet_in_the_middle_xor(b"\xff", [b"\x00"], [b"\x00"]) is None
    with pytest.raises(ValueError, match="left"):
        mitm.meet_in_the_middle_xor(b"\x00", [], [b"\x00"])
    with pytest.raises(ValueError, match="right"):
        mitm.meet_in_the_middle_xor(b"\x00", [b"\x00"], [])
    with pytest.raises(ValueError, match="length"):
        mitm.meet_in_the_middle_xor(b"\x00", [b""], [b"\x00"])
    with pytest.raises(ValueError, match="length"):
        mitm.meet_in_the_middle_xor(b"\x00", [b"\x00"], [b""])


def test_subset_sum_mitm():
    assert mitm.subset_sum_mitm([3, 34, 4, 12, 5, 2], 9) == [2, 4]
    assert mitm.subset_sum_mitm([1, 2, 3], 6) == [0, 1, 2]
    assert mitm.subset_sum_mitm([1, 2, 3], 7) is None
    assert mitm.subset_sum_mitm([], 0) == []
    assert mitm.subset_sum_mitm([], 1) is None

    result = mitm.subset_sum_mitm([-2, 5, 7, 11], 16)
    assert result is not None
    assert sum([-2, 5, 7, 11][index] for index in result) == 16

    with pytest.raises(ValueError, match="more than"):
        mitm.subset_sum_mitm(list(range(30)), 0, max_subsets=100)
    with pytest.raises(ValueError, match="positive"):
        mitm.subset_sum_mitm([1], 1, max_subsets=0)
