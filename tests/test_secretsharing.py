import pytest

from fermentanyl import secretsharing as ss
from fermentanyl.errors import AttackNotApplicable


def test_shamir_split_and_combine():
    shares = ss.shamir_split(42, 2, 4, prime=257, coefficients=[7])
    assert shares == [(1, 49), (2, 56), (3, 63), (4, 70)]
    assert ss.shamir_combine(shares[:2], 257) == 42
    assert ss.shamir_combine(shares[1:3], 257) == 42
    assert ss.shamir_combine(shares, 257) == 42


def test_shamir_threshold_three_of_five():
    shares = ss.shamir_split(31337, 3, 5, prime=65537, coefficients=[11, 29])
    assert ss.shamir_combine(shares[:3], 65537) == 31337
    assert ss.shamir_combine(shares[2:], 65537) == 31337
    with pytest.raises(AttackNotApplicable, match="at least 3"):
        ss.shamir_combine(shares[:2], 65537, threshold=3)


def test_shamir_default_prime_and_errors():
    shares = ss.shamir_split(123456789, 3, 5)
    prime = 123456791  # next prime after the secret and share count
    assert ss.shamir_combine(shares[:3], prime) == 123456789

    with pytest.raises(ValueError, match="threshold"):
        ss.shamir_split(42, 0, 3)
    with pytest.raises(ValueError, match="shares"):
        ss.shamir_split(42, 4, 3)
    with pytest.raises(ValueError, match="prime"):
        ss.shamir_split(42, 2, 3, prime=91)
    with pytest.raises(ValueError, match="smaller"):
        ss.shamir_split(42, 2, 3, prime=41)
    with pytest.raises(ValueError, match="coefficients"):
        ss.shamir_split(42, 3, 5, prime=257, coefficients=[1])

    shares = ss.shamir_split(42, 2, 3, prime=257, coefficients=[7])
    with pytest.raises(ValueError, match="duplicate"):
        ss.shamir_combine([shares[0], shares[0]], 257)
    with pytest.raises(ValueError, match="non-zero"):
        ss.shamir_combine([(0, 42)], 257)
    with pytest.raises(ValueError, match="prime"):
        ss.shamir_combine([(1, 42)], 91)
    with pytest.raises(ValueError, match="at least one"):
        ss.shamir_combine([], 257)


def test_xor_secret_sharing():
    parts = ss.xor_split(b"flag{xor_secret_sharing}", 4)
    assert len(parts) == 4
    assert all(len(part) == len(b"flag{xor_secret_sharing}") for part in parts)
    assert ss.xor_combine(parts) == b"flag{xor_secret_sharing}"
    assert ss.xor_combine(parts[1:]) != b"flag{xor_secret_sharing}"

    text_parts = ss.xor_split("grapes", 2)
    assert ss.xor_combine(text_parts) == b"grapes"

    with pytest.raises(ValueError, match="two"):
        ss.xor_split(b"x", 1)
    with pytest.raises(ValueError, match="same length"):
        ss.xor_combine([b"a", b"bb"])
    with pytest.raises(ValueError, match="at least one"):
        ss.xor_combine([])
