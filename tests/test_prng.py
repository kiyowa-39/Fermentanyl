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


def test_mt19937_clone_partial_from_31_bit_outputs():
    original = random.Random(2026)
    observed = [original.getrandbits(31) for _ in range(1248)]
    clone = prng.mt19937_clone_partial(observed, bits=31)
    assert [clone.getrandbits(31) for _ in range(16)] == [
        original.getrandbits(31) for _ in range(16)
    ]


def test_php_mt_rand_clone_matches_the_31_bit_stream():
    original = random.Random(7)
    observed = [original.getrandbits(31) for _ in range(1248)]
    clone = prng.php_mt_rand_clone(observed)
    assert clone.getrandbits(31) == original.getrandbits(31)


def test_partial_clone_rejects_bad_arguments():
    with pytest.raises(ValueError, match="bits"):
        prng.mt19937_clone_partial([0] * 1248, bits=0)
    with pytest.raises(ValueError, match="1248"):
        prng.mt19937_clone_partial([0] * 1247)


def test_java_random_roundtrip_and_seed():
    seed = 1234
    state = seed ^ 0x5DEECE66D
    values = prng.java_random_values(state, 3)
    recovered = prng.java_random_recover(values)
    assert recovered == state
    assert prng.java_random_seed(recovered) == seed
    assert prng.java_random_values(recovered, 3) == values


def test_java_random_recover_rejects_short_or_wrong_inputs():
    with pytest.raises(ValueError, match="two"):
        prng.java_random_recover([1])
    with pytest.raises(AttackNotApplicable):
        prng.java_random_recover([1, 2])


def test_glibc_rand_known_vector_and_state():
    pytest.importorskip("z3")
    values = prng.glibc_rand_values(1, 5)
    assert values[:3] == [1804289383, 846930886, 1681692777]
    state = prng.glibc_rand_recover(prng.glibc_rand_values(12345, 110))
    assert state
    assert prng.glibc_rand_next(state, 5) == prng.glibc_rand_values(12345, 115)[110:]


def test_xorshift128plus_known_vector():
    state = (0x123456789ABCDEF0, 0xFEDCBA9876543210)
    assert prng.xorshift128plus_next(state, 3) == [
        14952619425359064499,
        3668201511080300883,
        15489727136528244075,
    ]


def test_xorshift128plus_recovery_needs_z3():
    pytest.importorskip("z3")
    state = (0x123456789ABCDEF0, 0xFEDCBA9876543210)
    values = prng.xorshift128plus_next(state, 3)
    recovered = prng.xorshift128plus_recover(values)
    assert recovered == state
    assert prng.xorshift128plus_next(recovered, 3) == values


def test_seed_search_java_python_and_glibc():
    java_outputs = prng.java_random_values(1234 ^ 0x5DEECE66D, 2)
    assert prng.seed_search("java", java_outputs, max_seed=2000) == 1234

    rng = random.Random(42)
    python_outputs = [rng.getrandbits(32) for _ in range(3)]
    assert prng.seed_search("python", python_outputs, max_seed=100) == 42

    glibc_outputs = prng.glibc_rand_values(37, 2)
    assert prng.seed_search("glibc_rand", glibc_outputs, max_seed=100) == 37


def test_seed_search_checkpoint_resumes(tmp_path):
    outputs = prng.java_random_values(1234 ^ 0x5DEECE66D, 2)
    checkpoint = tmp_path / "seed.json"
    assert (
        prng.seed_search(
            "java",
            outputs,
            max_seed=1000,
            chunk_size=200,
            checkpoint_path=checkpoint,
        )
        is None
    )
    assert (
        prng.seed_search(
            "java",
            outputs,
            max_seed=2000,
            chunk_size=200,
            checkpoint_path=checkpoint,
        )
        == 1234
    )
    assert '"found": 1234' in checkpoint.read_text()


def test_seed_search_rejects_bad_inputs():
    with pytest.raises(ValueError, match="unknown generator"):
        prng.seed_search("nope", [1], max_seed=10)
    with pytest.raises(ValueError, match="observed"):
        prng.seed_search("java", [], max_seed=10)
    with pytest.raises(ValueError, match="max_seed"):
        prng.seed_search("java", [1], max_seed=0)


def test_z3_backed_helpers_skip_without_z3(monkeypatch):
    import fermentanyl.errors as errors

    def missing(name):
        raise errors.MissingDependencyError(f"{name} is not installed")

    monkeypatch.setattr(prng, "_load_backend", missing)
    with pytest.raises(errors.MissingDependencyError):
        prng.glibc_rand_recover([0] * 100)
    with pytest.raises(errors.MissingDependencyError):
        prng.xorshift128plus_recover([1, 2, 3])


def test_z3_glibc_and_xorshift_known_vectors():
    pytest.importorskip("z3")
    state = prng.glibc_rand_recover(prng.glibc_rand_values(2026, 110))
    assert prng.glibc_rand_next(state, 3) == prng.glibc_rand_values(2026, 113)[110:]

    original = (0x0123456789ABCDEF, 0xFEDCBA9876543210)
    values = prng.xorshift128plus_next(original, 4)
    assert prng.xorshift128plus_recover(values) == original
