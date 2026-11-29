import hashlib

import pytest

from fermentanyl import hashes


def test_identify_common_digests_and_crypt_formats():
    assert hashes.identify_hash("5d41402abc4b2a76b9719d911017c592")[0] == "MD5"
    assert "SHA-1" in hashes.identify_hash("a" * 40)
    assert "SHA-256" in hashes.identify_hash("b" * 64)
    assert "SHA-512" in hashes.identify_hash("c" * 128)
    assert hashes.identify_hash("$2b$12$abcdefghijklmnopqrstuv") == ["bcrypt"]
    assert hashes.identify_hash("$6$rounds=5000$salt$hash") == ["SHA-512 crypt"]
    assert hashes.identify_hash("{SSHA}abc") == ["SSHA"]
    assert hashes.identify_hash("not a digest") == []

    raw = hashlib.sha256(b"hello").digest()
    assert "SHA-256" in hashes.identify_hash(raw)


def test_hash_data_and_dictionary_attack(tmp_path):
    target = hashes.hash_data("hello", "sha256")
    assert target == hashlib.sha256(b"hello").hexdigest()
    assert hashes.crack_hash(target, ["wine", "hello"], workers=1) == b"hello"
    assert hashes.crack_hash(target, ["wine"], workers=1) is None

    wordlist = tmp_path / "words.txt"
    wordlist.write_text("wine\nhello\n", encoding="utf-8")
    assert hashes.crack_hash(target, wordlist, workers=1) == b"hello"
    assert hashes.dictionary_attack is hashes.crack_hash

    with pytest.raises(ValueError):
        hashes.crack_hash(target, ["hello"], algorithm="not-a-hash")


def test_crack_hash_dictionary_multiprocessing():
    words = ["needle"] + [f"word{i}" for i in range(5000)]
    target = hashes.hash_data(b"needle")
    assert hashes.crack_hash(target, words, workers=2) == b"needle"


def test_brute_force_hash_and_aliases():
    target = hashes.hash_data(b"wine")
    assert (
        hashes.brute_force_hash(target, "abcdefghijklmnopqrstuvwxyz", 4, workers=1)
        == b"wine"
    )
    assert hashes.brute_force_hash(target, "abc", 3, workers=1) is None
    assert hashes.brute_force_attack is hashes.brute_force_hash

    with pytest.raises(ValueError):
        hashes.brute_force_hash(target, "", 4)
    with pytest.raises(ValueError):
        hashes.brute_force_hash(target, "aa", 4)
    with pytest.raises(ValueError):
        hashes.brute_force_hash(target, "abc", 2, min_length=3)


def test_brute_force_hash_multiprocessing():
    target = hashes.hash_data(b"aaa")
    assert hashes.brute_force_hash(target, "abc", 8, workers=2) == b"aaa"


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256", "sha512"])
def test_length_extension_matches_real_hash(algorithm):
    secret = b"pepper"
    message = b"user=guest"
    append = b"&admin=1"
    old_digest = getattr(hashlib, algorithm)(secret + message).hexdigest()

    forged, new_digest = hashes.length_extension(
        message, old_digest, append, len(secret), algorithm=algorithm
    )
    assert getattr(hashlib, algorithm)(secret + forged).hexdigest() == new_digest
    assert forged.startswith(message)
    assert forged.endswith(append)


def test_length_extension_wrappers_and_raw_digest():
    secret = b"k"
    message = b"m"
    old = hashlib.sha256(secret + message).digest()
    forged, new_digest = hashes.sha256_length_extension(message, old, b"x", len(secret))
    assert hashlib.sha256(secret + forged).hexdigest() == new_digest

    old_md5 = hashlib.md5(secret + message).hexdigest()
    forged_md5, new_md5 = hashes.md5_length_extension(
        message, old_md5, b"x", len(secret)
    )
    assert hashlib.md5(secret + forged_md5).hexdigest() == new_md5

    old_sha1 = hashlib.sha1(secret + message).hexdigest()
    forged_sha1, new_sha1 = hashes.sha1_length_extension(
        message, old_sha1, b"x", len(secret)
    )
    assert hashlib.sha1(secret + forged_sha1).hexdigest() == new_sha1

    old_sha512 = hashlib.sha512(secret + message).hexdigest()
    forged_sha512, new_sha512 = hashes.sha512_length_extension(
        message, old_sha512, b"x", len(secret)
    )
    assert hashlib.sha512(secret + forged_sha512).hexdigest() == new_sha512


def test_length_extension_rejects_bad_inputs():
    with pytest.raises(ValueError, match="supports"):
        hashes.length_extension(b"m", b"0" * 32, b"x", 1, algorithm="sha384")
    with pytest.raises(ValueError, match="16 bytes"):
        hashes.length_extension(b"m", "00" * 8, b"x", 1, algorithm="md5")
    with pytest.raises(ValueError, match="non-negative"):
        hashes.length_extension(b"m", b"0" * 32, b"x", -1)


def test_crc32_and_forging():
    import zlib

    assert hashes.crc32(b"123456789") == zlib.crc32(b"123456789") == 0xCBF43926
    assert hashes.crc32(b"") == 0
    assert hashes.crc32(b"tail", initial=hashes.crc32(b"head")) == zlib.crc32(
        b"tail", zlib.crc32(b"head")
    )

    message = b"user=guest"
    target = 0x12345678
    suffix = hashes.crc32_forge(message, target)
    assert len(suffix) == 4
    assert hashes.crc32(message + suffix) == target
    with pytest.raises(ValueError):
        hashes.crc32_forge(message, target, original_crc=0)
