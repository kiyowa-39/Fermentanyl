"""Tests for masks, rules, external cracker wrappers and JWT attacks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest

from fermentanyl import bruteforce
from fermentanyl.errors import AttackNotApplicable, MissingDependencyError


def _token(
    secret: bytes, header: dict | None = None, payload: dict | None = None
) -> str:
    header = header or {"alg": "HS256"}
    payload = payload or {"a": 1}
    encoded_header = bruteforce._b64url_encode(
        json.dumps(header, separators=(",", ":")).encode()
    )
    encoded_payload = bruteforce._b64url_encode(
        json.dumps(payload, separators=(",", ":")).encode()
    )
    signing_input = f"{encoded_header}.{encoded_payload}".encode()
    signature = hmac.new(secret, signing_input, "sha256").digest()
    return f"{encoded_header}.{encoded_payload}.{bruteforce._b64url_encode(signature)}"


def test_mask_parsing_and_keyspace():
    assert bruteforce.parse_mask("?dA") == [b"0123456789", b"A"]
    assert bruteforce.parse_mask("??") == [b"?"]
    assert bruteforce.mask_keyspace("?d?d") == 100
    assert bruteforce.mask_keyspace("?1", {"1": "ab"}) == 2
    assert next(iter(bruteforce.iter_mask("?d"))) == b"0"
    with pytest.raises(ValueError, match="placeholder"):
        bruteforce.parse_mask("?z")
    with pytest.raises(ValueError, match="dangling"):
        bruteforce.parse_mask("?")
    with pytest.raises(ValueError, match="empty"):
        bruteforce.parse_mask("")


def test_mask_attack_finds_and_misses():
    target = hashlib.sha256(b"7").hexdigest()
    assert bruteforce.mask_attack(target, "?d", workers=1) == b"7"
    assert bruteforce.mask_attack(target, "?l", workers=1) is None
    with pytest.raises(ValueError, match="algorithm"):
        bruteforce.mask_attack(target, "?d", algorithm="not-a-hash")


def test_mask_attack_checkpoint_records_the_found_value(tmp_path):
    target = hashlib.sha256(b"999").hexdigest()
    checkpoint = tmp_path / "mask.json"
    assert (
        bruteforce.mask_attack(
            target, "?d?d?d", workers=1, chunk_size=100, checkpoint_path=checkpoint
        )
        == b"999"
    )
    payload = json.loads(checkpoint.read_text())
    assert payload["found"] == b"999".hex()


def test_rule_subset_and_rule_attack():
    assert bruteforce.apply_rule(b"abc", "u$1") == b"ABC1"
    assert bruteforce.apply_rule(b"AbC", "l") == b"abc"
    assert bruteforce.apply_rule(b"abc", "r") == b"cba"
    assert bruteforce.apply_rule(b"ab", "d") == b"abab"
    assert bruteforce.apply_rule(b"ab", "q") == b"aabb"
    assert bruteforce.apply_rule(b"abc", "sbc") == b"acc"
    assert bruteforce.apply_rules(b"ab", ["u", "r"]) == [b"AB", b"ba"]

    target = hashlib.sha256(b"ABC1").hexdigest()
    assert bruteforce.rule_attack(target, [b"abc"], ["u$1"], workers=1) == b"ABC1"
    with pytest.raises(ValueError, match="unsupported"):
        bruteforce.apply_rule(b"x", "Z")
    with pytest.raises(ValueError, match="two characters"):
        bruteforce.apply_rule(b"x", "s")


def test_external_mode_mappings():
    assert bruteforce.hashcat_mode("MD5") == 0
    assert bruteforce.hashcat_mode("sha256") == 1400
    assert bruteforce.john_format("sha1") == "raw-sha1"
    with pytest.raises(ValueError, match="hashcat mode"):
        bruteforce.hashcat_mode("nope")
    with pytest.raises(ValueError, match="John format"):
        bruteforce.john_format("nope")


def test_hashcat_wrapper_builds_an_argv_and_parses_the_outfile(monkeypatch):
    def fake_run(command, timeout):
        outfile = command[command.index("-o") + 1]
        with open(outfile, "w", encoding="utf-8") as handle:
            handle.write("deadbeef:secret\n")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(bruteforce, "find_hashcat", lambda binary=None: "hashcat")
    monkeypatch.setattr(bruteforce, "_run_command", fake_run)
    found = bruteforce.hashcat_crack("deadbeef", mask="?l?l?l?l?l?l", algorithm="md5")
    assert found == b"secret"


def test_john_wrapper_parses_show_output(monkeypatch):
    calls = []

    def fake_run(command, timeout):
        calls.append(command)
        if "--show" in command:
            return SimpleNamespace(returncode=0, stdout="deadbeef:secret\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(bruteforce, "find_john", lambda binary=None: "john")
    monkeypatch.setattr(bruteforce, "_run_command", fake_run)
    assert (
        bruteforce.john_crack("deadbeef", wordlist="words.txt", algorithm="md5")
        == b"secret"
    )
    assert any("--show" in call for call in calls)


def test_external_wrappers_report_missing_binaries(monkeypatch):
    monkeypatch.setattr(bruteforce, "find_hashcat", lambda binary=None: None)
    monkeypatch.setattr(bruteforce, "find_john", lambda binary=None: None)
    with pytest.raises(MissingDependencyError, match="hashcat"):
        bruteforce.hashcat_crack("deadbeef", mask="?d", algorithm="md5")
    with pytest.raises(MissingDependencyError, match="john"):
        bruteforce.john_crack("deadbeef", wordlist="words.txt", algorithm="md5")


def test_external_wrappers_validate_arguments():
    with pytest.raises(ValueError, match="exactly one"):
        bruteforce.hashcat_crack("deadbeef", algorithm="md5")
    with pytest.raises(ValueError, match="exactly one"):
        bruteforce.hashcat_crack(
            "deadbeef", wordlist="words.txt", mask="?d", algorithm="md5"
        )


def test_jwt_crack_wordlist_and_mask():
    token = _token(b"secret")
    assert bruteforce.jwt_crack(token, wordlist=[b"nope", b"secret"]) == b"secret"
    assert bruteforce.jwt_crack(token, wordlist=[b"nope"]) is None

    short = _token(b"1234")
    assert bruteforce.jwt_crack(short, mask="?d?d?d?d", workers=1) == b"1234"


def test_jwt_crack_rejects_non_hmac_and_malformed_tokens():
    token = _token(b"secret", header={"alg": "RS256"})
    with pytest.raises(AttackNotApplicable, match="not HMAC"):
        bruteforce.jwt_crack(token, wordlist=[b"secret"])
    with pytest.raises(ValueError, match="three"):
        bruteforce.jwt_crack("a.b", wordlist=[b"secret"])
    with pytest.raises(ValueError, match="exactly one"):
        bruteforce.jwt_crack(_token(b"secret"))


def test_jwt_none_forgery_and_algorithm_confusion():
    token = _token(b"secret")
    forged = bruteforce.jwt_forge_none(token)
    assert forged.endswith(".")
    header = json.loads(base64.urlsafe_b64decode(forged.split(".")[0] + "=="))
    assert header["alg"] == "none"

    claims = bruteforce.jwt_forge_none(token, claims={"admin": True})
    payload = claims.split(".")[1]
    assert json.loads(base64.urlsafe_b64decode(payload + "==")) == {"admin": True}

    confused = bruteforce.jwt_alg_confusion(token, b"pem-public-key")
    confused_header = json.loads(
        base64.urlsafe_b64decode(confused.split(".")[0] + "==")
    )
    assert confused_header["alg"] == "HS256"
    expected = hmac.new(
        b"pem-public-key", ".".join(confused.split(".")[:2]).encode(), "sha256"
    ).digest()
    assert bruteforce._b64url_decode(confused.split(".")[2]) == expected
