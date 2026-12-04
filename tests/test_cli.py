import io
import json
import unicodedata
from pathlib import Path

import pytest

import fermentanyl.cli as cli
from fermentanyl.cli import main, run_attacks
from fermentanyl.errors import AttackTimeout
from fermentanyl.results import Budget


def test_solve_command_reads_a_file(tmp_path, capsys):
    target = tmp_path / "challenge.txt"
    target.write_text("ZmxhZ3tmZXJtZW50YW55bH0=")
    assert main(["solve", str(target)]) == 0
    output = capsys.readouterr().out
    assert "kind: encoding" in output
    assert "flag{fermentanyl}" in output


def test_solve_json_and_explain(tmp_path, capsys):
    target = tmp_path / "challenge.txt"
    target.write_text("5d41402abc4b2a76b9719d911017c592")
    assert main(["solve", str(target), "--json", "--explain"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "hash"
    assert payload["details"]["candidates"][0] == "MD5"
    assert payload["classification"]["kind"] == "hash"
    assert payload["detection_order"]


def test_solve_labelled_rsa_values(tmp_path, capsys):
    target = tmp_path / "challenge.txt"
    target.write_text("n = 3233\ne = 17\nc = 2790")
    assert main(["solve", str(target), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "rsa_parameters"
    assert payload["value"] == {"n": 3233, "e": 17, "c": 2790}


def test_solve_raw_exit_status(tmp_path, capsys):
    target = tmp_path / "challenge.bin"
    target.write_bytes(b"\x00\x01\xff")
    assert main(["solve", str(target)]) == 1
    assert "kind: raw" in capsys.readouterr().out


def test_solve_reads_standard_input_when_path_is_omitted(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.stdin",
        io.TextIOWrapper(io.BytesIO(b"ZmxhZ3tmZXJtZW50YW55bH0="), encoding="utf-8"),
    )
    assert main(["solve"]) == 0
    output = capsys.readouterr().out
    assert "kind: encoding" in output
    assert "flag{fermentanyl}" in output


def test_decode_command_lists_layers_and_candidates(tmp_path, capsys):
    target = tmp_path / "challenge.txt"
    target.write_text("ZmxhZ3t4fQ==")

    assert main(["decode", str(target)]) == 0
    output = capsys.readouterr().out
    assert "flag{x}" in output
    assert "steps: base64" in output

    assert main(["decode", str(target), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["steps"] == ["base64"]
    assert payload["text"] == "flag{x}"

    assert main(["decode", str(target), "--all", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["candidates"][0]["kind"] == "base64"
    assert payload["candidates"][0]["text"] == "flag{x}"

    assert main(["decode", str(target), "--raw"]) == 0
    assert capsys.readouterr().out == "flag{x}"

    assert main(["decode", str(target), "--all", "--raw"]) == 2
    assert "cannot be combined" in capsys.readouterr().err


def test_flag_command_first_all_and_custom_patterns(tmp_path, capsys):
    target = tmp_path / "notes.txt"
    target.write_text("noise flag{one} CTF{two}")

    assert main(["flag", str(target)]) == 0
    assert capsys.readouterr().out.strip() == "flag{one}"

    assert main(["flag", str(target), "--all"]) == 0
    assert capsys.readouterr().out.split() == ["flag{one}", "CTF{two}"]

    assert main(["flag", str(target), "--all", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"flags": ["flag{one}", "CTF{two}"], "count": 2}

    target.write_text("HTB{wine} and KEY=abc123")
    assert main(["flag", str(target), "--prefix", "HTB", "--no-defaults"]) == 0
    assert capsys.readouterr().out.strip() == "HTB{wine}"

    assert (
        main(
            [
                "flag",
                str(target),
                "--pattern",
                r"KEY=\w+",
                "--no-defaults",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out.strip() == "KEY=abc123"

    assert main(["flag", str(target), "--no-defaults"]) == 2
    assert "no flag patterns" in capsys.readouterr().err


def test_rsa_file_extracts_values(tmp_path, capsys):
    target = tmp_path / "challenge.txt"
    target.write_text("n = 1022117\ne = 17\nc = 2790")
    assert main(["rsa", "--file", str(target)]) == 0
    output = capsys.readouterr().out
    assert "fermat_factor" in output
    assert "(1009, 1013)" in output


def test_rsa_registry_maps_challenge_fields_to_parameters():
    message = 424242
    modulus = 1009 * 1013 * 1019
    result = run_attacks({"n": modulus, "e": 3, "c": message**3})
    small_e = next(item for item in result.tried if item.attack == "small_e_root")
    assert small_e.succeeded
    assert small_e.value == message

    moduli = [3233, 3299, 3467]
    ciphertexts = [pow(42, 3, value) for value in moduli]
    hastad = run_attacks({"n": moduli, "e": 3, "c": ciphertexts})
    attempt = next(item for item in hastad.tried if item.attack == "hastad_broadcast")
    assert attempt.succeeded
    assert attempt.value == 42


def test_rsa_fermat_and_json(capsys):
    modulus = 1009 * 1013
    assert main(["rsa", "--n", str(modulus)]) == 0
    output = capsys.readouterr().out
    assert "fermat_factor" in output
    assert "(1009, 1013)" in output

    assert main(["rsa", "--n", str(modulus), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["attack"] == "fermat_factor"
    assert payload["value"] == [1009, 1013]
    assert payload["confidence"] == 1.0


def test_rsa_explain_and_parallel(capsys):
    modulus = 1009 * 1013
    assert main(["rsa", "--n", str(modulus), "--jobs", "2", "--explain"]) == 0
    output = capsys.readouterr().out
    assert "attacks matching the supplied inputs" in output
    assert "fermat_factor" in output


def test_rsa_json_explain_includes_catalogue(capsys):
    modulus = 1009 * 1013
    assert main(["rsa", "--n", str(modulus), "--json", "--explain"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["catalogue"][0]["name"] == "fermat_factor"


def test_cli_usage_errors(capsys):
    assert main(["rsa"]) == 2
    assert "provide at least one" in capsys.readouterr().err

    assert main(["rsa", "--n", "15", "--jobs", "0"]) == 2
    assert "workers must be at least 1" in capsys.readouterr().err


def test_run_attacks_verifies_and_skips_unknown_inputs():
    result = run_attacks({"n": 1009 * 1013})
    assert result.succeeded
    assert result.attack == "fermat_factor"
    assert result.confidence == 1.0

    empty = run_attacks({"unknown": 1})
    assert not empty.succeeded
    assert empty.failure == "no attacks were tried"


def test_run_attacks_parallel_sweep():
    modulus = 1009 * 1013
    result = run_attacks(
        {"n": modulus, "e": 17, "c": 2790},
        workers=2,
    )
    assert result.succeeded
    assert result.attack == "fermat_factor"
    assert result.value == (1009, 1013)


def test_run_attacks_honours_budgets(monkeypatch):
    # Start the budget in the past: a one-nanosecond total is shorter than the
    # monotonic clock resolution on some runners (notably Windows), so relying
    # on wall-clock drift makes the outcome platform-dependent.
    budget = Budget(total=1e-9)
    budget._started -= 1
    expired = run_attacks({"n": 1009 * 1013}, budget=budget)
    assert not expired.succeeded
    assert "time budget exhausted" in expired.failure

    # A real per-attack deadline is enforced in a worker process, and asserting
    # it end to end races the scheduler: `future.result(timeout=t)` returns the
    # value when the task already finished, so a fast attack can win on a loaded
    # runner. The process-level enforcement is covered by test_backends; here we
    # only check that the CLI reports a deadline as a failed attempt.
    def expire(*args, **kwargs):
        raise AttackTimeout("fake deadline")

    monkeypatch.setattr("fermentanyl.cli.run_with_timeout", expire)
    timed = run_attacks({"n": 1009 * 1013}, budget=Budget(per_attack=60))
    assert not timed.succeeded
    assert "timed out" in timed.failure


def test_prng_cli_java_and_seed_search(capsys):
    from fermentanyl import prng

    outputs = prng.java_random_values(1234 ^ 0x5DEECE66D, 3)
    assert main(["prng", "java", *map(str, outputs), "--next", "2", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["seed"] == 1234
    assert len(payload["next"]) == 2

    assert (
        main(
            [
                "prng",
                "java",
                *map(str, outputs[:2]),
                "--search-seed",
                "--max-seed",
                "2000",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["seed"] == 1234


def test_prng_cli_lcg_and_bad_generator(capsys):
    assert main(["prng", "lcg", "7", "10", "25", "4", "27", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["next"] == 14

    assert main(["prng", "lcg", "--search-seed", "1", "2"]) == 2
    assert "does not support" in capsys.readouterr().err


def test_crack_cli_mask_wordlist_and_rules(tmp_path, capsys):
    import hashlib

    digest = hashlib.sha256(b"7").hexdigest()
    assert main(["crack", digest, "--mask", "?d", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["found"] == "7"
    assert main(["crack", digest, "--mask", "?l"]) == 1

    wordlist = tmp_path / "words.txt"
    wordlist.write_text("nope\n7\nabc\n", encoding="utf-8")
    assert main(["crack", digest, "--wordlist", str(wordlist)]) == 0
    assert "7" in capsys.readouterr().out

    target = hashlib.sha256(b"ABC1").hexdigest()
    assert (
        main(
            [
                "crack",
                target,
                "--wordlist",
                str(wordlist),
                "--rules",
                "u$1",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["found"] == "ABC1"


def test_crack_cli_requires_a_strategy(capsys):
    assert main(["crack", "deadbeef"]) == 2
    assert "provide --mask" in capsys.readouterr().err


def test_jwt_cli_crack_and_forge_none(tmp_path, capsys):
    import base64
    import hashlib as _hashlib
    import hmac

    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(b'{"a":1}').rstrip(b"=").decode()
    signature = hmac.new(
        b"secret", f"{header}.{payload}".encode(), _hashlib.sha256
    ).digest()
    token = (
        f"{header}.{payload}."
        f"{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"
    )
    wordlist = tmp_path / "secrets.txt"
    wordlist.write_text("nope\nsecret\n", encoding="utf-8")

    assert main(["jwt", token, "--wordlist", str(wordlist)]) == 0
    assert "secret" in capsys.readouterr().out

    assert main(["jwt", token, "--forge-none", "--json"]) == 0
    forged = json.loads(capsys.readouterr().out)["result"]
    assert forged.endswith(".")


def test_help_overview_and_no_command(capsys):
    assert main(["help"]) == 0
    output = capsys.readouterr().out
    assert "🍇 fermentanyl" in output
    assert "ferm help flags" in output
    assert "solve (s)" in output
    assert "decode (dec, d)" in output
    assert "flag (fl)" in output

    assert main([]) == 0
    assert "ferm help flags" in capsys.readouterr().out


def test_help_for_a_command(capsys):
    assert main(["help", "rsa"]) == 0
    output = capsys.readouterr().out
    assert "🍇 ferm rsa" in output
    assert "--verbose" in output
    assert "(--v)" in output
    assert "ferm rsa --n 3233 --e 17 --c 2790" in output


def test_help_flags_lists_short_forms(capsys):
    assert main(["help", "flags"]) == 0
    output = capsys.readouterr().out
    assert "flag reference" in output
    assert "--verbose" in output
    assert "(--v)" in output
    assert "--json" in output
    assert "(--js)" in output
    assert "unambiguous" in output


def test_help_topics_and_json(capsys):
    assert main(["help", "attacks"]) == 0
    assert "fermat_factor" in capsys.readouterr().out

    assert main(["help", "examples"]) == 0
    assert "Recipes" in capsys.readouterr().out

    assert main(["help", "flags", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["abbreviation"]
    rsa = next(
        section for section in payload["sections"] if section["command"] == "rsa"
    )
    verbose = next(
        option for option in rsa["options"] if "--verbose" in option["flags"]
    )
    assert verbose["prefix"] == "--v"

    assert main(["help", "rsa", "--json"]) == 0
    command = json.loads(capsys.readouterr().out)
    assert command["command"] == "rsa"
    assert any(option["display"] == "-n, --n N" for option in command["options"])


def test_help_unknown_topic_suggests(capsys):
    assert main(["help", "flgas"]) == 2
    error = capsys.readouterr().err
    assert "unknown help topic" in error
    assert "flags" in error


def test_help_aliases_and_builtin_help(capsys):
    assert main(["h", "flags"]) == 0
    assert "flag reference" in capsys.readouterr().out

    assert main(["rsa", "--help"]) == 0
    output = capsys.readouterr().out
    assert "🍇 ferm rsa" in output
    assert "Examples" in output


def test_long_flags_accept_unambiguous_prefixes(capsys):
    modulus = 1009 * 1013
    assert main(["rsa", "--n", str(modulus), "--v"]) == 0
    assert "fermat_factor" in capsys.readouterr().out

    assert main(["rsa", "--n", str(modulus), "--verb"]) == 0
    assert "fermat_factor" in capsys.readouterr().out

    assert main(["rsa", "--n", str(modulus), "--js"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["attack"] == "fermat_factor"

    assert main(["rsa", "--n", str(modulus), "--j"]) == 2
    assert "ambiguous option" in capsys.readouterr().err


def test_short_flag_aliases(capsys):
    modulus = 1009 * 1013
    assert main(["r", "--n", str(modulus), "-v"]) == 0
    assert "fermat_factor" in capsys.readouterr().out

    assert main(["r", "--n", str(modulus), "-j"]) == 0
    assert json.loads(capsys.readouterr().out)["attack"] == "fermat_factor"


def test_cli_uses_only_grape_emoji():
    source = Path(cli.__file__).read_text(encoding="utf-8")
    emojis = {char for char in source if unicodedata.category(char) == "So"}
    assert emojis == {"🍇"}


def test_call_command_and_aliases(capsys):
    assert main(["call", "numtheory.modinv", "--a", "17", "--m", "3120"]) == 0
    assert "2753" in capsys.readouterr().out

    assert main(["call", "classical.caesar_decrypt", "KHOOR", "3"]) == 0
    assert "HELLO" in capsys.readouterr().out

    assert main(["x", "numtheory.modinv", "17", "3120"]) == 0
    assert "2753" in capsys.readouterr().out

    assert main(["invoke", "classical.caesar_encrypt", "HELLO", "3"]) == 0
    assert "KHOOR" in capsys.readouterr().out


def test_call_json_raw_and_output(tmp_path, capsys):
    assert main(["call", "numtheory.modinv", "--a", "17", "--m", "3120", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["function"] == "numtheory.modinv"
    assert payload["result"] == 2753

    assert main(["call", "utils.to_bytes", "--data", "hi", "--raw"]) == 0
    assert capsys.readouterr().out == "hi"

    target = tmp_path / "result.txt"
    assert (
        main(["call", "classical.caesar_encrypt", "HELLO", "3", "-o", str(target)]) == 0
    )
    assert target.read_text() == "KHOOR\n"

    assert (
        main(
            [
                "call",
                "numtheory.modinv",
                "--a",
                "17",
                "--m",
                "3120",
                "--json",
                "-o",
                str(target),
            ]
        )
        == 0
    )
    assert json.loads(target.read_text())["result"] == 2753


def test_call_function_help(capsys):
    assert main(["call", "aes.cbc_encrypt", "--help"]) == 0
    output = capsys.readouterr().out
    assert "🍇 aes.cbc_encrypt" in output
    assert "--plaintext VALUE" in output
    assert "--pad / --no-pad" in output
    assert "hex:0011ff" in output


def test_call_args_json_and_dataclasses(capsys):
    payload = {
        "P": {"x": 3, "y": 6, "curve": {"p": 97, "a": 2, "b": 3}},
        "Q": {"x": 80, "y": 87, "curve": {"p": 97, "a": 2, "b": 3}},
        "order": 5,
    }
    assert main(["call", "ecc.ec_dlog_bsgs", "--args-json", json.dumps(payload)]) == 0
    assert "3" in capsys.readouterr().out


def test_call_errors(capsys):
    assert main(["call"]) == 2
    assert "ferm call <module.function>" in capsys.readouterr().out

    assert main(["call", "rsa.nope"]) == 2
    assert "unknown function" in capsys.readouterr().err

    assert main(["call", "numtheory.modinv", "--a", "17"]) == 2
    assert "missing required parameter" in capsys.readouterr().err

    assert main(["call", "numtheory.modinv", "--nope", "1"]) == 2
    assert "unknown parameter" in capsys.readouterr().err

    assert main(["call", "aes.cbc_padding_oracle"]) == 2
    assert "callable" in capsys.readouterr().err


def test_functions_command(capsys):
    assert main(["functions", "rsa"]) == 0
    output = capsys.readouterr().out
    assert "rsa.fermat_factor" in output
    assert "fermat_factor" in output

    assert main(["functions", "fermat"]) == 0
    assert "rsa.fermat_factor" in capsys.readouterr().out

    assert main(["functions", "--module", "ecc", "--signatures"]) == 0
    output = capsys.readouterr().out
    assert "ec_dlog_bsgs" in output
    assert "Point" in output

    assert main(["f", "--callbacks"]) == 0
    assert "bleichenbacher_attack" in capsys.readouterr().out


def test_functions_json_and_aliases(capsys):
    assert main(["functions", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    names = {item["name"] for item in payload["functions"]}
    assert "numtheory.modinv" in names
    assert all("parameters" in item for item in payload["functions"])

    assert main(["fn", "numtheory"]) == 0
    assert "numtheory.modinv" in capsys.readouterr().out

    assert main(["api", "--module", "numtheory", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert all(item["module"] == "numtheory" for item in payload["functions"])


def test_help_lists_call_and_functions(capsys):
    assert main(["help"]) == 0
    output = capsys.readouterr().out
    assert "call (x, invoke)" in output
    assert "functions (fn, f, api)" in output

    assert main(["help", "functions"]) == 0
    assert "ferm functions" in capsys.readouterr().out

    assert main(["help", "flags"]) == 0
    output = capsys.readouterr().out
    assert "ferm call" in output
    assert "ferm functions" in output


def test_help_parser_errors_are_grape_branded(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.build_parser().parse_args(["rsa", "--n", "15", "--verboze"])
    assert exc.value.code == 2
    error = capsys.readouterr().err
    assert "🍇" in error
    assert "--verbose" in error


def test_extract_command_text_json_and_raw(tmp_path, capsys):
    target = tmp_path / "challenge.txt"
    target.write_text("n = 3233\ne = 17\nc = 2790")
    assert main(["extract", str(target)]) == 0
    output = capsys.readouterr().out
    assert "kind: values" in output
    assert "3233" in output

    assert main(["extract", str(target), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "values"
    assert payload["value"] == {"n": 3233, "e": 17, "c": 2790}

    binary = tmp_path / "raw.bin"
    binary.write_bytes(b"\x00\xff")
    assert main(["extract", str(binary)]) == 1
    assert "kind: raw" in capsys.readouterr().out


def test_extract_json_serialises_key_dataclasses():
    import fermentanyl.rsa as rsa

    payload = cli._jsonable(rsa.RSAPublicKey(n=3233, e=17))
    assert payload == {"n": 3233, "e": 17}


def test_doctor_command_and_json(capsys):
    assert main(["doctor"]) == 0
    output = capsys.readouterr().out
    assert "fermentanyl" in output
    assert "pycryptodome" in output
    assert "Corpus" in output

    assert main(["doctor", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == cli.__version__
    assert payload["ok"] is True
    assert any(item["name"] == "sympy" for item in payload["dependencies"])


def test_completion_scripts_and_output(tmp_path, monkeypatch, capsys):
    assert main(["completion", "bash"]) == 0
    bash = capsys.readouterr().out
    assert "_ferm_completion" in bash
    assert "-F _ferm_completion ferm" in bash
    assert "rsa" in bash

    assert main(["completion", "zsh"]) == 0
    zsh = capsys.readouterr().out
    assert "#compdef ferm" in zsh
    assert "_ferm" in zsh

    assert main(["completion", "fish"]) == 0
    fish = capsys.readouterr().out
    assert "complete -c ferm" in fish
    assert "__fish_use_subcommand" in fish

    monkeypatch.setenv("SHELL", "/usr/bin/zsh")
    assert main(["completion"]) == 0
    assert capsys.readouterr().out.startswith("#compdef ferm")

    target = tmp_path / "completion.fish"
    assert main(["completion", "fish", "--output", str(target)]) == 0
    assert "complete -c ferm" in target.read_text()
    assert capsys.readouterr().out == ""

    assert main(["completion", "powershell"]) == 2
