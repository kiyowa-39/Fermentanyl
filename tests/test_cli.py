import json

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
    expired = run_attacks({"n": 1009 * 1013}, budget=Budget(total=1e-9))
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
