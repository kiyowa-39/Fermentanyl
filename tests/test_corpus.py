"""Regression corpus loader, runner and CLI tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fermentanyl import corpus
from fermentanyl.cli import main

CORPUS_ROOT = Path(__file__).resolve().parents[1] / "corpus"


def _write_manifest(root: Path, cases: list[dict]) -> None:
    (root / "manifest.json").write_text(
        json.dumps({"version": 1, "cases": cases}), encoding="utf-8"
    )


def _make_case(
    root: Path,
    case_id: str = "demo",
    *,
    source: str = "def solve():\n    return 'flag{demo}'\n",
    expected: str = "flag{demo}",
    requires: list[str] | None = None,
    solver: str = "solve.py",
) -> Path:
    case_dir = root / "cases" / case_id
    case_dir.mkdir(parents=True)
    (case_dir / solver).write_text(source, encoding="utf-8")
    _write_manifest(
        root,
        [
            {
                "id": case_id,
                "title": "Demo case",
                "category": "test",
                "difficulty": "easy",
                "expected": expected,
                "solver": solver,
                "requires": requires or [],
            }
        ],
    )
    return case_dir


def test_default_corpus_dir_points_at_the_checkout(monkeypatch):
    monkeypatch.delenv("FERMENTANYL_CORPUS", raising=False)
    assert corpus.default_corpus_dir() == CORPUS_ROOT


def test_manifest_loads_and_flags_are_unique():
    cases = corpus.load_cases(CORPUS_ROOT)
    assert len(cases) == 31
    assert len({case.id for case in cases}) == len(cases)
    assert len({case.expected for case in cases}) == len(cases)
    assert all(case.expected.startswith("flag{") for case in cases)
    assert all(case.solver_path.is_file() for case in cases)


def test_every_bundled_case_passes():
    cases = corpus.load_cases(CORPUS_ROOT)
    result = corpus.run_corpus(root=CORPUS_ROOT)
    failures = [item.as_dict() for item in result.results if item.status == "failed"]
    assert not failures, failures
    assert result.ok
    assert result.failed == 0
    assert result.passed + result.skipped == len(result.results)
    results = {item.id: item for item in result.results}
    for case in cases:
        if not case.requires:
            assert results[case.id].passed, results[case.id]


def test_optional_cases_are_guarded_by_their_extra():
    cases = {case.id: case for case in corpus.load_cases(CORPUS_ROOT)}
    expected = {
        "rsa-roca-coppersmith": ("fpylll",),
        "rsa-boneh-durfee": ("fpylll",),
        "rsa-ecm-factor": ("flint",),
        "aes-gcm-tag-forgery": ("galois",),
        "prng-xorshift128plus": ("z3",),
    }
    for case_id, modules in expected.items():
        assert cases[case_id].requires == modules


def test_optional_case_skips_when_its_extra_is_missing(monkeypatch):
    monkeypatch.setattr(corpus, "_module_available", lambda name: False)
    case = next(
        item for item in corpus.load_cases(CORPUS_ROOT) if item.id == "rsa-boneh-durfee"
    )
    result = corpus.run_case(case)
    assert result.skipped
    assert "fpylll" in result.failure


def test_filter_cases_matches_metadata():
    cases = corpus.load_cases(CORPUS_ROOT)
    assert [case.id for case in corpus.filter_cases(cases, "fermat")] == [
        "rsa-fermat-close-primes"
    ]
    rsa = corpus.filter_cases(cases, "rsa")
    assert rsa and all(case.category == "rsa" for case in rsa)
    assert corpus.filter_cases(cases, None) == cases


def test_run_case_skips_missing_optional_dependency(tmp_path):
    _make_case(tmp_path, requires=["module_that_does_not_exist_anywhere"])
    case = corpus.load_cases(tmp_path)[0]
    result = corpus.run_case(case)
    assert result.skipped
    assert "missing optional dependency" in result.failure

    run = corpus.run_corpus(root=tmp_path)
    assert run.ok
    assert not run.strict_ok


def test_unimportable_optional_dependency_skips_the_case(tmp_path, monkeypatch):
    (tmp_path / "broken_dependency.py").write_text(
        "raise ImportError('missing transitive dependency')\n", encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    _make_case(tmp_path, requires=["broken_dependency"])
    case = corpus.load_cases(tmp_path)[0]
    assert case.missing_deps == ("broken_dependency",)
    result = corpus.run_case(case)
    assert result.skipped
    assert "broken_dependency" in result.failure


def test_run_case_reports_a_mismatch(tmp_path):
    _make_case(tmp_path, source="def solve():\n    return 'flag{wrong}'\n")
    result = corpus.run_case(corpus.load_cases(tmp_path)[0])
    assert result.status == "failed"
    assert result.value == "flag{wrong}"
    assert "expected 'flag{demo}'" in result.failure


def test_run_case_reports_a_broken_solver(tmp_path):
    _make_case(tmp_path, source="def not_solve():\n    return 'nope'\n")
    result = corpus.run_case(corpus.load_cases(tmp_path)[0])
    assert result.status == "failed"
    assert "solve()" in result.failure

    _make_case(
        tmp_path / "second",
        source="def solve():\n    raise RuntimeError('boom')\n",
    )
    result = corpus.run_case(corpus.load_cases(tmp_path / "second")[0])
    assert result.status == "failed"
    assert "RuntimeError: boom" in result.failure


def test_load_cases_rejects_bad_manifests(tmp_path):
    with pytest.raises(FileNotFoundError, match="no corpus manifest"):
        corpus.load_cases(tmp_path)

    (tmp_path / "manifest.json").write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        corpus.load_cases(tmp_path)

    _make_case(tmp_path, solver="../outside.py")
    with pytest.raises(ValueError, match="inside the case directory"):
        corpus.load_cases(tmp_path)


def test_load_cases_rejects_duplicate_ids(tmp_path):
    _make_case(tmp_path)
    entry = {
        "id": "demo",
        "title": "Demo",
        "category": "test",
        "difficulty": "easy",
        "expected": "flag{demo}",
    }
    _write_manifest(tmp_path, [entry, entry])
    with pytest.raises(ValueError, match="duplicate case id"):
        corpus.load_cases(tmp_path)


def test_cli_corpus_list_and_run(capsys):
    assert (
        main(
            [
                "corpus",
                "--path",
                str(CORPUS_ROOT),
                "--filter",
                "rsa-fermat",
                "--list",
            ]
        )
        == 0
    )
    listed = capsys.readouterr().out
    assert "rsa-fermat-close-primes" in listed

    assert (
        main(
            [
                "corpus",
                "--path",
                str(CORPUS_ROOT),
                "--filter",
                "rsa-fermat",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["passed"] == 1
    assert payload["results"][0]["id"] == "rsa-fermat-close-primes"


def test_cli_corpus_strict_treats_skips_as_failures(tmp_path, capsys):
    _make_case(tmp_path, requires=["module_that_does_not_exist_anywhere"])
    assert main(["corpus", "--path", str(tmp_path)]) == 0
    assert "1 skipped" in capsys.readouterr().out

    assert main(["corpus", "--path", str(tmp_path), "--strict"]) == 1
