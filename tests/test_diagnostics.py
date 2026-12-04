"""Tests for installation and dependency diagnostics."""

from __future__ import annotations

from fermentanyl import __version__, diagnostics
from fermentanyl.diagnostics import Dependency, dependencies, diagnose


def test_dependencies_start_with_the_required_ones():
    items = dependencies()
    assert [item.name for item in items[:2]] == ["pycryptodome", "sympy"]
    assert all(item.required for item in items[:2])
    assert any(item.name == "gmpy2" for item in items[2:])
    assert all(not item.required for item in items[2:])


def test_dependency_availability_checks_modules_and_executables():
    assert Dependency("python", None, "fallback", "").available
    assert Dependency("sys", "sys", "stdlib", "").available
    assert not Dependency("nope", "nope_not_installed", "nothing", "").available
    assert not Dependency(
        "nope", None, "nothing", "", executable="fermentanyl-not-a-real-binary"
    ).available


def test_diagnose_reports_the_running_installation():
    report = diagnose()
    payload = report.as_dict()

    assert report.version == __version__
    assert report.ok
    assert payload["version"] == __version__
    assert payload["implementation"]
    assert payload["package_path"].endswith("fermentanyl")
    assert payload["dependencies"]
    assert report.corpus is not None
    assert report.corpus["cases"] >= 1
    assert "rsa" in report.corpus["categories"]


def test_missing_required_dependency_makes_the_report_fail(monkeypatch):
    broken = Dependency(
        "definitely-missing", "no_such_module", "test", "install it", True
    )
    monkeypatch.setattr(diagnostics, "REQUIRED_DEPENDENCIES", (broken,))
    report = diagnostics.diagnose()
    assert not report.ok
    assert report.missing(required_only=True) == (broken,)


def test_diagnosis_without_a_corpus(monkeypatch, tmp_path):
    monkeypatch.setenv("FERMENTANYL_CORPUS", str(tmp_path))
    report = diagnose()
    assert report.corpus is None
