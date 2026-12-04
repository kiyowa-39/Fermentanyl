"""Packaging and public-API smoke tests."""

from __future__ import annotations

import importlib
import os
import re
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import pytest

import fermentanyl

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def test_version_matches_installed_metadata():
    try:
        installed = version("fermentanyl")
    except PackageNotFoundError:
        pytest.skip("fermentanyl is not installed as a distribution")
    assert installed == fermentanyl.__version__


def test_build_backend_reads_the_version_from_the_package():
    """The version has one source: ``__version__`` in the package ``__init__``.

    scikit-build-core resolves it through the ``[[tool.dynamic-metadata]]``
    regex provider; ``scripts/release.py`` bumps the same line. If either half
    drifts, the released wheel silently gets the wrong version.
    """
    text = PYPROJECT.read_text(encoding="utf-8")
    assert 'build-backend = "scikit_build_core.build"' in text
    assert 'input = "src/fermentanyl/__init__.py"' in text

    pattern = re.search(r"regex = '([^']+)'", text)
    assert pattern is not None, "pyproject.toml has no regex provider setting"
    init = (PYPROJECT.parent / "src" / "fermentanyl" / "__init__.py").read_text(
        encoding="utf-8"
    )
    match = re.search(pattern.group(1), init, re.MULTILINE)
    assert match is not None, "the version provider regex does not match __init__.py"
    assert match.group("value") == fermentanyl.__version__


def test_wheel_stays_pure_python_by_default():
    """The native extension is opt-in, so the default wheel is pure Python.

    ``scripts/build_native.py`` flips ``SKBUILD_WHEEL_CMAKE=true`` for the
    accelerated wheel; the normal ``python -m build`` path must not require a
    C++ toolchain.
    """
    text = PYPROJECT.read_text(encoding="utf-8")
    assert "wheel.cmake = false" in text
    assert 'cmake.source-dir = "src/fermentanyl/native"' in text
    assert (PYPROJECT.parent / "src" / "fermentanyl" / "native").is_dir()


def test_top_level_exports_resolve():
    for name in fermentanyl.__all__:
        assert hasattr(fermentanyl, name), name


@pytest.mark.parametrize(
    "module_name",
    [
        "aes",
        "backends",
        "bruteforce",
        "classical",
        "cli",
        "corpus",
        "decoders",
        "des",
        "dh",
        "diagnostics",
        "ecc",
        "errors",
        "extract",
        "flags",
        "hashes",
        "lattice",
        "lfsr",
        "mitm",
        "numtheory",
        "prng",
        "registry",
        "results",
        "rsa",
        "secretsharing",
        "solve",
        "utils",
    ],
)
def test_module_exports_resolve(module_name):
    module = importlib.import_module(f"fermentanyl.{module_name}")
    for name in module.__all__:
        assert hasattr(module, name), f"{module_name}.{name}"


def test_py_typed_marker_is_shipped():
    package_dir = Path(fermentanyl.__file__).parent
    assert (package_dir / "py.typed").is_file()


def test_python_m_fermentanyl_runs_the_cli():
    env = dict(os.environ)
    source = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = source + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "fermentanyl", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0
    assert fermentanyl.__version__ in result.stdout


def test_attacks_still_return_bare_values():
    """The registry adds metadata; it must not change what attacks return."""
    from fermentanyl import rsa
    from fermentanyl.results import AttackResult, Attempt

    primes = rsa.fermat_factor(1009 * 1013)
    assert primes == (1009, 1013)
    assert isinstance(primes, tuple)
    assert not isinstance(primes, Attempt | AttackResult)

    root = rsa.small_e_root(42**3, 3)
    assert root == 42
    assert isinstance(root, int)

    moduli = [3233, 3299, 3467]
    broadcast = rsa.hastad_broadcast([pow(42, 3, n) for n in moduli], 3, moduli)
    assert broadcast == 42
    assert isinstance(broadcast, int)
