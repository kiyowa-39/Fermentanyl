"""Packaging and public-API smoke tests."""

from __future__ import annotations

import importlib
from importlib.metadata import PackageNotFoundError, version

import pytest

import fermentanyl


def test_version_matches_installed_metadata():
    try:
        installed = version("fermentanyl")
    except PackageNotFoundError:
        pytest.skip("fermentanyl is not installed as a distribution")
    assert installed == fermentanyl.__version__


def test_top_level_exports_resolve():
    for name in fermentanyl.__all__:
        assert hasattr(fermentanyl, name), name


@pytest.mark.parametrize(
    "module_name",
    [
        "aes",
        "backends",
        "classical",
        "cli",
        "decoders",
        "dh",
        "ecc",
        "errors",
        "extract",
        "flags",
        "hashes",
        "numtheory",
        "prng",
        "registry",
        "results",
        "rsa",
        "solve",
        "utils",
    ],
)
def test_module_exports_resolve(module_name):
    module = importlib.import_module(f"fermentanyl.{module_name}")
    for name in module.__all__:
        assert hasattr(module, name), f"{module_name}.{name}"


def test_py_typed_marker_is_shipped():
    from pathlib import Path

    package_dir = Path(fermentanyl.__file__).parent
    assert (package_dir / "py.typed").is_file()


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
