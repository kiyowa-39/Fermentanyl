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
        "classical",
        "dh",
        "ecc",
        "errors",
        "hashes",
        "numtheory",
        "prng",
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
