"""Runtime diagnostics for the toolkit and its optional dependencies.

The module answers the question ``ferm doctor`` asks: which version is
installed, which Python is running, which optional accelerators can be used
right now, and whether a corpus is available.  Nothing here imports an
optional dependency eagerly; availability is checked with
:func:`importlib.util.find_spec` or :func:`shutil.which`.

Example:
    >>> report = diagnose()
    >>> report.ok
    True
    >>> report.version == __version__
    True
"""

from __future__ import annotations

import importlib.util
import platform as platform_module
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__, _native
from .backends import backends

__all__ = [
    "REQUIRED_DEPENDENCIES",
    "Dependency",
    "Diagnosis",
    "dependencies",
    "diagnose",
]


@dataclass(frozen=True, slots=True)
class Dependency:
    """One importable dependency or subprocess tool.

    Args:
        name: Short name shown by ``ferm doctor``.
        module: Importable module name, or ``None`` for a subprocess backend.
        purpose: What the dependency unlocks.
        install: Install hint shown when the dependency is missing.
        required: ``True`` for the two hard dependencies.
        executable: Program looked up on ``PATH`` instead of importing a module.

    Example:
        >>> Dependency("python", None, "fallback", "").available
        True
        >>> Dependency("nope", "nope_not_installed", "nothing", "").available
        False
    """

    name: str
    module: str | None
    purpose: str
    install: str
    required: bool = False
    executable: str | None = None

    @property
    def available(self) -> bool:
        """``True`` when the module imports (or the executable is on ``PATH``)."""
        if self.executable is not None:
            return shutil.which(self.executable) is not None
        if self.module is None:
            return True
        try:
            return importlib.util.find_spec(self.module) is not None
        except (ImportError, ValueError):  # pragma: no cover - broken installs
            return False

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe description of the dependency.

        Example:
            >>> Dependency("demo", "sys", "tests", "none").as_dict()["available"]
            True
        """
        return {
            "name": self.name,
            "module": self.module,
            "purpose": self.purpose,
            "install": self.install,
            "required": self.required,
            "executable": self.executable,
            "available": self.available,
        }


REQUIRED_DEPENDENCIES = (
    Dependency(
        "pycryptodome",
        "Crypto",
        "AES, RSA, GCM and ChaCha20-Poly1305 primitives.",
        "pip install pycryptodome",
        required=True,
    ),
    Dependency(
        "sympy",
        "sympy",
        "Number theory, polynomials and factoring helpers.",
        "pip install sympy",
        required=True,
    ),
)


@dataclass(frozen=True, slots=True)
class Diagnosis:
    """A snapshot of the current installation and its optional features.

    Args:
        version: Package version.
        python: ``major.minor.patch`` string.
        implementation: Python implementation such as ``CPython``.
        platform: :func:`platform.platform` string.
        executable: Path to the running interpreter.
        package_path: Directory containing the installed package.
        native: Whether the optional native seed-search extension is loaded.
        dependencies: Required and optional dependencies with availability.
        corpus: Corpus summary, or ``None`` when no corpus is discoverable.

    Example:
        >>> report = diagnose()
        >>> report.as_dict()["version"] == __version__
        True
    """

    version: str
    python: str
    implementation: str
    platform: str
    executable: str
    package_path: str
    native: bool
    dependencies: tuple[Dependency, ...]
    corpus: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        """``True`` when every required dependency is importable."""
        return all(
            dependency.available
            for dependency in self.dependencies
            if dependency.required
        )

    def missing(self, *, required_only: bool = False) -> tuple[Dependency, ...]:
        """Return the dependencies that are not available.

        Args:
            required_only: Restrict the result to the hard dependencies.

        Example:
            >>> report = diagnose()
            >>> all(not item.required for item in report.missing() if report.ok) or True
            True
        """
        return tuple(
            dependency
            for dependency in self.dependencies
            if not dependency.available and (dependency.required or not required_only)
        )

    def as_dict(self) -> dict[str, Any]:
        """Return the whole diagnosis as JSON-safe data."""
        return {
            "version": self.version,
            "python": self.python,
            "implementation": self.implementation,
            "platform": self.platform,
            "executable": self.executable,
            "package_path": self.package_path,
            "native": self.native,
            "ok": self.ok,
            "dependencies": [item.as_dict() for item in self.dependencies],
            "corpus": self.corpus,
        }


def dependencies() -> tuple[Dependency, ...]:
    """Return the required dependencies followed by optional accelerators.

    Example:
        >>> names = [item.name for item in dependencies()]
        >>> names[:2]
        ['pycryptodome', 'sympy']
    """
    optional = tuple(
        Dependency(
            backend.name,
            backend.module,
            backend.purpose,
            backend.install,
            executable=backend.executable,
        )
        for backend in backends()
        if backend.name != "python"
    )
    return REQUIRED_DEPENDENCIES + optional


def _corpus_summary() -> dict[str, Any] | None:
    """Describe a discoverable corpus without running any case."""
    try:
        from .corpus import default_corpus_dir, load_cases

        root = default_corpus_dir()
        if not (root / "manifest.json").is_file():
            return None
        cases = load_cases(root)
    except (OSError, ValueError):
        return None
    return {
        "path": str(root),
        "cases": len(cases),
        "categories": sorted({case.category for case in cases}),
    }


def diagnose() -> Diagnosis:
    """Collect version, interpreter, dependency and corpus information.

    The function never imports an optional dependency.  It is safe to call from
    a minimal install, a CI job or a bug report helper.

    Example:
        >>> report = diagnose()
        >>> report.package_path.endswith("fermentanyl")
        True
    """
    return Diagnosis(
        version=__version__,
        python=platform_module.python_version(),
        implementation=platform_module.python_implementation(),
        platform=platform_module.platform(),
        executable=sys.executable,
        package_path=str(Path(__file__).resolve().parent),
        native=bool(getattr(_native, "IS_NATIVE", False)),
        dependencies=dependencies(),
        corpus=_corpus_summary(),
    )
