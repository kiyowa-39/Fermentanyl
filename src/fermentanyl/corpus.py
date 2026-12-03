"""Run the repository's regression corpus of CTF-style challenges.

The corpus is a set of small, self-contained challenge directories under
``corpus/cases/``.  Each case ships its own input files and a ``solve.py`` that
uses the public API to recover the expected flag.  ``manifest.json`` describes
the cases and their expected results.

The corpus is intentionally outside the installed package: it is a development
and CI asset, not a runtime dependency.  Point :func:`load_cases` at a different
directory (or set ``FERMENTANYL_CORPUS``) to run your own regression set.

Example:
    >>> from fermentanyl import corpus
    >>> result = corpus.run_corpus()  # doctest: +SKIP
    >>> result.ok  # doctest: +SKIP
    True
"""

from __future__ import annotations

import importlib.util
import json
import multiprocessing
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from .backends import run_with_timeout
from .errors import AttackTimeout

__all__ = [
    "Case",
    "CaseResult",
    "CorpusResult",
    "default_corpus_dir",
    "filter_cases",
    "load_cases",
    "run_case",
    "run_corpus",
]

_DIFFICULTIES = ("easy", "medium", "hard")
_STATUSES = ("passed", "failed", "skipped")

# A corpus run creates one short worker pool per case.  Spawning a fresh
# interpreter avoids forking a parent that still has executor threads, which can
# deadlock the child.
_SPAWN_CONTEXT = multiprocessing.get_context("spawn")


def _worker_context() -> Any:
    """Pick a start context that is safe for repeated short-lived pools.

    Spawning is safest for a long-lived parent, but it needs a real ``__main__``
    file.  Interactive sessions (``python -``, a REPL) fall back to ``fork`` on
    POSIX so the corpus still runs there.
    """
    main = sys.modules.get("__main__")
    main_file = getattr(main, "__file__", None)
    if main_file and Path(main_file).is_file():
        return _SPAWN_CONTEXT
    if sys.platform != "win32":
        return multiprocessing.get_context("fork")
    return None


def default_corpus_dir() -> Path:
    """Return the corpus directory for the current checkout.

    ``FERMENTANYL_CORPUS`` overrides the search.  Otherwise the repository's
    ``corpus/`` directory is used when it exists, falling back to ``./corpus``.

    Example:
        >>> from pathlib import Path
        >>> isinstance(default_corpus_dir(), Path)
        True
    """
    override = os.environ.get("FERMENTANYL_CORPUS")
    if override:
        return Path(override).expanduser()
    checkout = Path(__file__).resolve().parents[2] / "corpus"
    if (checkout / "manifest.json").is_file():
        return checkout
    return Path.cwd() / "corpus"


def _module_available(name: str) -> bool:
    try:
        if importlib.util.find_spec(name) is None:
            return False
        # A module can be installed yet still fail to import when one of its own
        # dependencies is missing (fpylll without cysignals, for example).
        importlib.import_module(name)
    except Exception:  # a broken install must count as missing
        return False
    return True


@dataclass(frozen=True, slots=True)
class Case:
    """One challenge directory and the result it should produce.

    Args:
        id: Directory name and unique identifier.
        title: Human-readable title shown by ``ferm corpus --list``.
        category: Domain such as ``"rsa"`` or ``"aes"``.
        difficulty: ``"easy"``, ``"medium"`` or ``"hard"``.
        expected: Exact string the case's ``solve()`` must return.
        path: Case directory.
        description: Short note about what the challenge exercises.
        inspired_by: Provenance note; the fixtures are generated, not copied.
        solver: Solver file name inside the case directory.
        timeout: Per-case wall-clock limit in seconds.
        requires: Importable modules needed by the case.  Missing modules turn
            the case into a skip instead of a failure.

    Example:
        >>> case = Case(
        ...     id="demo", title="Demo", category="rsa", difficulty="easy",
        ...     expected="flag{demo}", path=Path("corpus/cases/demo"),
        ... )
        >>> case.available
        True
    """

    id: str
    title: str
    category: str
    difficulty: str
    expected: str
    path: Path
    description: str = ""
    inspired_by: str = ""
    solver: str = "solve.py"
    timeout: float = 30.0
    requires: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.id or "/" in self.id or "\\" in self.id:
            raise ValueError(f"invalid case id {self.id!r}")
        if not self.title:
            raise ValueError(f"{self.id}: title must not be empty")
        if self.difficulty not in _DIFFICULTIES:
            raise ValueError(
                f"{self.id}: difficulty must be one of {list(_DIFFICULTIES)}, "
                f"got {self.difficulty!r}"
            )
        if not self.expected:
            raise ValueError(f"{self.id}: expected must not be empty")
        if isinstance(self.timeout, bool) or not isinstance(self.timeout, int | float):
            raise TypeError(f"{self.id}: timeout must be a number")
        if self.timeout <= 0:
            raise ValueError(f"{self.id}: timeout must be positive")
        solver = Path(self.solver)
        if solver.is_absolute() or ".." in solver.parts:
            raise ValueError(f"{self.id}: solver must stay inside the case directory")

    @property
    def solver_path(self) -> Path:
        """Absolute path of the solver file."""
        return self.path / self.solver

    @property
    def missing_deps(self) -> tuple[str, ...]:
        """Modules listed in :attr:`requires` that are not importable."""
        return tuple(dep for dep in self.requires if not _module_available(dep))

    @property
    def available(self) -> bool:
        """``True`` when every required module is installed."""
        return not self.missing_deps

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable description.

        Example:
            >>> Case("demo", "Demo", "rsa", "easy", "flag{demo}", Path("x")).as_dict()[
            ...     "id"
            ... ]
            'demo'
        """
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "difficulty": self.difficulty,
            "expected": self.expected,
            "description": self.description,
            "inspired_by": self.inspired_by,
            "solver": self.solver,
            "timeout": self.timeout,
            "requires": list(self.requires),
            "available": self.available,
        }


@dataclass(frozen=True, slots=True)
class CaseResult:
    """The outcome of running one case.

    Example:
        >>> result = CaseResult(
        ...     "demo", "Demo", "rsa", "passed", "flag{demo}", value="flag{demo}"
        ... )
        >>> result.passed, result.skipped
        (True, False)
    """

    id: str
    title: str
    category: str
    status: str
    expected: str
    value: str | None = None
    elapsed: float = 0.0
    failure: str | None = None

    def __post_init__(self) -> None:
        if self.status not in _STATUSES:
            raise ValueError(
                f"status must be one of {list(_STATUSES)}, got {self.status!r}"
            )
        if self.status == "passed" and self.value != self.expected:
            raise ValueError("a passed case must carry the expected value")
        if self.status != "passed" and not self.failure:
            raise ValueError(f"a {self.status} case must explain itself")

    @property
    def passed(self) -> bool:
        """``True`` when the case recovered the expected value."""
        return self.status == "passed"

    @property
    def skipped(self) -> bool:
        """``True`` when a required optional dependency was missing."""
        return self.status == "skipped"

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable summary."""
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "status": self.status,
            "expected": self.expected,
            "value": self.value,
            "elapsed": round(self.elapsed, 6),
            "failure": self.failure,
        }


@dataclass(frozen=True, slots=True)
class CorpusResult:
    """The outcome of a corpus run.

    ``ok`` is true when at least one case ran and nothing failed.  ``strict_ok``
    additionally requires that no case was skipped.
    """

    results: tuple[CaseResult, ...]
    elapsed: float = 0.0

    @property
    def passed(self) -> int:
        """Number of cases that matched their expected value."""
        return sum(result.passed for result in self.results)

    @property
    def failed(self) -> int:
        """Number of cases that ran and did not match."""
        return sum(result.status == "failed" for result in self.results)

    @property
    def skipped(self) -> int:
        """Number of cases skipped for a missing optional dependency."""
        return sum(result.skipped for result in self.results)

    @property
    def ok(self) -> bool:
        """``True`` when at least one case ran and none failed."""
        return bool(self.results) and self.failed == 0

    @property
    def strict_ok(self) -> bool:
        """``True`` when every selected case passed."""
        return self.ok and self.skipped == 0

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable summary."""
        return {
            "ok": self.ok,
            "strict_ok": self.strict_ok,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "elapsed": round(self.elapsed, 6),
            "results": [result.as_dict() for result in self.results],
        }


def _case_from_entry(root: Path, entry: dict[str, Any]) -> Case:
    if not isinstance(entry, dict):
        raise ValueError("every manifest case must be an object")
    try:
        case_id = entry["id"]
        expected = entry["expected"]
    except KeyError as exc:
        raise ValueError(f"manifest case is missing {exc.args[0]!r}") from exc
    if not isinstance(case_id, str) or not case_id:
        raise ValueError("case id must be a non-empty string")
    if not isinstance(expected, str) or not expected:
        raise ValueError(f"{case_id}: expected must be a non-empty string")
    requires = entry.get("requires", [])
    if not isinstance(requires, list) or not all(
        isinstance(item, str) for item in requires
    ):
        raise ValueError(f"{case_id}: requires must be a list of module names")
    case_path = root / "cases" / case_id
    if not case_path.is_dir():
        raise FileNotFoundError(f"{case_id}: missing case directory {case_path}")
    return Case(
        id=case_id,
        title=entry.get("title", case_id),
        category=entry.get("category", "misc"),
        difficulty=entry.get("difficulty", "medium"),
        expected=expected,
        path=case_path,
        description=entry.get("description", ""),
        inspired_by=entry.get("inspired_by", ""),
        solver=entry.get("solver", "solve.py"),
        timeout=entry.get("timeout", 30.0),
        requires=tuple(requires),
    )


def load_cases(root: str | Path | None = None) -> list[Case]:
    """Load and validate ``manifest.json`` from a corpus directory.

    Args:
        root: Corpus directory.  Defaults to :func:`default_corpus_dir`.

    Returns:
        Cases in manifest order.

    Raises:
        FileNotFoundError: if the manifest or a case directory is missing.
        ValueError: if the manifest is malformed or an id is duplicated.

    Example:
        >>> isinstance(load_cases(), list)  # doctest: +SKIP
        True
    """
    directory = Path(root).expanduser() if root is not None else default_corpus_dir()
    manifest_path = directory / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"no corpus manifest at {manifest_path}; set FERMENTANYL_CORPUS or "
            "pass a corpus directory"
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{manifest_path}: invalid JSON: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("cases"), list):
        raise ValueError(f"{manifest_path}: expected an object with a 'cases' list")
    cases: list[Case] = []
    seen: set[str] = set()
    for entry in manifest["cases"]:
        case = _case_from_entry(directory, entry)
        if case.id in seen:
            raise ValueError(f"{manifest_path}: duplicate case id {case.id!r}")
        seen.add(case.id)
        cases.append(case)
    return cases


def _load_solver_module(path: Path, case_id: str) -> ModuleType:
    name = f"_fermentanyl_corpus_{case_id.replace('-', '_')}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover - invalid path
        raise ValueError(f"{case_id}: cannot import solver {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_solver(path: str, case_id: str) -> Any:
    """Import one solver and call its ``solve()`` function.

    This is a module-level function so :func:`fermentanyl.backends.run_with_timeout`
    can ship it to a worker process.
    """
    module = _load_solver_module(Path(path), case_id)
    solve = getattr(module, "solve", None)
    if not callable(solve):
        raise ValueError(f"{case_id}: solver must define a callable solve()")
    return solve()


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def run_case(case: Case, *, timeout: float | None = None) -> CaseResult:
    """Run one case in a worker process and compare its result.

    Args:
        case: Case to run.
        timeout: Per-case override; defaults to ``case.timeout``.

    Returns:
        A :class:`CaseResult` with ``"passed"``, ``"failed"`` or ``"skipped"``.

    Example:
        >>> case = Case("demo", "Demo", "rsa", "easy", "flag{demo}", Path("x"))
        >>> run_case(case)  # doctest: +SKIP
        CaseResult(...)
    """
    missing = case.missing_deps
    if missing:
        return CaseResult(
            id=case.id,
            title=case.title,
            category=case.category,
            status="skipped",
            expected=case.expected,
            failure=f"missing optional dependency: {', '.join(missing)}",
        )
    limit = case.timeout if timeout is None else timeout
    started = time.perf_counter()
    try:
        raw = run_with_timeout(
            _run_solver,
            str(case.solver_path),
            case.id,
            timeout=limit,
            mp_context=_worker_context(),
        )
    except AttackTimeout as exc:
        return CaseResult(
            id=case.id,
            title=case.title,
            category=case.category,
            status="failed",
            expected=case.expected,
            elapsed=time.perf_counter() - started,
            failure=f"timed out: {exc}",
        )
    except Exception as exc:
        return CaseResult(
            id=case.id,
            title=case.title,
            category=case.category,
            status="failed",
            expected=case.expected,
            elapsed=time.perf_counter() - started,
            failure=f"{type(exc).__name__}: {exc}",
        )
    elapsed = time.perf_counter() - started
    value = _as_text(raw)
    if value == case.expected:
        return CaseResult(
            id=case.id,
            title=case.title,
            category=case.category,
            status="passed",
            expected=case.expected,
            value=value,
            elapsed=elapsed,
        )
    return CaseResult(
        id=case.id,
        title=case.title,
        category=case.category,
        status="failed",
        expected=case.expected,
        value=value,
        elapsed=elapsed,
        failure=f"expected {case.expected!r}, got {value!r}",
    )


def _matches(case: Case, pattern: str) -> bool:
    needle = pattern.casefold()
    fields = (
        case.id,
        case.title,
        case.category,
        case.difficulty,
        case.description,
        case.inspired_by,
    )
    return any(needle in field.casefold() for field in fields)


def filter_cases(cases: list[Case], pattern: str | None) -> list[Case]:
    """Return the cases matching a case-insensitive substring filter.

    The filter searches the id, title, category, difficulty, description and
    provenance fields.  An empty pattern keeps every case.

    Example:
        >>> case = Case("demo", "Demo", "rsa", "easy", "flag{demo}", Path("x"))
        >>> [item.id for item in filter_cases([case], "demo")]
        ['demo']
        >>> filter_cases([case], "aes")
        []
    """
    if not pattern:
        return list(cases)
    return [case for case in cases if _matches(case, pattern)]


def run_corpus(
    *,
    root: str | Path | None = None,
    pattern: str | None = None,
    timeout: float | None = None,
) -> CorpusResult:
    """Run every matching case in manifest order.

    Args:
        root: Corpus directory; defaults to :func:`default_corpus_dir`.
        pattern: Case-insensitive substring filter across id, title, category,
            difficulty, description and provenance.
        timeout: Per-case override in seconds.

    Returns:
        A :class:`CorpusResult` with every selected case.

    Example:
        >>> result = run_corpus(pattern="does-not-exist")  # doctest: +SKIP
        >>> result.ok  # doctest: +SKIP
        False
    """
    cases = filter_cases(load_cases(root), pattern)
    started = time.perf_counter()
    results = tuple(run_case(case, timeout=timeout) for case in cases)
    return CorpusResult(results=results, elapsed=time.perf_counter() - started)
