"""Optional accelerator backends, process-based timeouts and Sage plumbing.

No optional dependency is imported at module import time.  :func:`load` imports
one on demand and turns a missing package into :class:`MissingDependencyError`
with the exact install command.

Timeouts use worker *processes*, never threads: a runaway attack can be killed,
which is impossible for a thread.  Every function handed to :func:`run_with_timeout`
or :func:`map_parallel` must therefore be a module-level callable so it can be
pickled by reference.

Example:
    >>> has("python")
    True
    >>> run_with_timeout(len, "fermentanyl", timeout=30)
    11
"""

from __future__ import annotations

import contextlib
import importlib
import importlib.util
import math
import os
import pickle
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import BrokenExecutor, ProcessPoolExecutor, wait
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from .errors import AttackTimeout, FermentanylError, MissingDependencyError

__all__ = [
    "BACKENDS",
    "Backend",
    "available",
    "backends",
    "has",
    "load",
    "map_parallel",
    "run_sage",
    "run_with_timeout",
    "sage_available",
]


@dataclass(frozen=True, slots=True)
class Backend:
    """One accelerator the toolkit can use.

    Args:
        name: Short name used in the registry and on the CLI, e.g. ``"gmpy2"``.
        module: Importable module name, or ``None`` for the pure-Python path and
            for subprocess backends.
        purpose: What the backend speeds up or unlocks.
        install: Install command shown in :class:`MissingDependencyError`.
        executable: Program looked up on ``PATH`` for subprocess backends.

    Example:
        >>> Backend("python", None, "fallback", "").available
        True
        >>> Backend("nope", "nope_not_installed", "nothing", "").available
        False
    """

    name: str
    module: str | None
    purpose: str
    install: str
    executable: str | None = None

    @property
    def available(self) -> bool:
        """``True`` when the backend can be used right now."""
        if self.executable is not None:
            return shutil.which(self.executable) is not None
        if self.module is None:
            return True
        try:
            return importlib.util.find_spec(self.module) is not None
        except (ImportError, ValueError):  # pragma: no cover - broken installs
            return False


BACKENDS: tuple[Backend, ...] = (
    Backend(
        name="python",
        module=None,
        purpose="Pure-Python implementation, always available.",
        install="",
    ),
    Backend(
        name="gmpy2",
        module="gmpy2",
        purpose="Faster big-integer roots and modular arithmetic.",
        install='pip install "fermentanyl[fast]"',
    ),
    Backend(
        name="fpylll",
        module="fpylll",
        purpose="Lattice reduction (Boneh-Durfee and friends).",
        install='pip install "fermentanyl[lattice]"',
    ),
    Backend(
        name="flint",
        module="flint",
        purpose="Fast integer factorization (ECM) via python-flint.",
        install="pip install python-flint",
    ),
    Backend(
        name="z3",
        module="z3",
        purpose="Symbolic recovery of partial PRNG state.",
        install='pip install "fermentanyl[symbolic]"',
    ),
    Backend(
        name="sage",
        module=None,
        purpose="Curve and lattice helpers delegated to a SageMath subprocess.",
        install="install SageMath (https://www.sagemath.org/) and put `sage` on PATH",
        executable="sage",
    ),
)


def backends() -> tuple[Backend, ...]:
    """Every known backend, including the always-available pure-Python one.

    Example:
        >>> "python" in [backend.name for backend in backends()]
        True
    """
    return BACKENDS


def _lookup(name: str) -> Backend:
    for backend in BACKENDS:
        if backend.name == name:
            return backend
    known = ", ".join(backend.name for backend in BACKENDS)
    raise ValueError(f"unknown backend {name!r}; known backends: {known}")


def available() -> tuple[str, ...]:
    """Names of the backends that are usable right now.

    Example:
        >>> "python" in available()
        True
    """
    return tuple(backend.name for backend in BACKENDS if backend.available)


def has(name: str) -> bool:
    """Is this backend usable right now?

    Raises:
        ValueError: if the name is not a known backend.

    Example:
        >>> has("python")
        True
        >>> has("nope")  # doctest: +ELLIPSIS
        Traceback (most recent call last):
        ...
        ValueError: unknown backend 'nope'; known backends: ...
    """
    return _lookup(name).available


def load(name: str) -> ModuleType:
    """Import an optional backend module on demand.

    Args:
        name: Backend name such as ``"gmpy2"``.

    Returns:
        The imported module.

    Raises:
        MissingDependencyError: if the module is not installed; the message
            contains the install command.
        ValueError: if the backend is unknown or has no importable module.

    Example:
        >>> load("python")  # doctest: +ELLIPSIS
        Traceback (most recent call last):
        ...
        ValueError: backend 'python' is not an importable module; ...
    """
    backend = _lookup(name)
    if backend.module is None:
        hint = "use run_sage()" if backend.executable else "use the pure-Python path"
        raise ValueError(f"backend {name!r} is not an importable module; {hint}")
    try:
        return importlib.import_module(backend.module)
    except ImportError as exc:
        raise MissingDependencyError(
            f"{name} is not installed; {backend.install}"
        ) from exc


def _describe(func: Callable[..., Any]) -> str:
    return getattr(func, "__qualname__", None) or getattr(func, "__name__", repr(func))


def _check_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        raise TypeError(f"timeout must be a number, got {type(timeout).__name__}")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be positive and finite, got {timeout!r}")
    return float(timeout)


def _kill_workers(pool: ProcessPoolExecutor) -> None:
    """Kill a pool's worker processes, including the one running a stuck task."""
    kill = getattr(pool, "kill_workers", None)  # Python 3.14+
    if callable(kill):
        kill()
        return
    processes = getattr(pool, "_processes", None) or ()
    if isinstance(processes, dict):  # pragma: no cover - CPython 3.9-3.13 layout
        processes = processes.values()
    for process in list(processes):  # pragma: no cover - CPython 3.9-3.13 layout
        terminate = getattr(process, "terminate", None)
        if callable(terminate):
            terminate()


def _pickle_hint(exc: BaseException, func: Callable[..., Any]) -> ValueError:
    return ValueError(
        f"{_describe(func)} cannot be sent to a worker process; attacks must be "
        f"module-level callables ({exc})"
    )


def _is_pickle_failure(exc: BaseException) -> bool:
    """Did this exception come from shipping the callable to a worker?

    The wording differs by version: 3.10/3.11 say "Can't pickle local object",
    3.12/3.13 say "Can't get local object" and 3.14+ raise ``PicklingError``.
    """
    if isinstance(exc, pickle.PicklingError | BrokenExecutor):
        return True
    if isinstance(exc, AttributeError | TypeError):
        text = str(exc)
        return "pickle" in text or "local object" in text
    return False


def _check_picklable(
    func: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]
) -> None:
    """Fail early, with a stable message, when the call cannot reach a worker."""
    try:
        pickle.dumps((func, args, kwargs))
    except Exception as exc:
        raise _pickle_hint(exc, func) from exc


def run_with_timeout(
    func: Callable[..., Any],
    /,
    *args: Any,
    timeout: float,
    mp_context: Any = None,
    **kwargs: Any,
) -> Any:
    """Run ``func(*args, **kwargs)`` in a worker process with a hard timeout.

    The worker is killed when the deadline passes, so a stuck attack cannot keep
    the interpreter alive.

    Args:
        func: Module-level callable to run.
        *args: Positional arguments; must be picklable.
        timeout: Seconds allowed before the worker is killed.
        mp_context: Optional ``multiprocessing`` context.  Pass
            ``multiprocessing.get_context("spawn")`` when the caller is a
            long-lived process that creates many short pools; forking a
            multithreaded parent can deadlock the worker.
        **kwargs: Keyword arguments; must be picklable.

    Returns:
        Whatever ``func`` returned.

    Raises:
        AttackTimeout: if the deadline passes.
        ValueError: if ``func`` or its arguments cannot be pickled, or if the
            timeout is not positive.

    Example:
        >>> run_with_timeout(pow, 2, 10, 1000, timeout=30)
        24
    """
    if not callable(func):
        raise TypeError(f"func must be callable, got {type(func).__name__}")
    timeout = _check_timeout(timeout)
    _check_picklable(func, args, kwargs)
    pool = ProcessPoolExecutor(max_workers=1, mp_context=mp_context)
    try:
        future = pool.submit(func, *args, **kwargs)
        try:
            return future.result(timeout=timeout)
        except FutureTimeout as exc:
            _kill_workers(pool)
            raise AttackTimeout(
                f"{_describe(func)} exceeded its {timeout:g}s timeout"
            ) from exc
        except Exception as exc:
            if _is_pickle_failure(exc):
                raise _pickle_hint(exc, func) from exc
            raise
    finally:
        # Wait for the workers to exit so a spawned child cannot outlive the
        # interpreter and stall process shutdown.  Timeout paths terminate the
        # workers first, so this join is immediate.
        with contextlib.suppress(Exception):
            pool.shutdown(wait=True, cancel_futures=True)


def map_parallel(
    func: Callable[..., Any],
    items: Iterable[Any],
    *,
    workers: int | None = None,
    timeout: float | None = None,
) -> list[Any]:
    """Apply ``func`` to every item in worker processes, preserving order.

    Args:
        func: Module-level callable taking one item.
        items: Items to process.
        workers: Worker count; defaults to ``min(len(items), CPU count)``.
        timeout: Overall deadline for the whole batch, in seconds.

    Returns:
        Results in the same order as ``items``.

    Raises:
        AttackTimeout: if the batch misses its deadline.
        ValueError: if ``func`` cannot be pickled or ``timeout`` is not positive.

    Example:
        >>> map_parallel(len, ["ab", "abc"])
        [2, 3]
    """
    if not callable(func):
        raise TypeError(f"func must be callable, got {type(func).__name__}")
    pending = list(items)
    if not pending:
        return []
    if timeout is not None:
        timeout = _check_timeout(timeout)
    count = workers if workers is not None else min(len(pending), os.cpu_count() or 1)
    if count < 1:
        raise ValueError("workers must be at least 1")
    _check_picklable(func, tuple(pending), {})
    pool = ProcessPoolExecutor(max_workers=count)
    try:
        futures = [pool.submit(func, item) for item in pending]
        if timeout is not None:
            _, not_done = wait(futures, timeout=timeout)
            if not_done:
                _kill_workers(pool)
                raise AttackTimeout(
                    f"{len(not_done)} parallel {_describe(func)} task(s) exceeded "
                    f"the {timeout:g}s timeout"
                )
        try:
            return [future.result() for future in futures]
        except Exception as exc:
            if _is_pickle_failure(exc):
                raise _pickle_hint(exc, func) from exc
            raise
    finally:
        # Wait for the workers to exit so a spawned child cannot outlive the
        # interpreter and stall process shutdown.  Timeout paths terminate the
        # workers first, so this join is immediate.
        with contextlib.suppress(Exception):
            pool.shutdown(wait=True, cancel_futures=True)


def sage_available(*, binary: str = "sage") -> bool:
    """Is a SageMath executable on ``PATH``?

    Example:
        >>> isinstance(sage_available(), bool)
        True
    """
    return shutil.which(binary) is not None


def run_sage(
    script: str,
    *,
    timeout: float,
    params: Sequence[int] = (),
    binary: str = "sage",
) -> str:
    """Run a fixed Sage script in a subprocess and return its stdout.

    The script text must be written by this package, never built from challenge
    data.  Numbers travel as command-line arguments and the script reads them
    with ``ZZ(sys.argv[1])``, so untrusted input is never evaluated as code.

    Args:
        script: Sage source code owned by the caller.
        timeout: Seconds allowed before the subprocess is killed.
        params: Integer parameters appended to ``sys.argv``.
        binary: Sage executable name or path.

    Returns:
        The subprocess' standard output.

    Raises:
        MissingDependencyError: if the Sage executable is not on ``PATH``.
        AttackTimeout: if the script runs past ``timeout``.
        FermentanylError: if Sage exits with a non-zero status.
        TypeError: if a parameter is not an ``int``.
        ValueError: if ``script`` is empty or ``timeout`` is not positive.

    Example:
        >>> run_sage("print(1)", timeout=60)  # doctest: +SKIP
        '1'
    """
    if not isinstance(script, str) or not script.strip():
        raise ValueError("script must be a non-empty string")
    timeout = _check_timeout(timeout)
    arguments: list[str] = []
    for param in params:
        if isinstance(param, bool) or not isinstance(param, int):
            raise TypeError(
                "Sage parameters must be integers; pass data as ints, never as code"
            )
        arguments.append(str(param))
    executable = shutil.which(binary)
    if executable is None:
        raise MissingDependencyError(
            f"backend 'sage' is not installed; "
            f"{_lookup('sage').install} (looked for {binary!r})"
        )

    with tempfile.TemporaryDirectory(prefix="fermentanyl-sage-") as workdir:
        script_path = Path(workdir) / "attack.sage"
        script_path.write_text(script, encoding="utf-8")
        command = [executable, str(script_path), *arguments]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                cwd=workdir,
            )
        except subprocess.TimeoutExpired as exc:
            raise AttackTimeout(
                f"Sage script exceeded its {timeout:g}s timeout"
            ) from exc

    if completed.returncode != 0:
        lines = (completed.stderr or completed.stdout or "").strip().splitlines()
        detail = lines[-1] if lines else "no output"
        raise FermentanylError(
            f"Sage exited with status {completed.returncode}: {detail}"
        )
    return completed.stdout
