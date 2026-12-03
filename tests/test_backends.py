"""Tests for optional backends, process timeouts and the Sage helper."""

from __future__ import annotations

import multiprocessing
import os
import pickle
import subprocess
import sys
import time
from pathlib import Path

import pytest

import fermentanyl.backends as backends_module
from fermentanyl.backends import (
    available,
    backends,
    has,
    load,
    map_parallel,
    run_sage,
    run_with_timeout,
    sage_available,
)
from fermentanyl.errors import (
    AttackNotApplicable,
    AttackTimeout,
    FermentanylError,
    MissingDependencyError,
)


def _sleep_past_deadline(_item=None):
    time.sleep(30)
    return "late"


def _raise_not_applicable(_item=None):
    raise AttackNotApplicable("nothing to attack")


def _worker_pid(_item):
    return os.getpid()


def test_python_backend_is_always_available():
    names = [backend.name for backend in backends()]
    assert names[0] == "python"
    assert has("python")
    assert "python" in available()


def test_unknown_backend_lists_the_known_ones():
    with pytest.raises(ValueError, match="known backends"):
        has("nope")
    with pytest.raises(ValueError, match="known backends"):
        load("nope")


def test_backends_without_a_module_cannot_be_loaded():
    with pytest.raises(ValueError, match="not an importable module"):
        load("python")
    with pytest.raises(ValueError, match="run_sage"):
        load("sage")


@pytest.mark.parametrize(
    ("name", "module", "hint"),
    [
        ("gmpy2", "gmpy2", "fermentanyl[fast]"),
        ("fpylll", "fpylll", "fermentanyl[lattice]"),
        ("flint", "flint", "pip install python-flint"),
    ],
)
def test_missing_optional_dependency_names_the_install_command(
    monkeypatch, name, module, hint
):
    monkeypatch.setitem(sys.modules, module, None)
    with pytest.raises(MissingDependencyError) as excinfo:
        load(name)
    assert hint in str(excinfo.value)
    assert not has(name)
    assert name not in available()


def test_missing_backend_is_reported_without_importing(monkeypatch):
    monkeypatch.setitem(sys.modules, "flint", None)
    backend = next(item for item in backends() if item.name == "flint")
    assert not backend.available
    assert next(item for item in backends() if item.name == "python").available


def test_run_with_timeout_returns_the_value():
    assert run_with_timeout(pow, 2, 10, 1000, timeout=60) == 24


def test_run_with_timeout_accepts_an_explicit_context():
    context = multiprocessing.get_context("spawn")
    assert run_with_timeout(pow, 2, 10, 1000, timeout=60, mp_context=context) == 24


def test_run_with_timeout_leaves_no_child_processes():
    context = multiprocessing.get_context("spawn")
    run_with_timeout(pow, 2, 10, 1000, timeout=60, mp_context=context)
    assert multiprocessing.active_children() == []


def test_run_with_timeout_kills_an_attack_that_outlives_it():
    started = time.monotonic()
    with pytest.raises(AttackTimeout, match="exceeded"):
        run_with_timeout(_sleep_past_deadline, timeout=0.3)
    assert time.monotonic() - started < 15


def test_run_with_timeout_rejects_local_callables():
    with pytest.raises(ValueError, match="module-level"):
        run_with_timeout(lambda: None, timeout=5)


def test_pickle_failures_are_recognised_across_python_versions():
    assert backends_module._is_pickle_failure(pickle.PicklingError("nope"))
    assert backends_module._is_pickle_failure(
        AttributeError("Can't pickle local object 'x'")
    )
    assert backends_module._is_pickle_failure(
        AttributeError("Can't get local object 'x'")
    )
    assert backends_module._is_pickle_failure(TypeError("cannot pickle 'X' object"))
    assert not backends_module._is_pickle_failure(AttributeError("boom"))
    assert not backends_module._is_pickle_failure(TypeError("bad argument"))


@pytest.mark.parametrize(("timeout", "error"), [(0, ValueError), (-1, ValueError)])
def test_run_with_timeout_validates_the_timeout(timeout, error):
    with pytest.raises(error):
        run_with_timeout(len, "abc", timeout=timeout)
    with pytest.raises(TypeError):
        run_with_timeout(len, "abc", timeout="5")


def test_run_with_timeout_propagates_attack_errors():
    with pytest.raises(AttackNotApplicable, match="nothing to attack"):
        run_with_timeout(_raise_not_applicable, timeout=30)


def test_map_parallel_preserves_order():
    assert map_parallel(len, ["a", "bb", "ccc"]) == [1, 2, 3]


def test_map_parallel_runs_in_worker_processes():
    pids = map_parallel(_worker_pid, range(3))
    assert len(pids) == 3
    assert os.getpid() not in pids


def test_map_parallel_kills_a_batch_that_outlives_its_deadline():
    started = time.monotonic()
    with pytest.raises(AttackTimeout, match="timeout"):
        map_parallel(_sleep_past_deadline, [1, 2], timeout=0.3)
    assert time.monotonic() - started < 15


def test_map_parallel_edge_cases():
    assert map_parallel(len, []) == []
    with pytest.raises(ValueError, match="workers"):
        map_parallel(len, ["a"], workers=0)
    with pytest.raises(ValueError, match="module-level"):
        map_parallel(lambda item: item, ["a"])


def test_map_parallel_propagates_attack_errors():
    with pytest.raises(AttackNotApplicable):
        map_parallel(_raise_not_applicable, [1])


def test_sage_availability_probe():
    assert isinstance(sage_available(), bool)
    assert not sage_available(binary="definitely-not-a-sage-binary")


def test_run_sage_without_sage_installed():
    with pytest.raises(MissingDependencyError, match="SageMath"):
        run_sage("print(1)", timeout=5, binary="definitely-not-a-sage-binary")


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"script": ""}, ValueError),
        ({"script": "print(1)", "timeout": 0}, ValueError),
        ({"script": "print(1)", "params": ["1"]}, TypeError),
        ({"script": "print(1)", "params": [True]}, TypeError),
        ({"script": "print(1)", "params": [1.5]}, TypeError),
    ],
)
def test_run_sage_validates_inputs(kwargs, error):
    with pytest.raises(error):
        run_sage(**{"timeout": 5, "binary": "sage", **kwargs})


def _fake_sage(monkeypatch, completed):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        captured["script"] = Path(command[1]).read_text(encoding="utf-8")
        return completed(command)

    monkeypatch.setattr(backends_module.shutil, "which", lambda name: "/opt/sage/sage")
    monkeypatch.setattr(backends_module.subprocess, "run", fake_run)
    return captured


def test_run_sage_passes_numbers_as_arguments_not_code(monkeypatch):
    captured = _fake_sage(
        monkeypatch,
        lambda command: subprocess.CompletedProcess(command, 0, "42\n", ""),
    )
    script = "import sys\nprint(ZZ(sys.argv[1]))"
    assert run_sage(script, timeout=12, params=(42,)) == "42\n"

    command = captured["command"]
    assert isinstance(command, list)
    assert command[0] == "/opt/sage/sage"
    assert command[2:] == ["42"]
    assert captured["script"] == script
    assert captured["kwargs"].get("shell", False) is False
    assert captured["kwargs"]["timeout"] == 12
    assert captured["kwargs"]["check"] is False


def test_run_sage_reports_a_failed_script(monkeypatch):
    _fake_sage(
        monkeypatch,
        lambda command: subprocess.CompletedProcess(
            command, 2, "", "boom: bad curve\n"
        ),
    )
    with pytest.raises(FermentanylError, match="boom: bad curve"):
        run_sage("print(1)", timeout=12)


def test_run_sage_kills_a_script_that_outlives_its_timeout(monkeypatch):
    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(backends_module.shutil, "which", lambda name: "/opt/sage/sage")
    monkeypatch.setattr(backends_module.subprocess, "run", fake_run)
    with pytest.raises(AttackTimeout, match="timeout"):
        run_sage("print(1)", timeout=1)


class _FakeProcess:
    def __init__(self):
        self.terminated = False

    def terminate(self):
        self.terminated = True


def test_kill_workers_falls_back_to_terminate(monkeypatch):
    pool = type("FakePool", (), {})()
    pool._processes = {"1": _FakeProcess(), "2": _FakeProcess()}
    backends_module._kill_workers(pool)
    assert all(process.terminated for process in pool._processes.values())


def test_kill_workers_prefers_the_public_api():
    calls = []
    pool = type("FakePool", (), {"kill_workers": lambda self: calls.append(True)})()
    backends_module._kill_workers(pool)
    assert calls == [True]
