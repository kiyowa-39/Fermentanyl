# `fermentanyl.backends`

Optional accelerators, hard timeouts and the SageMath bridge.

Nothing here is imported at package import time. `load()` imports a backend on
demand and turns a missing package into `MissingDependencyError` carrying the
install command.

```python
from fermentanyl.backends import available, has, load

has("python")        # True
has("fpylll")        # False without the extra
available()          # ('python',) or ('python', 'gmpy2', ...)
load("gmpy2")        # module, or MissingDependencyError
```

| Backend | Install | Used for |
| --- | --- | --- |
| `python` | always available | pure-Python fallbacks |
| `gmpy2` | `pip install "fermentanyl[fast]"` | faster big-int roots and modpow |
| `fpylll` | `pip install "fermentanyl[lattice]"` | lattice reduction |
| `flint` | `pip install python-flint` | ECM-style factoring |
| `z3` | `pip install "fermentanyl[symbolic]"` | glibc/xorshift/MT state recovery |
| `sage` | SageMath on `PATH` | curve and lattice helpers in a subprocess |

## Timeouts use processes

Threads cannot be interrupted, so `run_with_timeout` runs the callable in a
worker process and kills the worker when the deadline passes:

```python
from fermentanyl.backends import run_with_timeout

run_with_timeout(pow, 2, 10, 1000, timeout=30)   # 24
```

`map_parallel` does the same for a batch, preserving input order:

```python
from fermentanyl.backends import map_parallel

map_parallel(len, ["a", "bb", "ccc"])   # [1, 2, 3]
```

Both require a **module-level** callable, because the callable is pickled by
reference. Lambdas, closures and locally defined functions raise `ValueError`
with a hint. A task that outlives its deadline raises `AttackTimeout`, and the
worker is terminated rather than left running.

## Sage subprocess

`run_sage` writes a script to a temporary directory and executes
`[sage, script, *params]` with `shell=False`. Challenge data travels as integer
command-line arguments, never as code:

```python
script = """
import sys
n = ZZ(sys.argv[1])
print(factor(n))
"""
run_sage(script, params=(1009 * 1013,), timeout=60)
```

Rules enforced by the helper:

- `timeout` is mandatory and must be positive.
- `params` must be integers; strings, floats and `True`/`False` raise `TypeError`.
- A missing `sage` binary raises `MissingDependencyError`.
- A non-zero exit raises `FermentanylError` with the last stderr line.

## Failure behavior

| Situation | Result |
| --- | --- |
| Unknown backend name | `ValueError` listing the known backends |
| Backend without an importable module (`python`, `sage`) | `ValueError` pointing at `run_sage()` / the pure-Python path |
| Optional package missing | `MissingDependencyError` with the install command |
| Deadline passed | `AttackTimeout`; the worker is killed |
| Unpicklable callable or argument | `ValueError` with a "module-level callables" hint |
| Attack raised | the original exception, unchanged |
