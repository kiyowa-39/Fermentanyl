# `fermentanyl.diagnostics`

Runtime information for bug reports, CI and the `ferm doctor` command. The
module never imports an optional dependency: availability is checked with
`importlib.util.find_spec` (or `shutil.which` for Sage).

```python
from fermentanyl import diagnostics

report = diagnostics.diagnose()
report.version          # package version
report.python           # '3.12.4'
report.ok               # both required dependencies import
report.native           # optional C++ seed-search extension loaded
report.corpus           # {'path': ..., 'cases': 31, 'categories': [...]}

for dependency in report.dependencies:
    print(dependency.name, dependency.required, dependency.available)
```

`diagnostics.dependencies()` returns the required `pycryptodome` and `sympy`
entries first, followed by the optional accelerators (`gmpy2`, `fpylll`,
`flint`, `z3`, `sage`). Each `Dependency` carries the install hint used by the
CLI:

```python
>>> [item.name for item in diagnostics.dependencies()][:2]
['pycryptodome', 'sympy']
>>> diagnostics.Dependency("sys", "sys", "stdlib", "").available
True
```

`report.missing()` lists unavailable dependencies; `missing(required_only=True)`
restricts the result to the two hard dependencies. `report.as_dict()` is
JSON-safe and is what `ferm doctor --json` prints.

```bash
ferm doctor
ferm doctor --json
```
