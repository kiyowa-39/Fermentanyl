# `fermentanyl.errors`

All exceptions raised deliberately by the library derive from
`FermentanylError`, so callers can catch the whole family without swallowing
unrelated bugs.

```python
from fermentanyl.errors import AttackNotApplicable, FermentanylError

try:
    rsa.small_e_root(ciphertext, e=3)
except AttackNotApplicable:
    ...  # the ciphertext wrapped around the modulus
```

| Exception | Base classes | Meaning |
| --- | --- | --- |
| `FermentanylError` | `Exception` | Base class for every library-specific error. |
| `AttackNotApplicable` | `FermentanylError`, `ValueError` | The attack's preconditions do not hold for the supplied inputs. |
| `OracleError` | `FermentanylError` | An oracle callback returned something unusable or contradicted itself. |
| `MissingDependencyError` | `FermentanylError`, `ImportError` | An optional dependency is needed; the message includes the install hint. |
| `AttackTimeout` | `FermentanylError`, `TimeoutError` | An attack, budget or backend call exceeded its allotted time. |

The multiple inheritance keeps compatibility with callers that already catch
`ValueError`, `ImportError` or `TimeoutError`. The CLI maps these failures to
exit status `2` and prints a grape-branded error line; attack sweeps record
`MissingDependencyError` as a skipped attempt instead of aborting.

## Conventions

- Input validation raises `ValueError` or `TypeError`; recoverable attack
  preconditions raise `AttackNotApplicable`.
- Optional dependencies are imported lazily and raise
  `MissingDependencyError` with the relevant extra, for example
  `pip install fermentanyl[lattice]`.
- Oracles are ordinary callables. Exceptions from an oracle are wrapped in
  `OracleError` when the attack can continue meaningfully.
- Time limits raise `AttackTimeout`; the process-based backend terminates the
  worker before raising it.
