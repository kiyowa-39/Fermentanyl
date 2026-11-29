# `fermentanyl.results`

Structured records for attacks that already ran.

The attack functions keep returning bare values, so `fermentanyl.rsa.fermat_factor`
still gives you `(p, q)`. `results` is the layer above: it records which attacks
were tried, how long each took, how much the answer can be trusted, and why the
others failed.

```python
from fermentanyl.results import STRONG, AttackResult, Attempt

attempts = [
    Attempt.failed("wiener_attack", "no small d", elapsed=0.01),
    Attempt.ok("fermat_factor", (1009, 1013), confidence=STRONG, elapsed=0.02),
]

result = AttackResult.from_attempts(attempts)
result.succeeded        # True
result.attack           # 'fermat_factor'
result.value            # (1009, 1013)
result.as_dict()        # JSON-ready dict, including every attempt
```

## Confidence

| Constant | Meaning |
| --- | --- |
| `VERIFIED` (1.0) | The value was checked against the challenge data |
| `STRONG` (0.9) | Almost certainly right, not verified end to end |
| `HEURISTIC` (0.6) | A scoring heuristic picked it; a human should look |

`AttackResult.from_attempts` keeps the highest-confidence success and breaks ties
by the faster attempt. When nothing succeeded, `failure` lists every reason:

```python
AttackResult.from_attempts(attempts[:1]).failure
# 'wiener_attack: no small d'
```

## Time budgets

`Budget` combines a global deadline with a per-attack limit:

```python
from fermentanyl.errors import AttackTimeout
from fermentanyl.results import Budget

budget = Budget(total=30, per_attack=5)
budget.timeout_for()        # 5
budget.timeout_for(60)      # 5
budget.remaining()          # seconds left of the 30
```

`timeout_for` raises `AttackTimeout` once the total budget is exhausted, so a
solver can stop instead of starting an attack it cannot finish.

## Failure behavior

- `Attempt` and `AttackResult` validate themselves: a successful record needs a
  value and a positive confidence, a failed record needs a reason and no value.
  Inconsistent combinations raise `ValueError`.
- `elapsed` must be a finite non-negative number (`TypeError`/`ValueError`).
- `as_dict()` hex-encodes bytes and converts tuples to lists so the output can go
  straight into `json.dumps`.
