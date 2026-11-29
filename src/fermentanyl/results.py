"""Structured attack outcomes: what ran, what it found and how sure we are.

The attack modules keep returning bare values (``int``, ``bytes``, ``(p, q)``)
so a challenge script stays short.  This module wraps those values in records
for the solver, the CLI and anything that wants to explain which attacks were
tried and why the others failed.

Example:
    >>> attempt = Attempt.ok("fermat_factor", (1009, 1013), elapsed=0.001)
    >>> result = AttackResult.from_attempts([attempt])
    >>> result.succeeded, result.attack, result.value
    (True, 'fermat_factor', (1009, 1013))
"""

from __future__ import annotations

import math
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .errors import AttackTimeout

__all__ = [
    "HEURISTIC",
    "STRONG",
    "VERIFIED",
    "AttackResult",
    "Attempt",
    "Budget",
]

# Confidence values used by the built-in attacks.
VERIFIED = 1.0
"""The result was checked against the challenge data (for example ``p*q == n``)."""

STRONG = 0.9
"""The result is almost certainly right but was not verified end to end."""

HEURISTIC = 0.6
"""A scoring heuristic picked this result; a human should glance at it."""

_STATUSES = frozenset({"succeeded", "failed", "skipped"})


def _check_number(name: str, value: float, *, maximum: float | None = None) -> None:
    if not isinstance(value, int | float) or isinstance(value, bool):
        raise TypeError(f"{name} must be a number, got {type(value).__name__}")
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be at most {maximum:g}, got {value!r}")


@dataclass(frozen=True, slots=True)
class Attempt:
    """One attack run: the value it produced, or the reason it did not.

    Args:
        attack: Registry name of the attack, e.g. ``"fermat_factor"``.
        status: ``"succeeded"``, ``"failed"`` or ``"skipped"``.
        elapsed: Wall-clock seconds spent in the attack.
        value: Plain return value of the attack function when it succeeded.
        confidence: How much the caller trusts ``value``, in ``[0, 1]``.
        failure: Why the attempt did not succeed (required unless it did).

    Example:
        >>> Attempt.failed("wiener_attack", "d is too large", elapsed=0.002).failure
        'd is too large'
        >>> Attempt.ok("small_e_root", 42).confidence
        1.0
        >>> Attempt.not_run("boneh_durfee", "fpylll is missing").skipped
        True
    """

    attack: str
    status: str
    elapsed: float = 0.0
    value: Any = None
    confidence: float = 0.0
    failure: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.attack, str) or not self.attack:
            raise ValueError("attack must be a non-empty string")
        if self.status not in _STATUSES:
            raise ValueError(
                f"status must be one of {sorted(_STATUSES)}, got {self.status!r}"
            )
        _check_number("elapsed", self.elapsed)
        _check_number("confidence", self.confidence, maximum=1.0)
        if self.succeeded:
            if self.value is None:
                raise ValueError("a successful attempt must carry a value")
            if self.failure is not None:
                raise ValueError("a successful attempt cannot also report a failure")
            if self.confidence <= 0:
                raise ValueError("a successful attempt needs a positive confidence")
        else:
            if self.value is not None:
                raise ValueError(f"a {self.status} attempt cannot carry a value")
            if not self.failure:
                raise ValueError(f"a {self.status} attempt must explain itself")
            if self.confidence:
                raise ValueError(f"a {self.status} attempt must not claim confidence")

    @property
    def succeeded(self) -> bool:
        """``True`` when the attack produced a value."""
        return self.status == "succeeded"

    @property
    def skipped(self) -> bool:
        """``True`` when preconditions or missing dependencies stopped the attack."""
        return self.status == "skipped"

    @classmethod
    def ok(
        cls,
        attack: str,
        value: Any,
        *,
        elapsed: float = 0.0,
        confidence: float = VERIFIED,
    ) -> Attempt:
        """Build a successful attempt."""
        return cls(
            attack=attack,
            status="succeeded",
            elapsed=elapsed,
            value=value,
            confidence=confidence,
        )

    @classmethod
    def failed(cls, attack: str, reason: str, *, elapsed: float = 0.0) -> Attempt:
        """Build an attempt that ran and found nothing."""
        return cls(attack=attack, status="failed", elapsed=elapsed, failure=reason)

    @classmethod
    def not_run(cls, attack: str, reason: str, *, elapsed: float = 0.0) -> Attempt:
        """Build an attempt that never ran (missing dependency, bad preconditions)."""
        return cls(attack=attack, status="skipped", elapsed=elapsed, failure=reason)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable summary.

        Example:
            >>> Attempt.ok("fermat_factor", (1009, 1013)).as_dict()["value"]
            [1009, 1013]
        """
        return {
            "attack": self.attack,
            "status": self.status,
            "elapsed": round(self.elapsed, 6),
            "confidence": self.confidence,
            "value": _jsonable(self.value),
            "failure": self.failure,
        }


@dataclass(frozen=True, slots=True)
class AttackResult:
    """The outcome of one or more attempts.

    Args:
        value: The winning value, or ``None`` when nothing worked.
        attack: Registry name of the winning attack, or ``None``.
        tried: Every attempt in the order it ran.
        confidence: Confidence in ``value``.
        elapsed: Total wall-clock seconds for the whole run.
        failure: Human-readable summary when nothing worked.

    Example:
        >>> attempts = [
        ...     Attempt.failed("wiener_attack", "no small d"),
        ...     Attempt.ok("fermat_factor", (1009, 1013), confidence=STRONG),
        ... ]
        >>> result = AttackResult.from_attempts(attempts)
        >>> result.value, result.attack
        ((1009, 1013), 'fermat_factor')
    """

    value: Any = None
    attack: str | None = None
    tried: tuple[Attempt, ...] = ()
    confidence: float = 0.0
    elapsed: float = 0.0
    failure: str | None = None

    def __post_init__(self) -> None:
        _check_number("elapsed", self.elapsed)
        _check_number("confidence", self.confidence, maximum=1.0)
        if self.succeeded:
            if self.value is None:
                raise ValueError("a successful result must carry a value")
            if not self.attack:
                raise ValueError("a successful result must name its attack")
            if self.failure is not None:
                raise ValueError("a successful result cannot also report a failure")
            if self.confidence <= 0:
                raise ValueError("a successful result needs a positive confidence")
        else:
            if self.value is not None:
                raise ValueError("a failed result cannot carry a value")
            if self.attack is not None:
                raise ValueError("a failed result cannot name a winning attack")
            if not self.failure:
                raise ValueError("a failed result must explain itself")

    @property
    def succeeded(self) -> bool:
        """``True`` when an attack produced a value."""
        return self.attack is not None and self.value is not None

    @classmethod
    def from_attempts(
        cls,
        attempts: Iterable[Attempt],
        *,
        elapsed: float | None = None,
    ) -> AttackResult:
        """Collapse attempts into one result, preferring the most confident win.

        Args:
            attempts: Attempts in the order they ran.
            elapsed: Total seconds; defaults to the sum of the attempts.

        Returns:
            A successful result for the highest-confidence success, otherwise a
            failed result whose ``failure`` lists every attempt's reason.

        Example:
            >>> AttackResult.from_attempts([]).failure
            'no attacks were tried'
        """
        tried = tuple(attempts)
        total = elapsed if elapsed is not None else sum(item.elapsed for item in tried)
        successes = [item for item in tried if item.succeeded]
        if successes:
            best = max(successes, key=lambda item: (item.confidence, -item.elapsed))
            return cls(
                value=best.value,
                attack=best.attack,
                tried=tried,
                confidence=best.confidence,
                elapsed=total,
            )
        reasons = "; ".join(f"{item.attack}: {item.failure}" for item in tried)
        return cls(
            tried=tried, elapsed=total, failure=reasons or "no attacks were tried"
        )

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable summary, including every attempt.

        Example:
            >>> AttackResult.from_attempts(
            ...     [Attempt.ok("small_e_root", 42)]
            ... ).as_dict()["attack"]
            'small_e_root'
        """
        return {
            "attack": self.attack,
            "value": _jsonable(self.value),
            "confidence": self.confidence,
            "elapsed": round(self.elapsed, 6),
            "failure": self.failure,
            "tried": [item.as_dict() for item in self.tried],
        }


@dataclass
class Budget:
    """A global time budget plus a per-attack limit.

    Args:
        total: Seconds available for the whole run (``None`` for unlimited).
        per_attack: Seconds any single attack may take (``None`` for unlimited).

    Example:
        >>> budget = Budget(total=10, per_attack=2)
        >>> budget.timeout_for()
        2
        >>> Budget().timeout_for() is None
        True
    """

    total: float | None = None
    per_attack: float | None = None
    _started: float = field(default_factory=time.monotonic, repr=False)

    def __post_init__(self) -> None:
        for name, value in (("total", self.total), ("per_attack", self.per_attack)):
            if value is None:
                continue
            _check_number(name, value)
            if value == 0:
                raise ValueError(f"{name} must be positive, got 0")

    def elapsed(self) -> float:
        """Seconds since the budget was created."""
        return time.monotonic() - self._started

    def remaining(self) -> float | None:
        """Seconds left, or ``None`` when the budget is unlimited."""
        if self.total is None:
            return None
        return max(0.0, self.total - self.elapsed())

    def expired(self) -> bool:
        """``True`` once the total budget is used up."""
        remaining = self.remaining()
        return remaining is not None and remaining <= 0

    def timeout_for(self, default: float | None = None) -> float | None:
        """The tightest applicable timeout.

        Args:
            default: Fallback when neither the budget nor ``per_attack`` is set.

        Returns:
            The smallest of ``per_attack``, the remaining total and ``default``.

        Raises:
            AttackTimeout: if the total budget is already exhausted.

        Example:
            >>> Budget(total=1, per_attack=5).timeout_for(3) <= 1
            True
        """
        if self.expired():
            raise AttackTimeout("the time budget is exhausted")
        limits = [
            value for value in (self.per_attack, self.remaining(), default) if value
        ]
        return min(limits) if limits else None


def _jsonable(value: Any) -> Any:
    """Convert a value into something ``json.dumps`` accepts."""
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    if isinstance(value, tuple | list):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if value is None or isinstance(value, int | float | str | bool):
        return value
    return repr(value)
