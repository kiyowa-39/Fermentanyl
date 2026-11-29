"""Declarative catalogue of the attacks this package ships.

A registry entry is metadata, not behaviour.  The attack function stays a plain
module-level callable so it can be pickled into a worker process for a timeout
or a parallel sweep, and the metadata lets the solver pick cheap attacks first
and skip the ones whose preconditions or optional dependencies are missing.

Example:
    >>> [attack.name for attack in find(category="rsa", max_cost="cheap")][:3]
    ['fermat_factor', 'wiener_attack', 'small_e_root']
"""

from __future__ import annotations

import importlib.util
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from . import rsa

__all__ = [
    "COSTS",
    "Attack",
    "attacks",
    "categories",
    "find",
    "get",
    "select",
]

COSTS = ("cheap", "moderate", "expensive")
"""Allowed values for :attr:`Attack.cost`, ordered cheapest first."""

_COST_RANK = {name: rank for rank, name in enumerate(COSTS)}


@dataclass(frozen=True, slots=True)
class Attack:
    """Metadata for one attack function.

    Args:
        name: Unique registry name, normally the function name.
        category: Module-level domain, e.g. ``"rsa"`` or ``"ecc"``.
        func: The attack itself; must be a module-level callable so it can be
            pickled into a worker process.
        summary: One-line description used by ``fermentanyl.cli --explain``.
        input_types: Logical challenge fields the attack consumes (``"n"``,
            ``"e"``, ``"c"``, ...).  For list-valued inputs such as Håstad's
            ciphertexts the field name is ``"c"``.
        cost: ``"cheap"``, ``"moderate"`` or ``"expensive"``.
        optional_deps: Importable module names that must be installed, e.g.
            ``("fpylll",)``.
        preconditions: Human-readable notes on when the attack can work.
        needs_oracle: ``True`` when the attack needs a live callback.  The
            solver skips those because it cannot build one on its own.

    Example:
        >>> fermat = get("fermat_factor")
        >>> fermat.category, fermat.cost, fermat.input_types
        ('rsa', 'cheap', ('n',))
        >>> fermat.available
        True
    """

    name: str
    category: str
    func: Callable[..., Any]
    summary: str
    input_types: tuple[str, ...]
    cost: str = "moderate"
    optional_deps: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    needs_oracle: bool = False

    def __post_init__(self) -> None:
        if not self.name or not isinstance(self.name, str):
            raise ValueError("attack name must be a non-empty string")
        if not self.category or not isinstance(self.category, str):
            raise ValueError(f"{self.name}: category must be a non-empty string")
        if not callable(self.func):
            raise TypeError(f"{self.name}: func must be callable")
        if self.cost not in _COST_RANK:
            raise ValueError(
                f"{self.name}: cost must be one of {list(COSTS)}, got {self.cost!r}"
            )
        if not self.input_types:
            raise ValueError(f"{self.name}: input_types must not be empty")
        if isinstance(self.optional_deps, str) or isinstance(self.input_types, str):
            raise TypeError(f"{self.name}: use tuples, not bare strings")

    @property
    def cost_rank(self) -> int:
        """Numeric rank of :attr:`cost` (0 is cheapest)."""
        return _COST_RANK[self.cost]

    @property
    def missing_deps(self) -> tuple[str, ...]:
        """Optional dependencies that are not importable right now."""
        return tuple(dep for dep in self.optional_deps if not _module_available(dep))

    @property
    def available(self) -> bool:
        """``True`` when every optional dependency is installed."""
        return not self.missing_deps

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable description (without the callable).

        Example:
            >>> get("wiener_attack").as_dict()["needs_oracle"]
            False
        """
        return {
            "name": self.name,
            "category": self.category,
            "summary": self.summary,
            "input_types": list(self.input_types),
            "cost": self.cost,
            "optional_deps": list(self.optional_deps),
            "preconditions": list(self.preconditions),
            "needs_oracle": self.needs_oracle,
            "available": self.available,
        }


def _module_available(name: str) -> bool:
    """Is ``name`` importable, without importing it?"""
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):  # pragma: no cover - broken installations
        return False


ATTACKS: tuple[Attack, ...] = (
    Attack(
        name="fermat_factor",
        category="rsa",
        func=rsa.fermat_factor,
        summary="Factor n when the two primes are close together.",
        input_types=("n",),
        cost="cheap",
        preconditions=("n = p*q with |p - q| small",),
    ),
    Attack(
        name="wiener_attack",
        category="rsa",
        func=rsa.wiener_attack,
        summary="Recover a small private exponent d from (e, n).",
        input_types=("e", "n"),
        cost="cheap",
        preconditions=("d < n**0.25 / 3",),
    ),
    Attack(
        name="small_e_root",
        category="rsa",
        func=rsa.small_e_root,
        summary="Take an exact e-th root when m**e never wrapped the modulus.",
        input_types=("c", "e", "n"),
        cost="cheap",
        preconditions=("m**e < n",),
    ),
    Attack(
        name="common_modulus_attack",
        category="rsa",
        func=rsa.common_modulus_attack,
        summary="Recover m from two ciphertexts under one modulus.",
        input_types=("c1", "e1", "c2", "e2", "n"),
        cost="cheap",
        preconditions=("gcd(e1, e2) == 1", "ciphertexts are invertible mod n"),
    ),
    Attack(
        name="hastad_broadcast",
        category="rsa",
        func=rsa.hastad_broadcast,
        summary="Hastad broadcast attack across e pairwise-coprime moduli.",
        input_types=("c", "e", "n"),
        cost="moderate",
        preconditions=("at least e ciphertexts", "pairwise-coprime moduli"),
    ),
)


def attacks() -> tuple[Attack, ...]:
    """Every registered attack, in declaration order.

    Example:
        >>> len(attacks())
        5
    """
    return ATTACKS


def get(name: str) -> Attack:
    """Look up one attack by name.

    Raises:
        ValueError: if no attack has that name.

    Example:
        >>> get("small_e_root").input_types
        ('c', 'e', 'n')
    """
    for attack in ATTACKS:
        if attack.name == name:
            return attack
    known = ", ".join(item.name for item in ATTACKS)
    raise ValueError(f"unknown attack {name!r}; known attacks: {known}")


def categories() -> tuple[str, ...]:
    """Sorted category names present in the catalogue.

    Example:
        >>> categories()
        ('rsa',)
    """
    return tuple(sorted({attack.category for attack in ATTACKS}))


def select(
    catalog: Iterable[Attack],
    *,
    category: str | None = None,
    inputs: Sequence[str] | None = None,
    max_cost: str | None = None,
    include_oracles: bool = False,
    available_only: bool = False,
) -> list[Attack]:
    """Filter an arbitrary catalogue, keeping declaration order.

    Args:
        catalog: Attacks to filter, normally :func:`attacks`.
        category: Keep only this category.
        inputs: Keep attacks whose ``input_types`` are all present here.
        max_cost: Keep attacks no more expensive than this cost.
        include_oracles: Keep callback-driven attacks (skipped by default).
        available_only: Drop attacks with missing optional dependencies.

    Returns:
        The matching attacks.

    Raises:
        ValueError: if ``max_cost`` is not a known cost.

    Example:
        >>> [a.name for a in select(attacks(), inputs=["n"])]
        ['fermat_factor']
        >>> [a.name for a in select(attacks(), inputs=["n", "e"], max_cost="cheap")]
        ['fermat_factor', 'wiener_attack']
    """
    if max_cost is not None and max_cost not in _COST_RANK:
        raise ValueError(f"max_cost must be one of {list(COSTS)}, got {max_cost!r}")
    wanted = set(inputs) if inputs is not None else None
    chosen: list[Attack] = []
    for attack in catalog:
        if category is not None and attack.category != category:
            continue
        if not include_oracles and attack.needs_oracle:
            continue
        if max_cost is not None and attack.cost_rank > _COST_RANK[max_cost]:
            continue
        if wanted is not None and not set(attack.input_types) <= wanted:
            continue
        if available_only and not attack.available:
            continue
        chosen.append(attack)
    return chosen


def find(**kwargs: Any) -> list[Attack]:
    """Filter the built-in catalogue; shorthand for ``select(attacks(), ...)``.

    Accepts the same keyword arguments as :func:`select`.

    Example:
        >>> [a.name for a in find(inputs=["c", "e", "n"])]
        ['fermat_factor', 'wiener_attack', 'small_e_root', 'hastad_broadcast']
        >>> find(category="ecc")
        []
    """
    return select(ATTACKS, **kwargs)
