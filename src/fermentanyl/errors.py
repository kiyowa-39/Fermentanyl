"""Exceptions shared by the fermentanyl modules."""

__all__ = [
    "AttackNotApplicable",
    "AttackTimeout",
    "FermentanylError",
    "MissingDependencyError",
    "OracleError",
]


class FermentanylError(Exception):
    """Base class for errors raised by this library."""


class AttackNotApplicable(FermentanylError, ValueError):
    """The attack's preconditions do not hold for the supplied inputs."""


class OracleError(FermentanylError):
    """An oracle callback returned something unusable or contradicted itself."""


class MissingDependencyError(FermentanylError, ImportError):
    """An optional dependency is needed for the requested operation."""


class AttackTimeout(FermentanylError, TimeoutError):
    """An attack, budget or backend call exceeded its allotted time."""
