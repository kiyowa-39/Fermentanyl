"""fermentanyl - a CTF-oriented crypto toolkit."""

from __future__ import annotations

__version__ = "0.1.0"

from . import (
    aes,
    backends,
    classical,
    dh,
    ecc,
    hashes,
    numtheory,
    prng,
    registry,
    results,
    rsa,
    utils,
)
from .errors import (
    AttackNotApplicable,
    AttackTimeout,
    FermentanylError,
    MissingDependencyError,
    OracleError,
)
from .solve import auto_solve, solve

__all__ = [
    "AttackNotApplicable",
    "AttackTimeout",
    "FermentanylError",
    "MissingDependencyError",
    "OracleError",
    "__version__",
    "aes",
    "auto_solve",
    "backends",
    "classical",
    "dh",
    "ecc",
    "hashes",
    "numtheory",
    "prng",
    "registry",
    "results",
    "rsa",
    "solve",
    "utils",
]
