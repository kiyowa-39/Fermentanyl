"""fermentanyl - a CTF-oriented crypto toolkit."""

from __future__ import annotations

__version__ = "0.1.0"

from . import aes, classical, dh, ecc, hashes, numtheory, prng, rsa, utils
from .errors import (
    AttackNotApplicable,
    FermentanylError,
    MissingDependencyError,
    OracleError,
)
from .solve import auto_solve, solve

__all__ = [
    "AttackNotApplicable",
    "FermentanylError",
    "MissingDependencyError",
    "OracleError",
    "__version__",
    "aes",
    "auto_solve",
    "classical",
    "dh",
    "ecc",
    "hashes",
    "numtheory",
    "prng",
    "rsa",
    "solve",
    "utils",
]
