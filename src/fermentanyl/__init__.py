"""fermentanyl - a CTF-oriented crypto toolkit."""

from __future__ import annotations

__version__ = "0.2.0"

from . import (
    aes,
    backends,
    bruteforce,
    classical,
    cli,
    decoders,
    dh,
    ecc,
    extract,
    flags,
    hashes,
    lattice,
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
from .solve import auto_solve, classify, solve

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
    "bruteforce",
    "classical",
    "classify",
    "cli",
    "decoders",
    "dh",
    "ecc",
    "extract",
    "flags",
    "hashes",
    "lattice",
    "numtheory",
    "prng",
    "registry",
    "results",
    "rsa",
    "solve",
    "utils",
]
