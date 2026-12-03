"""fermentanyl - a CTF-oriented crypto toolkit."""

from __future__ import annotations

__version__ = "0.2.0"

from . import (
    aes,
    backends,
    bruteforce,
    classical,
    cli,
    corpus,
    decoders,
    des,
    dh,
    ecc,
    extract,
    flags,
    hashes,
    lattice,
    lfsr,
    mitm,
    numtheory,
    prng,
    registry,
    results,
    rsa,
    secretsharing,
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
    "corpus",
    "decoders",
    "des",
    "dh",
    "ecc",
    "extract",
    "flags",
    "hashes",
    "lattice",
    "lfsr",
    "mitm",
    "numtheory",
    "prng",
    "registry",
    "results",
    "rsa",
    "secretsharing",
    "solve",
    "utils",
]
