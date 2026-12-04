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

from . import (
    aes,
    bruteforce,
    classical,
    des,
    ecc,
    lattice,
    lfsr,
    mitm,
    prng,
    rsa,
    secretsharing,
)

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
        arguments: Pairs mapping a logical challenge field to the actual
            keyword parameter name.  Most functions already use the field name;
            this covers aliases such as ``"c" -> "ciphertext"``.

    Example:
        >>> fermat = get("fermat_factor")
        >>> fermat.category, fermat.cost, fermat.input_types
        ('rsa', 'cheap', ('n',))
        >>> fermat.available
        True
        >>> get("small_e_root").parameter("c")
        'ciphertext'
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
    arguments: tuple[tuple[str, str], ...] = ()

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
        if isinstance(self.arguments, str):
            raise TypeError(f"{self.name}: arguments must be a tuple of pairs")
        sources: set[str] = set()
        for item in self.arguments:
            if not isinstance(item, tuple) or len(item) != 2:
                raise TypeError(f"{self.name}: arguments must be (field, parameter)")
            source, target = item
            if not all(isinstance(part, str) and part for part in (source, target)):
                raise ValueError(f"{self.name}: argument names must be non-empty")
            if source not in self.input_types:
                raise ValueError(
                    f"{self.name}: argument {source!r} is not in input_types"
                )
            if source in sources:
                raise ValueError(f"{self.name}: duplicate argument mapping {source!r}")
            sources.add(source)

    def parameter(self, field: str) -> str:
        """Return the keyword parameter used for logical ``field``.

        Example:
            >>> get("hastad_broadcast").parameter("n")
            'moduli'
        """
        for source, target in self.arguments:
            if source == field:
                return target
        return field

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
            "arguments": dict(self.arguments),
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
        arguments=(("c", "ciphertext"), ("n", "modulus")),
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
        arguments=(("c", "ciphertexts"), ("n", "moduli")),
    ),
    Attack(
        name="lcg_recover",
        category="prng",
        func=prng.lcg_recover,
        summary="Recover LCG parameters from consecutive outputs.",
        input_types=("outputs",),
        cost="cheap",
        preconditions=("consecutive outputs from x[n+1] = a*x[n] + b",),
    ),
    Attack(
        name="mt19937_clone",
        category="prng",
        func=prng.mt19937_clone,
        summary="Clone Python's MT19937 from 32-bit outputs.",
        input_types=("outputs",),
        cost="cheap",
        preconditions=("624 consecutive outputs, or 1248 mid-cycle",),
    ),
    Attack(
        name="mt19937_clone_partial",
        category="prng",
        func=prng.mt19937_clone_partial,
        summary="Clone MT19937 from 31-bit or otherwise truncated outputs.",
        input_types=("outputs",),
        cost="moderate",
        preconditions=("1248 outputs with the same retained bit width",),
    ),
    Attack(
        name="mt19937_clone_z3",
        category="prng",
        func=prng.mt19937_clone_z3,
        summary="Symbolically clone MT19937 from sparse partial outputs.",
        input_types=("outputs",),
        cost="expensive",
        optional_deps=("z3",),
        preconditions=("z3-solver installed", "at least 1248 partial outputs"),
    ),
    Attack(
        name="java_random_recover",
        category="prng",
        func=prng.java_random_recover,
        summary="Recover a java.util.Random 48-bit state from nextInt outputs.",
        input_types=("outputs",),
        cost="cheap",
        preconditions=("at least two consecutive nextInt() values",),
    ),
    Attack(
        name="php_mt_rand_clone",
        category="prng",
        func=prng.php_mt_rand_clone,
        summary="Clone PHP mt_rand() from 31-bit outputs.",
        input_types=("outputs",),
        cost="moderate",
        preconditions=("1248 consecutive mt_rand() values",),
    ),
    Attack(
        name="glibc_rand_recover",
        category="prng",
        func=prng.glibc_rand_recover,
        summary="Recover glibc rand() state with z3.",
        input_types=("outputs",),
        cost="expensive",
        optional_deps=("z3",),
        preconditions=("z3-solver installed", "at least 100 outputs"),
    ),
    Attack(
        name="xorshift128plus_recover",
        category="prng",
        func=prng.xorshift128plus_recover,
        summary="Recover an xorshift128+ state with z3.",
        input_types=("outputs",),
        cost="expensive",
        optional_deps=("z3",),
        preconditions=("z3-solver installed", "at least three outputs"),
    ),
    Attack(
        name="seed_search",
        category="prng",
        func=prng.seed_search,
        summary="Brute-force a toy generator seed.",
        input_types=("generator", "outputs"),
        cost="expensive",
        preconditions=("small seed range", "outputs from a supported generator"),
        arguments=(("outputs", "observed"),),
    ),
    Attack(
        name="mask_attack",
        category="bruteforce",
        func=bruteforce.mask_attack,
        summary="Crack a digest with a hashcat-style mask.",
        input_types=("digest", "mask"),
        cost="expensive",
        preconditions=("hashcat mask syntax",),
        arguments=(("digest", "target"),),
    ),
    Attack(
        name="rule_attack",
        category="bruteforce",
        func=bruteforce.rule_attack,
        summary="Apply hashcat-style rules to a wordlist.",
        input_types=("digest", "rules", "wordlist"),
        cost="expensive",
        preconditions=("hashcat rule syntax",),
        arguments=(("digest", "target"),),
    ),
    Attack(
        name="jwt_crack",
        category="bruteforce",
        func=bruteforce.jwt_crack,
        summary="Crack an HMAC JWT secret from a wordlist or mask.",
        input_types=("token",),
        cost="moderate",
        preconditions=("HS256/HS384/HS512 token",),
    ),
    Attack(
        name="known_phi",
        category="rsa",
        func=rsa.known_phi,
        summary="Factor n from n and phi(n).",
        input_types=("n", "phi"),
        cost="cheap",
        preconditions=("phi(n) is known",),
    ),
    Attack(
        name="known_private_crt_exponent",
        category="rsa",
        func=rsa.known_private_crt_exponent,
        summary="Factor n from a leaked CRT exponent dp (or dq).",
        input_types=("n", "e", "dp"),
        cost="cheap",
        preconditions=("dp = d mod (p - 1) is known",),
    ),
    Attack(
        name="pollard_rho",
        category="rsa",
        func=rsa.pollard_rho,
        summary="Split n with Pollard's rho when a factor is small.",
        input_types=("n",),
        cost="moderate",
        preconditions=("n has a factor reachable within the iteration cap",),
    ),
    Attack(
        name="ecm_factor",
        category="rsa",
        func=rsa.ecm_factor,
        summary="Split n with python-flint's ECM engine.",
        input_types=("n",),
        cost="moderate",
        optional_deps=("flint",),
        preconditions=("python-flint installed", "n has a moderately small factor"),
    ),
    Attack(
        name="roca_detect",
        category="rsa",
        func=rsa.roca_detect,
        summary="Detect the ROCA (CVE-2017-15361) modulus fingerprint.",
        input_types=("n",),
        cost="cheap",
        preconditions=("n was generated by an affected Infineon keychain",),
    ),
    Attack(
        name="factor_with_known_bits",
        category="rsa",
        func=rsa.factor_with_known_bits,
        summary="Coppersmith factorisation from the high bits of one prime.",
        input_types=("n", "p_high", "unknown_bits"),
        cost="expensive",
        optional_deps=("fpylll",),
        preconditions=(
            "fpylll installed",
            "roughly a quarter of the prime's bits leak",
        ),
    ),
    Attack(
        name="rabin_decrypt",
        category="rsa",
        func=rsa.rabin_decrypt,
        summary="Recover all four Rabin square roots from (c, p, q).",
        input_types=("c", "p", "q"),
        cost="cheap",
        preconditions=("p and q are known primes",),
        arguments=(("c", "ciphertext"),),
    ),
    Attack(
        name="paillier_decrypt",
        category="rsa",
        func=rsa.paillier_decrypt,
        summary="Decrypt Paillier ciphertexts with (n, lam, mu).",
        input_types=("c", "n", "lam", "mu"),
        cost="cheap",
        preconditions=("Paillier private values are known",),
        arguments=(("c", "ciphertext"),),
    ),
    Attack(
        name="small_e_signature_forgery",
        category="rsa",
        func=rsa.small_e_signature_forgery,
        summary="Forge an e=3 RSA signature against a lax PKCS#1 verifier.",
        input_types=("message", "n"),
        cost="moderate",
        preconditions=("e == 3", "verifier ignores trailing bytes after the digest"),
    ),
    Attack(
        name="coppersmith",
        category="lattice",
        func=lattice.coppersmith,
        summary="Find small roots of a monic polynomial modulo a divisor of N.",
        input_types=("polynomial", "modulus", "bound"),
        cost="expensive",
        optional_deps=("fpylll",),
        preconditions=("fpylll installed", "the root is small enough for the lattice"),
    ),
    Attack(
        name="hidden_number_problem",
        category="lattice",
        func=lattice.hidden_number_problem,
        summary="Recover alpha from biased modular linear samples.",
        input_types=("samples", "modulus", "bound"),
        cost="expensive",
        optional_deps=("fpylll",),
        preconditions=("fpylll installed", "at least two samples with small errors"),
    ),
    Attack(
        name="ecdsa_biased_nonce",
        category="lattice",
        func=lattice.ecdsa_biased_nonce,
        summary="Recover an ECDSA key from nonces with a known prefix.",
        input_types=("signatures", "order", "bound"),
        cost="expensive",
        optional_deps=("fpylll",),
        preconditions=("fpylll installed", "about 4 leaked nonce bits per signature"),
    ),
    Attack(
        name="smart_attack",
        category="ecc",
        func=ecc.smart_attack,
        summary="Solve ECDLP on an anomalous curve (#E(F_p) == p).",
        input_types=("curve", "P", "Q"),
        cost="moderate",
        preconditions=("the curve order equals p",),
    ),
    Attack(
        name="mov_attack",
        category="ecc",
        func=ecc.mov_attack,
        summary="Move an ECDLP into GF(p**m) when the embedding degree is small.",
        input_types=("curve", "P", "Q"),
        cost="expensive",
        preconditions=("SageMath installed", "small embedding degree"),
    ),
    Attack(
        name="gcm_recover_hash_key",
        category="aes",
        func=aes.gcm_recover_hash_key,
        summary="Recover the GHASH key H from reused GCM nonces.",
        input_types=("records",),
        cost="expensive",
        optional_deps=("galois",),
        preconditions=("galois installed", "two messages encrypted under one nonce"),
    ),
    Attack(
        name="gcm_forge_tag",
        category="aes",
        func=aes.gcm_forge_tag,
        summary="Forge a GCM tag after nonce reuse.",
        input_types=("records", "ciphertext"),
        cost="expensive",
        optional_deps=("galois",),
        preconditions=("galois installed", "two messages encrypted under one nonce"),
    ),
    Attack(
        name="chacha20_poly1305_nonce_reuse",
        category="aes",
        func=aes.chacha20_poly1305_nonce_reuse,
        summary="Recover plaintext XOR from a reused ChaCha20-Poly1305 nonce.",
        input_types=("ciphertext1", "ciphertext2"),
        cost="cheap",
        preconditions=("two equal-length messages under one nonce",),
    ),
    Attack(
        name="many_time_pad_crib_drag",
        category="aes",
        func=aes.many_time_pad_crib_drag,
        summary="Drag a crib across many XOR-encrypted messages.",
        input_types=("ciphertexts", "crib"),
        cost="moderate",
        preconditions=("a reused one-time pad and a known plaintext fragment",),
    ),
    Attack(
        name="cbc_mac_length_extension",
        category="aes",
        func=aes.cbc_mac_length_extension,
        summary="Forge a CBC-MAC extension for unpadded fixed-length MACs.",
        input_types=("mac", "block"),
        cost="cheap",
        preconditions=("the MAC covers a single unpadded block",),
    ),
    Attack(
        name="hill_recover_key",
        category="classical",
        func=classical.hill_recover_key,
        summary="Recover a Hill matrix from a known-plaintext pair.",
        input_types=("ciphertext", "plaintext", "size"),
        cost="cheap",
        preconditions=("at least size**2 known letters", "invertible block matrix"),
        arguments=(
            ("ciphertext", "known_ciphertext"),
            ("plaintext", "known_plaintext"),
        ),
    ),
    Attack(
        name="beaufort_break",
        category="classical",
        func=classical.beaufort_break,
        summary="Break a repeating-key Beaufort cipher by frequency analysis.",
        input_types=("ciphertext",),
        cost="moderate",
        preconditions=("enough letters for column statistics",),
    ),
    Attack(
        name="berlekamp_massey",
        category="lfsr",
        func=lfsr.berlekamp_massey,
        summary="Recover the shortest linear recurrence for a bit sequence.",
        input_types=("bits",),
        cost="cheap",
        preconditions=("bits come from a linear-feedback shift register",),
    ),
    Attack(
        name="shamir_combine",
        category="secretsharing",
        func=secretsharing.shamir_combine,
        summary="Reconstruct a Shamir secret from threshold shares.",
        input_types=("prime", "shares"),
        cost="cheap",
        preconditions=("at least threshold distinct shares",),
    ),
    Attack(
        name="double_des_mitm",
        category="des",
        func=des.double_des_mitm,
        summary="Recover a double-DES key pair with meet-in-the-middle.",
        input_types=("ciphertext", "keys", "plaintext"),
        cost="expensive",
        preconditions=("one known 8-byte block", "a restricted candidate key set"),
    ),
    Attack(
        name="triple_des_mitm_known_middle",
        category="des",
        func=des.triple_des_mitm_known_middle,
        summary="Recover the outer keys of 3DES when the middle key leaks.",
        input_types=("ciphertext", "keys", "middle_key", "plaintext"),
        cost="expensive",
        preconditions=("one known 8-byte block", "the middle 3DES key is known"),
    ),
    Attack(
        name="subset_sum_mitm",
        category="mitm",
        func=mitm.subset_sum_mitm,
        summary="Solve a small subset-sum instance by meet-in-the-middle.",
        input_types=("target", "values"),
        cost="moderate",
        preconditions=("the split search fits in memory",),
    ),
    Attack(
        name="meet_in_the_middle_xor",
        category="mitm",
        func=mitm.meet_in_the_middle_xor,
        summary="Split an XOR key into two candidate lists and match halves.",
        input_types=("left_candidates", "right_candidates", "target"),
        cost="cheap",
        preconditions=("two restricted candidate key sets",),
    ),
)


def attacks() -> tuple[Attack, ...]:
    """Every registered attack, in declaration order.

    Example:
        >>> len(attacks())
        44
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
        >>> categories()[:4]
        ('aes', 'bruteforce', 'classical', 'des')
        >>> "secretsharing" in categories()
        True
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
        ['fermat_factor', 'pollard_rho', 'ecm_factor', 'roca_detect']
        >>> [a.name for a in select(attacks(), inputs=["n", "e"], max_cost="cheap")]
        ['fermat_factor', 'wiener_attack', 'roca_detect']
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
        >>> [a.name for a in find(inputs=["n"], max_cost="cheap")]
        ['fermat_factor', 'roca_detect']
        >>> [attack.name for attack in find(category="ecc")]
        ['smart_attack', 'mov_attack']
    """
    return select(ATTACKS, **kwargs)
