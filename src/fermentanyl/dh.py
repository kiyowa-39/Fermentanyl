"""Diffie-Hellman, ElGamal and small-subgroup attacks over prime fields."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Sequence

from .errors import OracleError
from .numtheory import crt, modinv, pohlig_hellman

__all__ = [
    "dh_shared_secret",
    "dh_small_subgroup_attack",
    "elgamal_decrypt",
    "elgamal_encrypt",
]


def dh_shared_secret(private_key: int, peer_public: int, modulus: int) -> int:
    """Compute a Diffie-Hellman shared secret ``peer_public**private_key mod p``.

    Args:
        private_key: Local secret exponent.
        peer_public: Peer's public value.
        modulus: Prime modulus.

    Returns:
        The shared secret integer.

    Raises:
        ValueError: if ``modulus <= 1`` or ``peer_public`` is out of range.

    Example:
        >>> p, g, a, b = 23, 5, 6, 15
        >>> A, B = pow(g, a, p), pow(g, b, p)
        >>> dh_shared_secret(a, B, p) == dh_shared_secret(b, A, p)
        True
    """
    if modulus <= 1:
        raise ValueError("modulus must be greater than 1")
    if not 1 <= peer_public < modulus:
        raise ValueError("peer_public must be in [1, modulus)")
    return pow(peer_public, private_key, modulus)


def elgamal_encrypt(
    message: int,
    public_key: int,
    p: int,
    g: int,
    *,
    k: int | None = None,
) -> tuple[int, int]:
    """Encrypt an integer with ElGamal.

    Args:
        message: Plaintext integer in ``[0, p)``.
        public_key: Recipient public value ``g**x mod p``.
        p: Prime modulus.
        g: Generator.
        k: Optional ephemeral exponent (useful for tests or nonce-reuse demos).

    Returns:
        ``(c1, c2)`` with ``c1 = g**k mod p`` and
        ``c2 = message * public_key**k mod p``.

    Raises:
        ValueError: if the message or key parameters are out of range.

    Example:
        >>> p, g, x = 23, 5, 6
        >>> y = pow(g, x, p)
        >>> c1, c2 = elgamal_encrypt(7, y, p, g, k=3)
        >>> elgamal_decrypt(c1, c2, x, p)
        7
    """
    if p <= 2:
        raise ValueError("p must be an odd prime greater than 2")
    if not 0 <= message < p:
        raise ValueError("message must be in [0, p)")
    if not 1 < g < p:
        raise ValueError("g must be in (1, p)")
    if not 1 < public_key < p:
        raise ValueError("public_key must be in (1, p)")
    nonce = secrets.randbelow(p - 2) + 1 if k is None else k
    if not 1 <= nonce < p - 1:
        raise ValueError("k must be in [1, p - 2]")
    return pow(g, nonce, p), message * pow(public_key, nonce, p) % p


def elgamal_decrypt(c1: int, c2: int, private_key: int, p: int) -> int:
    """Decrypt an ElGamal ``(c1, c2)`` pair.

    Raises:
        ValueError: if the shared secret is not invertible modulo ``p``.

    Example:
        >>> p, g, x = 23, 5, 6
        >>> c1, c2 = elgamal_encrypt(7, pow(g, x, p), p, g, k=3)
        >>> elgamal_decrypt(c1, c2, x, p)
        7
    """
    shared = pow(c1, private_key, p)
    return c2 * modinv(shared, p) % p


def dh_small_subgroup_attack(
    oracle: Callable[[int], int],
    generators: Sequence[tuple[int, int]],
    modulus: int,
) -> tuple[int, int]:
    """Recover a Diffie-Hellman exponent from small-subgroup responses.

    ``oracle(element)`` should return ``element**d mod p`` for the secret
    exponent ``d``.  Each generator must have small/smooth order so its
    discrete log is feasible.

    Args:
        oracle: Callback computing ``element**d mod p``.
        generators: Sequence of ``(element, order)`` pairs.
        modulus: Prime modulus ``p``.

    Returns:
        ``(d_mod_m, m)`` where ``d == d_mod_m (mod m)``.

    Raises:
        ValueError: if ``modulus <= 1`` or ``generators`` is empty.
        OracleError: if the callback fails or returns a non-integer.
        AttackNotApplicable: if a subgroup discrete log fails.

    Example:
        >>> p, d = 23, 5
        >>> dh_small_subgroup_attack(lambda e: pow(e, d, p), [(22, 2), (2, 11)], p)
        (5, 22)
    """
    if modulus <= 1:
        raise ValueError("modulus must be greater than 1")
    if not generators:
        raise ValueError("at least one (element, order) generator is required")

    residues: list[int] = []
    moduli: list[int] = []
    for element, order in generators:
        if order <= 0:
            raise ValueError("generator orders must be positive")
        try:
            response = oracle(element)
        except Exception as exc:
            raise OracleError(
                f"small-subgroup oracle failed on {element}: {exc}"
            ) from exc
        if not isinstance(response, int):
            raise OracleError(
                f"oracle must return an int, got {type(response).__name__}"
            )
        residues.append(pohlig_hellman(element, response, modulus, order=order))
        moduli.append(order)
    return crt(residues, moduli)
