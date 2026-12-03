"""Factor a ROCA modulus from its leaked generator residue with Coppersmith."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import lattice, rsa


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    n, e, c = int(data["n"]), int(data["e"]), int(data["c"])
    modulus = int(data["M"])
    residue = int(data["residue"])
    bound = 1 << int(data["bound_bits"])
    if not rsa.roca_detect(n):
        raise ValueError("the modulus does not carry the ROCA fingerprint")

    # p = M*k + residue, so k is a small root of x + residue/M modulo p.
    polynomial = [(residue * pow(modulus, -1, n)) % n, 1]
    roots = lattice.coppersmith(polynomial, n, bound, beta=0.5, m=6, t=6)
    for root in roots:
        candidate = residue + modulus * root
        if 1 < candidate < n and n % candidate == 0:
            p, q = candidate, n // candidate
            d = pow(e, -1, (p - 1) * (q - 1))
            message = pow(c, d, n)
            return message.to_bytes((message.bit_length() + 7) // 8, "big").decode()
    raise ValueError("Coppersmith did not recover the ROCA prime")
