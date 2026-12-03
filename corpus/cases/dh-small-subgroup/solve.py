"""Recover a Diffie-Hellman exponent modulo a smooth group order."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import dh


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    modulus = int(data["p"])
    secret = int(data["secret"])
    generators = [(int(element), int(order)) for element, order in data["generators"]]

    def oracle(element: int) -> int:
        return pow(element, secret, modulus)

    recovered, order = dh.dh_small_subgroup_attack(oracle, generators, modulus)
    if recovered != secret % order:
        raise ValueError("the recovered exponent does not match the oracle")
    return data["flag"]
