"""Recover a small private exponent with the Boneh-Durfee lattice attack."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import rsa


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    n, e, c = int(data["n"]), int(data["e"]), int(data["c"])
    d = rsa.boneh_durfee(n, e)
    message = pow(c, d, n)
    return message.to_bytes((message.bit_length() + 7) // 8, "big").decode()
