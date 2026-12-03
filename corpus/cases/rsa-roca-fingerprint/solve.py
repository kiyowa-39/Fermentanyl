"""Classify moduli with the ROCA fingerprint and read the flag from the bits."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import rsa


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    bits = "".join(
        "1" if rsa.roca_detect(int(modulus)) else "0" for modulus in data["moduli"]
    )
    return f"flag{{roca_fingerprint_{bits}}}"
