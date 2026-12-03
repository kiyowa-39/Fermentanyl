"""Recover an LCG, predict its keystream and decrypt the flag."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import prng


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    values = [int(value) for value in data["outputs"]]
    modulus = int(data["modulus"])
    ciphertext = bytes.fromhex(data["ciphertext"])

    _a, _b, _m = prng.lcg_recover(values, modulus)
    while len(values) < len(ciphertext):
        values.append(prng.lcg_next(values, modulus))
    keystream = values[: len(ciphertext)]
    return bytes(
        plain ^ stream for plain, stream in zip(ciphertext, keystream, strict=True)
    ).decode()
