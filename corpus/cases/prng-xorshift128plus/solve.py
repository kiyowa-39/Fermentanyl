"""Recover an xorshift128+ state with z3 and decrypt the flag."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fermentanyl import aes, prng


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    outputs = [int(value) for value in data["outputs"]]
    state = prng.xorshift128plus_recover(outputs)
    key = hashlib.sha256(f"{state[0]}:{state[1]}".encode()).digest()[:16]
    return aes.ctr_decrypt(
        bytes.fromhex(data["ciphertext"]), key, bytes.fromhex(data["nonce"])
    ).decode()
