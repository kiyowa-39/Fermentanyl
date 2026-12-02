"""Recover an ECB-encrypted secret through a byte-at-a-time oracle."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import aes


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    key = bytes.fromhex(data["key"])
    secret = data["secret"].encode()

    def encrypt(attacker: bytes) -> bytes:
        return aes.ecb_encrypt(attacker + secret, key)

    recovered = aes.ecb_byte_at_a_time(encrypt, block_size=int(data["block_size"]))
    return recovered.decode()
