"""Predict an LFSR keystream from a short prefix and decrypt the flag bits."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import lfsr


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    leaked = [int(bit) for bit in data["keystream"]]
    cipher_bits = [int(bit) for bit in data["ciphertext_bits"]]
    total = int(data["total_bits"])
    keystream = leaked + lfsr.lfsr_predict(leaked, total - len(leaked))
    plain_bits = [
        plain ^ stream for plain, stream in zip(cipher_bits, keystream, strict=True)
    ]
    return bytes(
        int("".join(map(str, plain_bits[index : index + 8])), 2)
        for index in range(0, total, 8)
    ).decode()
