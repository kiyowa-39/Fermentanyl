"""Recover a broadcast RSA message from three ciphertexts with e=3."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import rsa


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    message = rsa.hastad_broadcast(
        [int(value) for value in data["c"]],
        int(data["e"]),
        [int(value) for value in data["n"]],
    )
    return message.to_bytes((message.bit_length() + 7) // 8, "big").decode()
