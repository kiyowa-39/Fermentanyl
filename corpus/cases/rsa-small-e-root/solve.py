"""Take an exact e-th root when the plaintext never wrapped the modulus."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import rsa


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    message = rsa.small_e_root(int(data["c"]), int(data["e"]), int(data["n"]))
    return message.to_bytes((message.bit_length() + 7) // 8, "big").decode()
