"""Factor RSA from a leaked CRT exponent and decrypt the flag."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import rsa


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    n, e, c = int(data["n"]), int(data["e"]), int(data["c"])
    p, q = rsa.known_private_crt_exponent(n, e, int(data["dp"]))
    d = pow(e, -1, (p - 1) * (q - 1))
    message = pow(c, d, n)
    return message.to_bytes((message.bit_length() + 7) // 8, "big").decode()
