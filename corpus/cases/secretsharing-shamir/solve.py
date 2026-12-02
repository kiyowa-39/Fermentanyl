"""Reconstruct a Shamir secret from the threshold shares."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import secretsharing


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    threshold = int(data["threshold"])
    shares = [(int(x), int(y)) for x, y in data["shares"][:threshold]]
    secret = secretsharing.shamir_combine(shares, int(data["prime"]))
    return secret.to_bytes((secret.bit_length() + 7) // 8, "big").decode()
