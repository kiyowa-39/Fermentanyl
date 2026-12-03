"""Recover the other plaintext from a CTR nonce-reuse pair."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import aes


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    return aes.ctr_recover(
        bytes.fromhex(data["c1"]),
        bytes.fromhex(data["c2"]),
        data["known"].encode(),
    ).decode()
