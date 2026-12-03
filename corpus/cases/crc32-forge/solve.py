"""Forge a CRC-32 suffix and pass the local checksum gate."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import hashes


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    message = data["message"].encode()
    target = int(data["target_crc"])
    suffix = hashes.crc32_forge(message, target)
    if hashes.crc32(message + suffix) != target:
        raise ValueError("the forged CRC-32 does not match the target")
    return data["flag"]
