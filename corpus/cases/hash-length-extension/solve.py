"""Forge an admin suffix with a SHA-256 length-extension attack."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fermentanyl import hashes


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    message = data["message"].encode()
    append = data["append"].encode()
    secret = data["secret"].encode()

    forged, digest = hashes.sha256_length_extension(
        message, data["digest"], append, int(data["secret_length"])
    )
    if hashlib.sha256(secret + forged).hexdigest() != digest:
        raise ValueError("the forged digest does not verify")
    if append not in forged:
        raise ValueError("the forged message lost the admin suffix")
    return data["flag"]
