"""Forge a GCM tag after nonce reuse and recover the target plaintext."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import aes


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    records = [
        (
            record["aad"].encode(),
            bytes.fromhex(record["ciphertext"]),
            bytes.fromhex(record["tag"]),
        )
        for record in data["records"]
    ]
    target = bytes.fromhex(data["target_ciphertext"])
    forged = aes.gcm_forge_tag(records, target, aad=data["target_aad"].encode())
    if len(forged) != 16:
        raise ValueError("gcm_forge_tag returned a malformed tag")
    known = data["known"].encode()
    plaintext = aes.gcm_nonce_reuse(records[1][1], target, known_plaintext=known)
    return plaintext.decode()
