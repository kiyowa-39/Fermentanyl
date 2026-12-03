"""Recover an ECDSA key from a reused nonce and decrypt the flag."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fermentanyl import aes, ecc


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    message1, message2 = (bytes.fromhex(item) for item in data["messages"])
    signature1, signature2 = (tuple(item) for item in data["signatures"])
    private_key = ecc.ecdsa_nonce_reuse(
        message1,
        signature1,
        message2,
        signature2,
        int(data["order"]),
    )
    key = hashlib.sha256(str(private_key).encode()).digest()[:16]
    return aes.ctr_decrypt(
        bytes.fromhex(data["ciphertext"]), key, bytes.fromhex(data["nonce"])
    ).decode()
