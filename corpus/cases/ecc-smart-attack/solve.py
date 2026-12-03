"""Solve an anomalous-curve ECDLP with Smart's attack."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fermentanyl import aes, ecc


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    curve = ecc.EllipticCurve(int(data["p"]), int(data["a"]), int(data["b"]))
    P = curve.point(*data["P"])
    Q = curve.point(*data["Q"])
    private_key = ecc.smart_attack(curve, P, Q)
    key = hashlib.sha256(str(private_key).encode()).digest()[:16]
    return aes.ctr_decrypt(
        bytes.fromhex(data["ciphertext"]), key, bytes.fromhex(data["nonce"])
    ).decode()
