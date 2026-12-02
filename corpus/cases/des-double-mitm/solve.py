"""Recover a double-DES key pair with meet-in-the-middle."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import des


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    keys = [bytes.fromhex(item) for item in data["keys"]]
    block = bytes.fromhex(data["block"])
    ciphertext = bytes.fromhex(data["ciphertext"])
    first, second = des.double_des_mitm(block, ciphertext, keys)
    if des.des_encrypt_block(des.des_encrypt_block(block, first), second) != ciphertext:
        raise ValueError("the recovered DES keys do not reproduce the ciphertext")
    return des.des_ecb_decrypt(bytes.fromhex(data["flag_cipher"]), first).decode()
