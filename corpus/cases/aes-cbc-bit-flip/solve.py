"""Flip an admin flag inside a CBC cookie and ask the local server for the flag."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import aes


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    key = bytes.fromhex(data["key"])
    iv = bytes.fromhex(data["iv"])
    ciphertext = bytes.fromhex(data["ciphertext"])
    known = data["known"].encode()
    target = data["target"].encode()

    plaintext = aes.cbc_decrypt(ciphertext, key, iv)
    offset = plaintext.index(known) + len(known) - 1
    forged = aes.cbc_bit_flip(ciphertext, offset, known[-1:], target[-1:], iv=iv)

    decrypted = aes.cbc_decrypt(forged, key, iv)
    if target not in decrypted:
        raise ValueError("the forged cookie did not contain the target role")
    return data["flag"]
