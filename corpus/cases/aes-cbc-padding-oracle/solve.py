"""Decrypt a CBC ciphertext through a PKCS#7 padding oracle."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import aes


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    key = bytes.fromhex(data["key"])
    iv = bytes.fromhex(data["iv"])
    ciphertext = bytes.fromhex(data["ciphertext"])

    def check_padding(data_block: bytes) -> bool:
        return aes.is_pkcs7_padded(aes.cbc_decrypt(data_block, key, unpad=False))

    return aes.cbc_padding_oracle(ciphertext, check_padding, iv=iv).decode()
