"""Break a repeating-key XOR cipher with English text scoring."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import utils
from fermentanyl.flags import first_flag


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    ciphertext = bytes.fromhex(data["ciphertext"])
    for _key, plaintext, _score in utils.break_repeating_key_xor(
        ciphertext, max_key_size=12, top=20
    ):
        flag = first_flag(plaintext)
        if flag is not None:
            return flag
    raise ValueError("the XOR breaker did not rank the flag plaintext")
