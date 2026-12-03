"""Break a repeating-key Vigenere cipher with column frequency analysis."""

from __future__ import annotations

from pathlib import Path

from fermentanyl import classical
from fermentanyl.flags import first_flag


def solve() -> str:
    ciphertext = Path(__file__).with_name("challenge.txt").read_text()
    for _key, plaintext, _score in classical.vigenere_break(
        ciphertext, max_key_len=10, top=20
    ):
        flag = first_flag(plaintext)
        if flag is not None:
            return flag
    raise ValueError("the Vigenere breaker did not rank the flag plaintext")
