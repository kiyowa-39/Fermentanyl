"""Break a Caesar shift and return the flag it hides."""

from __future__ import annotations

from pathlib import Path

from fermentanyl import classical
from fermentanyl.flags import first_flag


def solve() -> str:
    ciphertext = Path(__file__).with_name("challenge.txt").read_text()
    for _shift, plaintext, _score in classical.caesar_bruteforce(ciphertext, top=25):
        flag = first_flag(plaintext)
        if flag is not None:
            return flag
    raise ValueError("no flag-shaped text in any Caesar shift")
