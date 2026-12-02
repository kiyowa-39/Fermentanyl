"""Peel a base64/gzip/hex chain with the auto-solver."""

from __future__ import annotations

from pathlib import Path

from fermentanyl import solve as auto_solve
from fermentanyl.flags import first_flag


def solve() -> str:
    result = auto_solve(Path(__file__).with_name("challenge.txt").read_text())
    if result["kind"] != "encoding":
        raise ValueError(f"expected an encoding chain, got {result['kind']}")
    flag = first_flag(result["value"])
    if flag is None:
        raise ValueError("the decoded bytes do not contain a flag")
    return flag
