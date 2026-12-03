"""Recover a java.util.Random seed from three nextInt outputs."""

from __future__ import annotations

import json
from pathlib import Path

from fermentanyl import prng


def solve() -> str:
    data = json.loads(Path(__file__).with_name("challenge.json").read_text())
    outputs = [int(value) for value in data["outputs"]]
    state = prng.java_random_recover(outputs)
    if prng.java_random_values(state, len(outputs)) != outputs:
        raise ValueError("the recovered Java state does not reproduce the outputs")
    return f"flag{{java_random_seed_{prng.java_random_seed(state)}}}"
