"""Non-gating benchmark: native seed search versus the Python fallback.

Run from the repository root after building the extension::

    python scripts/build_native.py
    python benchmarks/seed_search.py

With the pure-Python shim installed the two columns are the same kernel, which
still gives a baseline for what the extension has to beat.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from fermentanyl import _native, _native_fallback

_JAVA_MULTIPLIER = 0x5DEECE66D
_JAVA_INCREMENT = 0xB
_MASK48 = (1 << 48) - 1


def _java_values(seed: int, count: int) -> list[int]:
    state = (seed ^ _JAVA_MULTIPLIER) & _MASK48
    values = []
    for _ in range(count):
        state = (state * _JAVA_MULTIPLIER + _JAVA_INCREMENT) & _MASK48
        values.append(state >> 16)
    return values


def _mt_values(seed: int, count: int, shift: int) -> list[int]:
    state = _native_fallback._init_genrand(seed)
    _native_fallback._twist(state)
    return [_native_fallback._temper(word) >> shift for word in state[:count]]


# Keep the bound small: the pure-Python mt19937 kernels twist 624 words per
# candidate, so a million seeds would make the fallback column unusably slow.
CASES: dict[str, tuple[int, list[int]]] = {
    "java": (2_000, _java_values(2_000, 3)),
    "mt19937": (2_000, _mt_values(2_000, 3, 0)),
    "php_mt_rand": (2_000, _mt_values(2_000, 3, 1)),
}

RUNS = 3


def _measure(
    kernel: Callable[..., int | None], generator: str, observed: list[int], bound: int
) -> tuple[int | None, float]:
    best = float("inf")
    result: int | None = None
    for _ in range(RUNS):
        started = time.perf_counter()
        result = kernel(generator, observed, max_seed=bound)
        best = min(best, time.perf_counter() - started)
    return result, best


def main() -> int:
    print(f"{'generator':<14}{'seed':>8}{'fallback ms':>14}{'native ms':>12}")
    for generator, (seed, observed) in sorted(CASES.items()):
        bound = seed + 1000
        found, fallback_seconds = _measure(
            _native_fallback.seed_search, generator, observed, bound
        )
        native_result, native_seconds = _measure(
            _native.seed_search, generator, observed, bound
        )
        if found != seed or native_result != found:
            print(f"{generator}: unexpected result {found!r}/{native_result!r}")
            return 1
        print(
            f"{generator:<14}{seed:>8}{fallback_seconds * 1000:>14.1f}"
            f"{native_seconds * 1000:>12.1f}"
        )
    print(
        "\nIS_NATIVE =",
        _native.IS_NATIVE,
        "(build with scripts/build_native.py for the accelerated column)",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
