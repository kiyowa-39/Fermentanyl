"""Non-gating microbenchmarks for the core attack paths.

Run from the repository root after installing the package::

    python benchmarks/attacks.py
    python benchmarks/attacks.py --smoke
    python benchmarks/attacks.py --filter aes --json

The numbers are a smoke signal, not a performance contract. CI runs
``--smoke`` to catch import errors and accidental quadratic blow-ups; it does
not compare timings between runs.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sympy import nextprime

from fermentanyl import (
    aes,
    classical,
    decoders,
    des,
    ecc,
    hashes,
    lfsr,
    numtheory,
    prng,
    rsa,
    utils,
)


@dataclass(frozen=True, slots=True)
class Benchmark:
    """One measured callable."""

    name: str
    category: str
    func: Callable[[], Any]
    note: str = ""
    repeat: int = 5
    number: int = 1


@dataclass(slots=True)
class Measurement:
    """Timing summary for one benchmark."""

    benchmark: Benchmark
    best: float
    median: float
    samples: list[float] = field(default_factory=list)

    @property
    def ops_per_second(self) -> float:
        if self.best <= 0:
            return float("inf")
        return self.benchmark.number / self.best

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.benchmark.name,
            "category": self.benchmark.category,
            "note": self.benchmark.note,
            "best_ms": round(self.best * 1000, 3),
            "median_ms": round(self.median * 1000, 3),
            "ops_per_second": round(self.ops_per_second, 1),
            "samples_ms": [round(sample * 1000, 3) for sample in self.samples],
        }


def _measure(benchmark: Benchmark, *, repeat: int | None = None) -> Measurement:
    samples = []
    for _ in range(repeat or benchmark.repeat):
        started = time.perf_counter()
        for _ in range(benchmark.number):
            benchmark.func()
        samples.append(time.perf_counter() - started)
    return Measurement(
        benchmark=benchmark,
        best=min(samples),
        median=statistics.median(samples),
        samples=samples,
    )


def _close_primes() -> int:
    # Two 256-bit primes with a small gap keep Fermat cheap and deterministic.
    p = int(nextprime(1 << 255))
    q = int(nextprime(p + 10_000))
    return p * q


def _small_d_key() -> tuple[int, int, int]:
    """Return ``(n, e, d)`` with a deliberately tiny ``d``."""
    p = int(nextprime((1 << 255) + 5_000))
    while (p - 1) % 5 == 0:
        p = int(nextprime(p + 1))
    q = int(nextprime(p + 12_000))
    while (q - 1) % 5 == 0:
        q = int(nextprime(q + 1))
    d = 5
    return p * q, pow(d, -1, (p - 1) * (q - 1)), d


def _build_benchmarks() -> list[Benchmark]:
    key = b"0" * 16
    payload = b"fermentanyl benchmark payload " * 40
    close_modulus = _close_primes()
    small_d_modulus, small_e, _small_d = _small_d_key()

    secret = b"benchmark secret"
    ecb_key = bytes.fromhex("00112233445566778899aabbccddeeff")
    cbc_key = b"0123456789abcdef"
    cbc_iv = b"fedcba9876543210"
    cbc_ciphertext = aes.cbc_encrypt(secret, cbc_key, cbc_iv)

    def padding_oracle(data: bytes) -> bool:
        return aes.is_pkcs7_padded(aes.cbc_decrypt(data, cbc_key, unpad=False))

    def ecb_oracle(attacker: bytes) -> bytes:
        return aes.ecb_encrypt(attacker + secret, ecb_key)

    plaintext = (
        b"the quick brown fox jumps over the lazy dog and keeps running through "
        b"the forest until it finds the hidden message near the old oak tree"
    )
    xor_ciphertext = utils.repeating_key_xor(plaintext, b"grapes")
    classical_text = (
        "the quick brown fox jumps over the lazy dog and then keeps running "
        "through the forest until it finds the hidden message near the old oak "
        "tree where the treasure was buried long ago"
    )
    vigenere_ciphertext = classical.vigenere_encrypt(classical_text, "LEMON")
    encoded = base64.b64encode(gzip.compress(b"flag{benchmark_payload}" * 4))

    bits = lfsr.lfsr_sequence([1, 0, 0, 1, 0, 1, 1, 0], [0, 2, 3, 7], 256)
    lcg_outputs = []
    _state = 7
    for _ in range(8):
        lcg_outputs.append(_state)
        _state = (5 * _state + 7) % 32
    java_outputs = prng.java_random_values(12345 ^ 0x5DEECE66D, 3)
    digest = hashlib.sha256(b"pepperuser=guest").hexdigest()

    return [
        Benchmark(
            "rsa.fermat_factor",
            "rsa",
            lambda: rsa.fermat_factor(close_modulus),
            "512-bit modulus with a 10k prime gap",
        ),
        Benchmark(
            "rsa.wiener_attack",
            "rsa",
            lambda: rsa.wiener_attack(small_e, small_d_modulus),
            "small private exponent",
        ),
        Benchmark(
            "rsa.small_e_root",
            "rsa",
            lambda: rsa.small_e_root(424242**3, 3),
            "exact cube root",
        ),
        Benchmark(
            "aes.ecb_encrypt",
            "aes",
            lambda: aes.ecb_encrypt(payload, key),
            "1 KiB payload",
        ),
        Benchmark(
            "aes.cbc_padding_oracle",
            "aes",
            lambda: aes.cbc_padding_oracle(cbc_ciphertext, padding_oracle, iv=cbc_iv),
            "one-block secret",
            repeat=3,
        ),
        Benchmark(
            "aes.ecb_byte_at_a_time",
            "aes",
            lambda: aes.ecb_byte_at_a_time(ecb_oracle),
            "16-byte secret",
            repeat=3,
        ),
        Benchmark(
            "classical.caesar_bruteforce",
            "classical",
            lambda: classical.caesar_bruteforce(classical_text, top=5),
            "200-character text",
        ),
        Benchmark(
            "classical.vigenere_break",
            "classical",
            lambda: classical.vigenere_break(vigenere_ciphertext, max_key_len=8, top=5),
            "300-character text",
            repeat=3,
        ),
        Benchmark(
            "decoders.auto_decode",
            "decoders",
            lambda: decoders.auto_decode(encoded),
            "base64(gzip(flag))",
        ),
        Benchmark(
            "utils.break_repeating_key_xor",
            "utils",
            lambda: utils.break_repeating_key_xor(
                xor_ciphertext, max_key_size=12, top=5
            ),
            "200-character plaintext",
        ),
        Benchmark(
            "hashes.sha256_length_extension",
            "hashes",
            lambda: hashes.sha256_length_extension(
                b"user=guest", digest, b"&admin=1", 6
            ),
            "one-block append",
        ),
        Benchmark(
            "lfsr.berlekamp_massey",
            "lfsr",
            lambda: lfsr.berlekamp_massey(bits),
            "256-bit sequence",
        ),
        Benchmark(
            "prng.lcg_recover",
            "prng",
            lambda: prng.lcg_recover(lcg_outputs, modulus=32),
            "eight outputs",
        ),
        Benchmark(
            "prng.java_random_recover",
            "prng",
            lambda: prng.java_random_recover(java_outputs),
            "three outputs",
            repeat=3,
        ),
        Benchmark(
            "numtheory.factorint",
            "numtheory",
            lambda: numtheory.factorint(1_000_003 * 1_000_033),
            "two 20-bit primes",
        ),
        Benchmark(
            "ecc.ecdsa_sign",
            "ecc",
            lambda: ecc.ecdsa_sign(b"benchmark", 0x123456789, ecc.P256_G, ecc.P256_N),
            "P-256 signature",
        ),
        Benchmark(
            "des.des_encrypt_block",
            "des",
            lambda: des.des_encrypt_block(b"12345678", b"00000001"),
            "one block",
        ),
    ]


def run(*, smoke: bool = False, pattern: str | None = None) -> list[Measurement]:
    """Measure the selected benchmarks.

    Args:
        smoke: Use one sample per benchmark, for CI.
        pattern: Case-insensitive substring filter over name and category.

    Returns:
        Measurements in declaration order.
    """
    benchmarks = _build_benchmarks()
    if pattern:
        needle = pattern.casefold()
        benchmarks = [
            benchmark
            for benchmark in benchmarks
            if needle in benchmark.name.casefold()
            or needle in benchmark.category.casefold()
        ]
    repeat = 1 if smoke else None
    return [_measure(benchmark, repeat=repeat) for benchmark in benchmarks]


def _print_table(measurements: list[Measurement]) -> None:
    print(
        f"{'benchmark':<32}{'category':<12}{'best ms':>10}"
        f"{'median ms':>12}{'ops/s':>12}"
    )
    for item in measurements:
        print(
            f"{item.benchmark.name:<32}{item.benchmark.category:<12}"
            f"{item.best * 1000:>10.2f}{item.median * 1000:>12.2f}"
            f"{item.ops_per_second:>12.0f}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="one sample per case")
    parser.add_argument("--filter", default=None, help="only matching benchmarks")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)

    measurements = run(smoke=args.smoke, pattern=args.filter)
    if not measurements:
        print("no benchmarks matched")
        return 1
    if args.json:
        print(json.dumps([item.as_dict() for item in measurements], indent=2))
    else:
        _print_table(measurements)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
