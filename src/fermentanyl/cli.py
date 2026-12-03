"""Command-line entry point: ``ferm solve`` and ``ferm rsa``.

The CLI is a thin layer over :mod:`fermentanyl.solve`, the attack registry and
the process-based timeout helpers.  It is intentionally usable from scripts:
``--json`` emits machine-readable output and the exit status is ``0`` only when
something was recovered.

Example:
    >>> main(["rsa", "--n", "1009", "--n", "1013"])  # doctest: +SKIP
    1
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from . import __version__, bruteforce, corpus, prng
from .backends import map_parallel, run_with_timeout
from .errors import (
    AttackNotApplicable,
    AttackTimeout,
    FermentanylError,
    MissingDependencyError,
)
from .extract import extract, extract_rsa
from .registry import COSTS, Attack, find, get
from .results import STRONG, VERIFIED, AttackResult, Attempt, Budget
from .solve import classify, solve

__all__ = ["build_parser", "main", "run_attacks"]

_DETECTION_ORDER = (
    "visible flag",
    "rsa PEM/DER key",
    "JSON or Base64-wrapped JSON",
    "labelled n/e/c values",
    "encoding/compression chain",
    "hash digest",
    "classical cipher",
    "text or raw bytes",
)


def _jsonable(value: Any) -> Any:
    """Convert bytes, tuples and dictionaries into JSON-safe values."""
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    if isinstance(value, tuple | list):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if value is None or isinstance(value, int | float | str | bool):
        return value
    return repr(value)


def _format_value(value: Any) -> str:
    if isinstance(value, bytes | bytearray | memoryview):
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(value).hex()
    if isinstance(value, dict):
        return json.dumps(_jsonable(value), sort_keys=True)
    return str(value)


def _read_input(path: Path) -> bytes:
    if str(path) == "-":
        return sys.stdin.buffer.read()
    return path.read_bytes()


def _verify_fermat(value: Any, params: Mapping[str, Any]) -> bool:
    modulus = params.get("n")
    return (
        isinstance(modulus, int)
        and isinstance(value, tuple)
        and len(value) == 2
        and value[0] * value[1] == modulus
    )


def _verify_wiener(value: Any, params: Mapping[str, Any]) -> bool:
    modulus = params.get("n")
    exponent = params.get("e")
    if not all(isinstance(item, int) for item in (value, modulus, exponent)):
        return False
    return pow(pow(2, exponent, modulus), value, modulus) == 2


def _verify_small_e(value: Any, params: Mapping[str, Any]) -> bool:
    ciphertext = params.get("c")
    exponent = params.get("e")
    if not all(isinstance(item, int) for item in (value, ciphertext, exponent)):
        return False
    modulus = params.get("n")
    if isinstance(modulus, int):
        return pow(value, exponent, modulus) == ciphertext % modulus
    return pow(value, exponent) == ciphertext


def _verify_common_modulus(value: Any, params: Mapping[str, Any]) -> bool:
    try:
        modulus = params["n"]
        return (
            pow(value, params["e1"], modulus) == params["c1"]
            and pow(value, params["e2"], modulus) == params["c2"]
        )
    except (KeyError, TypeError, ValueError):
        return False


def _verify_hastad(value: Any, params: Mapping[str, Any]) -> bool:
    exponent = params.get("e")
    moduli = params.get("n")
    ciphertexts = params.get("c")
    if (
        not isinstance(exponent, int)
        or not isinstance(moduli, list)
        or not isinstance(ciphertexts, list)
        or len(ciphertexts) < exponent
        or len(moduli) < exponent
    ):
        return False
    return all(
        pow(value, exponent, modulus) == ciphertext
        for modulus, ciphertext in zip(
            moduli[:exponent], ciphertexts[:exponent], strict=False
        )
    )


_VERIFIERS = {
    "fermat_factor": _verify_fermat,
    "wiener_attack": _verify_wiener,
    "small_e_root": _verify_small_e,
    "common_modulus_attack": _verify_common_modulus,
    "hastad_broadcast": _verify_hastad,
}


def _confidence(name: str, value: Any, params: Mapping[str, Any]) -> float | None:
    verifier = _VERIFIERS.get(name)
    if verifier is None:
        return STRONG
    try:
        return VERIFIED if verifier(value, params) else None
    except (TypeError, ValueError):
        return None


def _invoke(payload: tuple[str, Mapping[str, Any], float | None]) -> dict[str, Any]:
    """Run one attack, turning every expected failure into a result record.

    This function is module-level so :func:`fermentanyl.backends.map_parallel`
    can ship it to a worker process.
    """
    name, params, timeout = payload
    started = time.perf_counter()
    try:
        attack = get(name)
        call = {key: params[key] for key in attack.input_types if key in params}
        if timeout is None:
            value = attack.func(**call)
        else:
            value = run_with_timeout(attack.func, timeout=timeout, **call)
    except AttackTimeout as exc:
        return {
            "status": "failed",
            "reason": f"timed out: {exc}",
            "elapsed": time.perf_counter() - started,
        }
    except MissingDependencyError as exc:
        return {
            "status": "skipped",
            "reason": str(exc),
            "elapsed": time.perf_counter() - started,
        }
    except AttackNotApplicable as exc:
        return {
            "status": "failed",
            "reason": str(exc),
            "elapsed": time.perf_counter() - started,
        }
    except (FermentanylError, ValueError, TypeError) as exc:
        return {
            "status": "failed",
            "reason": f"{type(exc).__name__}: {exc}",
            "elapsed": time.perf_counter() - started,
        }
    except Exception as exc:  # pragma: no cover - unexpected attack bug
        return {
            "status": "failed",
            "reason": f"{type(exc).__name__}: {exc}",
            "elapsed": time.perf_counter() - started,
        }
    return {
        "status": "succeeded",
        "value": value,
        "elapsed": time.perf_counter() - started,
    }


def _to_attempt(
    name: str, outcome: Mapping[str, Any], params: Mapping[str, Any]
) -> Attempt:
    elapsed = float(outcome.get("elapsed", 0.0))
    if outcome["status"] == "succeeded":
        confidence = _confidence(name, outcome["value"], params)
        if confidence is None:
            return Attempt.failed(name, "result failed verification", elapsed=elapsed)
        return Attempt.ok(
            name, outcome["value"], elapsed=elapsed, confidence=confidence
        )
    if outcome["status"] == "skipped":
        return Attempt.not_run(name, str(outcome["reason"]), elapsed=elapsed)
    return Attempt.failed(name, str(outcome["reason"]), elapsed=elapsed)


def _matching(
    params: Mapping[str, Any],
    *,
    max_cost: str | None = None,
    include_oracles: bool = False,
) -> list[Attack]:
    matches = find(
        inputs=list(params),
        max_cost=max_cost,
        include_oracles=include_oracles,
        available_only=False,
    )
    return sorted(matches, key=lambda attack: (attack.cost_rank, attack.name))


def _run_sequential(
    attacks: Sequence[Attack],
    params: Mapping[str, Any],
    budget: Budget,
) -> dict[str, Attempt]:
    attempts: dict[str, Attempt] = {}
    for attack in attacks:
        try:
            timeout = budget.timeout_for()
        except AttackTimeout:
            attempts[attack.name] = Attempt.not_run(
                attack.name, "time budget exhausted"
            )
            continue
        outcome = _invoke((attack.name, params, timeout))
        attempts[attack.name] = _to_attempt(attack.name, outcome, params)
    return attempts


def _run_parallel(
    attacks: Sequence[Attack],
    params: Mapping[str, Any],
    budget: Budget,
    workers: int,
) -> dict[str, Attempt]:
    try:
        batch_timeout = budget.timeout_for()
    except AttackTimeout:
        return {
            attack.name: Attempt.not_run(attack.name, "time budget exhausted")
            for attack in attacks
        }
    jobs = [(attack.name, params, None) for attack in attacks]
    try:
        outcomes = map_parallel(_invoke, jobs, workers=workers, timeout=batch_timeout)
    except AttackTimeout as exc:
        return {
            attack.name: Attempt.failed(attack.name, f"parallel batch timed out: {exc}")
            for attack in attacks
        }
    return {
        attack.name: _to_attempt(attack.name, outcome, params)
        for attack, outcome in zip(attacks, outcomes, strict=False)
    }


def run_attacks(
    params: Mapping[str, Any],
    *,
    budget: Budget | None = None,
    workers: int = 1,
    max_cost: str | None = None,
    include_oracles: bool = False,
) -> AttackResult:
    """Run every registered attack whose inputs are present.

    Cheap attacks are tried first.  Results are verified against the supplied
    values before they are accepted, and missing optional dependencies are
    recorded as skipped attempts instead of stopping the sweep.

    Args:
        params: Challenge fields such as ``{"n": ..., "e": ..., "c": ...}``.
            Repeated fields (Håstad) are lists.
        budget: Global and per-attack limits.  Defaults to no limits.
        workers: Parallel worker processes.  With more than one worker the
            budget deadline applies to the whole batch.
        max_cost: Highest cost to run (``"cheap"``, ``"moderate"`` or
            ``"expensive"``).
        include_oracles: Include callback-driven attacks.  They normally fail
            because the CLI cannot invent an oracle.

    Returns:
        An :class:`~fermentanyl.results.AttackResult` containing every attempt.

    Raises:
        ValueError: if ``workers`` is less than one or ``max_cost`` is unknown.

    Example:
        >>> result = run_attacks({"n": 1009 * 1013})
        >>> result.attack, result.value
        ('fermat_factor', (1009, 1013))
        >>> run_attacks({"n": 1009 * 1013}, workers=2).succeeded
        True
    """
    if workers < 1:
        raise ValueError("workers must be at least 1")
    active_budget = budget if budget is not None else Budget()
    matches = _matching(params, max_cost=max_cost, include_oracles=include_oracles)

    attempts: dict[str, Attempt] = {}
    runnable: list[Attack] = []
    for attack in matches:
        if not attack.available:
            attempts[attack.name] = Attempt.not_run(
                attack.name,
                f"missing optional dependency: {', '.join(attack.missing_deps)}",
            )
        else:
            runnable.append(attack)

    if workers > 1 and len(runnable) > 1:
        attempts.update(_run_parallel(runnable, params, active_budget, workers))
    else:
        attempts.update(_run_sequential(runnable, params, active_budget))

    ordered = [attempts[attack.name] for attack in matches if attack.name in attempts]
    return AttackResult.from_attempts(ordered, elapsed=active_budget.elapsed())


def _print_catalogue(params: Mapping[str, Any], max_cost: str | None) -> None:
    matches = _matching(params, max_cost=max_cost)
    print("attacks matching the supplied inputs:")
    if not matches:
        print("  (none)")
        return
    for attack in matches:
        state = (
            "available"
            if attack.available
            else f"missing {', '.join(attack.missing_deps)}"
        )
        print(f"  {attack.name:<24} {attack.cost:<9} {state}")
        print(f"    {attack.summary}")


def _print_attack_result(result: AttackResult, *, verbose: bool) -> None:
    if result.succeeded:
        print(f"{result.attack}: {_format_value(result.value)}")
        print(f"confidence: {result.confidence:.2f}, elapsed: {result.elapsed:.3f}s")
    else:
        print("no attack succeeded")
    if verbose:
        for attempt in result.tried:
            line = f"  {attempt.attack}: {attempt.status} ({attempt.elapsed:.3f}s)"
            if attempt.failure:
                line += f" - {attempt.failure}"
            print(line)


def _cmd_solve(args: argparse.Namespace) -> int:
    data = _read_input(args.path)
    extracted = extract(data)
    if extracted["kind"] in {"rsa_private_key", "rsa_public_key"}:
        result = extracted
    else:
        rsa_values = extract_rsa(data)
        if rsa_values:
            result = {
                "kind": "rsa_parameters",
                "value": rsa_values,
                "details": extracted["details"],
            }
        else:
            result = solve(
                data,
                max_depth=args.max_depth,
                try_classical=not args.no_classical,
            )
    if args.json:
        payload = _jsonable(result)
        if args.explain:
            payload["classification"] = classify(data)
            payload["detection_order"] = list(_DETECTION_ORDER)
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if args.explain:
            classification = classify(data)
            print(
                "classification: "
                f"{classification['kind']} "
                f"({classification['score']:.1f})"
            )
            print("detection order: " + " -> ".join(_DETECTION_ORDER))
        print(f"kind: {result['kind']}")
        print(f"value: {_format_value(result['value'])}")
        if args.verbose or args.explain:
            details = result.get("details") or {}
            if details:
                print("details: " + json.dumps(_jsonable(details), sort_keys=True))
    return 0 if result["kind"] != "raw" else 1


def _rsa_params(args: argparse.Namespace) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if args.n:
        params["n"] = args.n[0] if len(args.n) == 1 else list(args.n)
    if args.e is not None:
        params["e"] = args.e
    if args.c:
        params["c"] = args.c[0] if len(args.c) == 1 else list(args.c)
    for key in ("c1", "e1", "c2", "e2"):
        value = getattr(args, key)
        if value is not None:
            params[key] = value
    return params


def _cmd_rsa(args: argparse.Namespace) -> int:
    params = _rsa_params(args)
    if not params:
        raise ValueError(
            "provide at least one of --n, --e, --c, --c1, --e1, --c2 or --e2"
        )
    budget = Budget(total=args.budget, per_attack=args.timeout)
    if args.explain and not args.json:
        _print_catalogue(params, args.max_cost)
    result = run_attacks(
        params,
        budget=budget,
        workers=args.jobs,
        max_cost=args.max_cost,
    )
    if args.json:
        payload = result.as_dict()
        if args.explain:
            payload["catalogue"] = [
                attack.as_dict() for attack in _matching(params, max_cost=args.max_cost)
            ]
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        _print_attack_result(result, verbose=args.verbose or args.explain)
    return 0 if result.succeeded else 1


def _collect_ints(values: Sequence[str], *, base: int = 0) -> list[int]:
    numbers: list[int] = []
    for value in values:
        path = Path(value)
        text = path.read_text(encoding="utf-8") if path.is_file() else value
        numbers.extend(
            int(token, base) for token in re.split(r"[\s,]+", text.strip()) if token
        )
    return numbers


def _cmd_prng(args: argparse.Namespace) -> int:
    outputs = _collect_ints(args.outputs, base=16 if args.hex else 0)
    if not outputs:
        raise ValueError("provide at least one output value")
    generator = args.generator

    if args.search_seed:
        if generator not in {"glibc_rand", "java", "mt19937", "php_mt_rand", "python"}:
            raise ValueError(f"{generator!r} does not support --search-seed")
        seed = prng.seed_search(
            generator,
            outputs,
            max_seed=args.max_seed,
            workers=args.jobs,
            checkpoint_path=args.checkpoint,
        )
        payload = {"generator": generator, "seed": seed}
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        elif seed is None:
            print(f"no {generator} seed found below {args.max_seed}")
        else:
            print(f"seed = {seed}")
        return 0 if seed is not None else 1

    if generator == "lcg":
        payload = {"next": prng.lcg_next(outputs, args.modulus)}
    elif generator == "java":
        state = prng.java_random_recover(outputs)
        values = prng.java_random_values(state, len(outputs) + args.next)
        payload = {
            "state": state,
            "seed": prng.java_random_seed(state),
            "next": values[len(outputs) :],
        }
    elif generator == "mt19937":
        clone = prng.mt19937_clone(outputs)
        payload = {"next": [clone.getrandbits(32) for _ in range(args.next)]}
    elif generator == "mt19937-partial":
        clone = prng.mt19937_clone_partial(outputs, bits=args.bits)
        payload = {"next": [clone.getrandbits(args.bits) for _ in range(args.next)]}
    elif generator == "php_mt_rand":
        clone = prng.php_mt_rand_clone(outputs)
        payload = {"next": [clone.getrandbits(31) for _ in range(args.next)]}
    elif generator == "glibc":
        state = prng.glibc_rand_recover(outputs)
        payload = {
            "state": list(state),
            "next": prng.glibc_rand_next(state, args.next),
        }
    elif generator == "xorshift128plus":
        state = prng.xorshift128plus_recover(outputs)
        payload = {
            "state": list(state),
            "next": prng.xorshift128plus_next(state, args.next),
        }
    else:  # pragma: no cover - argparse restricts the choices
        raise ValueError(f"unknown generator {generator!r}")

    if args.json:
        print(json.dumps(_jsonable(payload), indent=2, sort_keys=True))
    else:
        for key, value in payload.items():
            print(f"{key} = {_format_value(value)}")
    return 0


def _cmd_crack(args: argparse.Namespace) -> int:
    found: bytes | None = None
    if args.hashcat:
        found = bruteforce.hashcat_crack(
            args.target,
            wordlist=args.wordlist,
            mask=args.mask,
            mode=args.mode,
            algorithm=args.algorithm,
            timeout=args.timeout,
        )
    elif args.john:
        if args.wordlist is None:
            raise ValueError("--john requires --wordlist")
        found = bruteforce.john_crack(
            args.target,
            wordlist=args.wordlist,
            format=args.format,
            algorithm=args.algorithm,
            timeout=args.timeout,
        )
    elif args.rules:
        if args.wordlist is None:
            raise ValueError("--rules requires --wordlist")
        found = bruteforce.rule_attack(
            args.target,
            args.wordlist,
            args.rules,
            algorithm=args.algorithm,
            workers=args.jobs,
        )
    elif args.mask is not None:
        found = bruteforce.mask_attack(
            args.target,
            args.mask,
            algorithm=args.algorithm,
            workers=args.jobs,
            checkpoint_path=args.checkpoint,
        )
    elif args.wordlist is not None:
        from .hashes import crack_hash

        found = crack_hash(
            args.target,
            args.wordlist,
            args.algorithm,
            workers=args.jobs,
        )
    else:
        raise ValueError("provide --mask, --wordlist, --hashcat or --john")

    payload = {
        "target": args.target,
        "algorithm": args.algorithm,
        "found": found.decode("utf-8", "replace") if found is not None else None,
    }
    if args.json:
        print(json.dumps(_jsonable(payload), indent=2, sort_keys=True))
    elif found is None:
        print("no candidate found")
    else:
        print(_format_value(found))
    return 0 if found is not None else 1


def _cmd_jwt(args: argparse.Namespace) -> int:
    token = args.token
    if args.forge_none:
        result = bruteforce.jwt_forge_none(token)
    elif args.public_key is not None:
        result = bruteforce.jwt_alg_confusion(
            token, Path(args.public_key).read_bytes(), algorithm=args.algorithm
        )
    else:
        secret = bruteforce.jwt_crack(
            token,
            wordlist=args.wordlist,
            mask=args.mask,
            workers=args.jobs,
        )
        result = secret.decode("utf-8", "replace") if secret is not None else None
    if args.json:
        print(json.dumps({"result": result}, indent=2, sort_keys=True))
    elif result is None:
        print("no secret found")
    else:
        print(result)
    return 0 if result is not None else 1


def _cmd_corpus(args: argparse.Namespace) -> int:
    cases = corpus.filter_cases(corpus.load_cases(args.path), args.filter)
    if args.list:
        if args.json:
            print(
                json.dumps([case.as_dict() for case in cases], indent=2, sort_keys=True)
            )
        else:
            for case in cases:
                print(
                    f"{case.id:<32} {case.category:<12} {case.difficulty:<7} "
                    f"{case.title}"
                )
        return 0 if cases else 1

    result = corpus.run_corpus(
        root=args.path, pattern=args.filter, timeout=args.timeout
    )
    if args.json:
        print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    else:
        for item in result.results:
            marker = {"passed": "PASS", "failed": "FAIL", "skipped": "SKIP"}[
                item.status
            ]
            line = f"{marker} {item.id:<32} {item.elapsed:6.2f}s"
            if item.failure:
                line += f"  {item.failure}"
            print(line)
        print(
            f"\n{result.passed} passed, {result.failed} failed, "
            f"{result.skipped} skipped in {result.elapsed:.2f}s"
        )
    return 0 if (result.strict_ok if args.strict else result.ok) else 1


def build_parser() -> argparse.ArgumentParser:
    """Build the ``ferm`` argument parser.

    Example:
        >>> parser = build_parser()
        >>> parser.prog
        'ferm'
    """
    parser = argparse.ArgumentParser(
        prog="ferm",
        description="CTF crypto triage and attack runner.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    solve_parser = subparsers.add_parser(
        "solve", help="identify and decode challenge data"
    )
    solve_parser.add_argument(
        "path", type=Path, help="challenge file, or '-' for standard input"
    )
    solve_parser.add_argument(
        "--json", action="store_true", help="emit JSON instead of text"
    )
    solve_parser.add_argument(
        "--verbose", action="store_true", help="show detection details"
    )
    solve_parser.add_argument(
        "--explain",
        action="store_true",
        help="show the detection order and details",
    )
    solve_parser.add_argument(
        "--max-depth",
        type=int,
        default=10,
        help="maximum encoding layers to peel (default: 10)",
    )
    solve_parser.add_argument(
        "--no-classical",
        action="store_true",
        help="skip Caesar and single-byte XOR heuristics",
    )
    solve_parser.set_defaults(handler=_cmd_solve)

    rsa_parser = subparsers.add_parser(
        "rsa", help="run registered attacks against RSA values"
    )
    rsa_parser.add_argument(
        "--n",
        type=int,
        action="append",
        help="modulus; repeat it for Hastad broadcast",
    )
    rsa_parser.add_argument("--e", type=int, help="public exponent")
    rsa_parser.add_argument(
        "--c",
        type=int,
        action="append",
        help="ciphertext; repeat it for Hastad broadcast",
    )
    rsa_parser.add_argument("--c1", type=int, help="first ciphertext")
    rsa_parser.add_argument("--e1", type=int, help="first exponent")
    rsa_parser.add_argument("--c2", type=int, help="second ciphertext")
    rsa_parser.add_argument("--e2", type=int, help="second exponent")
    rsa_parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="per-attack seconds (batch deadline when --jobs > 1)",
    )
    rsa_parser.add_argument(
        "--budget", type=float, default=None, help="total seconds for the sweep"
    )
    rsa_parser.add_argument(
        "--jobs", type=int, default=1, help="parallel worker processes (default: 1)"
    )
    rsa_parser.add_argument(
        "--max-cost", choices=COSTS, default=None, help="highest attack cost to run"
    )
    rsa_parser.add_argument(
        "--json", action="store_true", help="emit JSON instead of text"
    )
    rsa_parser.add_argument("--verbose", action="store_true", help="show every attempt")
    rsa_parser.add_argument(
        "--explain",
        action="store_true",
        help="show the matching attacks and why each one did or did not run",
    )
    rsa_parser.set_defaults(handler=_cmd_rsa)

    prng_parser = subparsers.add_parser(
        "prng", help="recover a toy generator state or search its seed"
    )
    prng_parser.add_argument(
        "generator",
        choices=[
            "glibc",
            "glibc_rand",
            "java",
            "lcg",
            "mt19937",
            "mt19937-partial",
            "php_mt_rand",
            "python",
            "xorshift128plus",
        ],
        help="generator family",
    )
    prng_parser.add_argument(
        "outputs",
        nargs="+",
        help="output values, or a file containing them",
    )
    prng_parser.add_argument(
        "--hex", action="store_true", help="parse outputs as hexadecimal"
    )
    prng_parser.add_argument(
        "--next", type=int, default=5, help="values to predict (default: 5)"
    )
    prng_parser.add_argument(
        "--bits",
        type=int,
        default=31,
        help="retained bits for partial MT (default: 31)",
    )
    prng_parser.add_argument(
        "--modulus", type=int, default=None, help="known LCG modulus"
    )
    prng_parser.add_argument(
        "--search-seed", action="store_true", help="brute-force the seed instead"
    )
    prng_parser.add_argument(
        "--max-seed",
        type=int,
        default=1 << 24,
        help="exclusive seed bound for --search-seed (default: 2**24)",
    )
    prng_parser.add_argument(
        "--jobs", type=int, default=1, help="parallel seed-search processes"
    )
    prng_parser.add_argument(
        "--checkpoint", type=Path, default=None, help="seed-search checkpoint file"
    )
    prng_parser.add_argument("--json", action="store_true", help="emit JSON")
    prng_parser.set_defaults(handler=_cmd_prng)

    crack_parser = subparsers.add_parser(
        "crack", help="crack a digest with masks, rules, hashcat or john"
    )
    crack_parser.add_argument("target", help="hex digest or raw hash")
    crack_parser.add_argument("--mask", default=None, help="hashcat-style mask")
    crack_parser.add_argument("--wordlist", default=None, help="wordlist path")
    crack_parser.add_argument(
        "--rules",
        action="append",
        default=None,
        help="hashcat rule; repeat for several rules",
    )
    crack_parser.add_argument(
        "--algorithm", default="sha256", help="hash algorithm (default: sha256)"
    )
    crack_parser.add_argument(
        "--mode", type=int, default=None, help="hashcat mode; overrides --algorithm"
    )
    crack_parser.add_argument(
        "--format", default=None, help="John format; overrides --algorithm"
    )
    crack_parser.add_argument(
        "--workers", "--jobs", dest="jobs", type=int, default=1, help="parallel workers"
    )
    crack_parser.add_argument(
        "--timeout", type=float, default=None, help="external tool timeout in seconds"
    )
    crack_parser.add_argument(
        "--checkpoint", type=Path, default=None, help="resume file for mask attacks"
    )
    crack_parser.add_argument(
        "--hashcat", action="store_true", help="delegate to hashcat"
    )
    crack_parser.add_argument("--john", action="store_true", help="delegate to john")
    crack_parser.add_argument("--json", action="store_true", help="emit JSON")
    crack_parser.set_defaults(handler=_cmd_crack)

    jwt_parser = subparsers.add_parser(
        "jwt", help="crack a JWT secret or forge alg=none/confusion tokens"
    )
    jwt_parser.add_argument("token", help="JWT string")
    jwt_parser.add_argument("--wordlist", default=None, help="wordlist path")
    jwt_parser.add_argument("--mask", default=None, help="hashcat-style mask")
    jwt_parser.add_argument(
        "--forge-none", action="store_true", help="rewrite the token with alg=none"
    )
    jwt_parser.add_argument(
        "--public-key", default=None, help="PEM public key for algorithm confusion"
    )
    jwt_parser.add_argument(
        "--algorithm",
        default="HS256",
        help="HMAC algorithm for confusion (default: HS256)",
    )
    jwt_parser.add_argument(
        "--workers", "--jobs", dest="jobs", type=int, default=1, help="parallel workers"
    )
    jwt_parser.add_argument("--json", action="store_true", help="emit JSON")
    jwt_parser.set_defaults(handler=_cmd_jwt)

    corpus_parser = subparsers.add_parser(
        "corpus", help="run the bundled CTF-style regression corpus"
    )
    corpus_parser.add_argument(
        "--path",
        type=Path,
        default=None,
        help="corpus directory (default: the repository corpus/)",
    )
    corpus_parser.add_argument(
        "--filter", default=None, help="only cases matching this text"
    )
    corpus_parser.add_argument(
        "--list", action="store_true", help="list matching cases without running them"
    )
    corpus_parser.add_argument(
        "--strict", action="store_true", help="treat skipped cases as failures"
    )
    corpus_parser.add_argument(
        "--timeout", type=float, default=None, help="per-case timeout in seconds"
    )
    corpus_parser.add_argument("--json", action="store_true", help="emit JSON")
    corpus_parser.set_defaults(handler=_cmd_corpus)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit status.

    ``0`` means something was recovered, ``1`` means nothing was found and
    ``2`` means the invocation itself failed.

    Example:
        >>> main(["solve", "--help"])  # doctest: +SKIP
        0
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (FermentanylError, OSError, TypeError, ValueError) as exc:
        print(f"ferm: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised by the console script
    raise SystemExit(main())
