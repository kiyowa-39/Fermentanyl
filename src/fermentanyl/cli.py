"""Command-line entry point: ``ferm <command>`` and ``ferm help``.

The CLI is a thin layer over :mod:`fermentanyl.solve`, the attack registry and
the process-based timeout helpers.  It is intentionally usable from scripts:
``--json`` emits machine-readable output and the exit status is ``0`` only when
something was recovered.  Help is available through ``ferm help``,
``ferm help <command>`` and ``ferm help flags``; every long flag also accepts
any unambiguous prefix such as ``--v`` for ``--verbose``.

Example:
    >>> main(["rsa", "--n", "1009", "--n", "1013"])  # doctest: +SKIP
    1
"""

from __future__ import annotations

import argparse
import dataclasses
import difflib
import itertools
import json
import os
import re
import shutil
import sys
import textwrap
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__, api, bruteforce, corpus, diagnostics, prng
from .backends import map_parallel, run_with_timeout
from .decoders import auto_decode, decode_candidates
from .errors import (
    AttackNotApplicable,
    AttackTimeout,
    FermentanylError,
    MissingDependencyError,
)
from .extract import extract, extract_rsa
from .flags import find_flags
from .registry import COSTS, Attack, categories, find, get
from .registry import attacks as registered_attacks
from .results import STRONG, VERIFIED, AttackResult, Attempt, Budget
from .solve import classify, solve

__all__ = ["GRAPE", "build_parser", "main", "render_help", "run_attacks"]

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

GRAPE = "🍇"
"""The only emoji the command-line front end prints."""

_COMMAND_ORDER = (
    "solve",
    "extract",
    "decode",
    "flag",
    "rsa",
    "prng",
    "crack",
    "jwt",
    "corpus",
    "doctor",
    "completion",
    "call",
    "functions",
    "help",
)
_COMMAND_ALIASES: dict[str, tuple[str, ...]] = {
    "solve": ("s",),
    "extract": ("ex",),
    "decode": ("dec", "d"),
    "flag": ("fl",),
    "rsa": ("r",),
    "prng": ("p",),
    "crack": ("c",),
    "jwt": ("j",),
    "corpus": ("co",),
    "doctor": ("doc",),
    "completion": ("comp",),
    "call": ("x", "invoke"),
    "functions": ("fn", "f", "api"),
    "help": ("h",),
}
_ALIAS_TO_COMMAND = {
    alias: command for command, aliases in _COMMAND_ALIASES.items() for alias in aliases
}


@dataclass(frozen=True)
class _CommandInfo:
    """Short help metadata for one subcommand."""

    summary: str
    examples: tuple[str, ...]


_COMMAND_INFO: dict[str, _CommandInfo] = {
    "solve": _CommandInfo(
        "Identify and decode challenge data",
        (
            "ferm solve challenge.txt",
            "ferm solve challenge.txt --json --explain",
            "ferm solve - --no-classical",
        ),
    ),
    "extract": _CommandInfo(
        "Show structured RSA values, JSON or key material",
        (
            "ferm extract challenge.txt",
            "ferm extract public.pem --json",
            "cat challenge.txt | ferm extract",
        ),
    ),
    "decode": _CommandInfo(
        "Peel encoding and compression layers",
        (
            "ferm decode challenge.txt",
            "ferm decode challenge.txt --all",
            "cat challenge.txt | ferm decode",
        ),
    ),
    "flag": _CommandInfo(
        "Extract flag-shaped tokens from text or files",
        (
            "ferm flag challenge.txt",
            "ferm flag output.txt --all",
            "ferm flag notes.txt --prefix HTB --prefix picoCTF",
        ),
    ),
    "rsa": _CommandInfo(
        "Run registered attacks against RSA values",
        (
            "ferm rsa --n 3233 --e 17 --c 2790",
            "ferm rsa --file challenge.txt --json",
            "ferm rsa --n 3233 --json --explain",
            "ferm rsa --n 3233 --jobs 4 --budget 30",
        ),
    ),
    "prng": _CommandInfo(
        "Recover a toy generator state or search its seed",
        (
            "ferm prng java 1019800440 3683314421 --json",
            "ferm prng python outputs.txt --search-seed --max-seed 1000000",
        ),
    ),
    "crack": _CommandInfo(
        "Crack a digest with masks, rules, hashcat or john",
        (
            'ferm crack 7902699b... --mask "?d?d?d"',
            "ferm crack 7902699b... --wordlist words.txt --rules u",
            "ferm crack 7902699b... --hashcat",
        ),
    ),
    "jwt": _CommandInfo(
        "Crack a JWT secret or forge alg=none/confusion tokens",
        (
            'ferm jwt "$TOKEN" --wordlist secrets.txt',
            'ferm jwt "$TOKEN" --forge-none',
            'ferm jwt "$TOKEN" --public-key public.pem',
        ),
    ),
    "corpus": _CommandInfo(
        "Run the bundled CTF-style regression corpus",
        (
            "ferm corpus",
            "ferm corpus --list",
            "ferm corpus --filter rsa --strict",
        ),
    ),
    "doctor": _CommandInfo(
        "Check the installation and optional dependencies",
        (
            "ferm doctor",
            "ferm doctor --json",
        ),
    ),
    "completion": _CommandInfo(
        "Print a bash, zsh or fish completion script",
        (
            "ferm completion",
            "ferm completion zsh > ~/.zfunc/_ferm",
            "ferm completion fish | source",
        ),
    ),
    "call": _CommandInfo(
        "Call any public library function",
        (
            "ferm call numtheory.modinv --a 17 --m 3120",
            "ferm call aes.cbc_encrypt --plaintext hello --key 00010203...",
            "ferm call rsa.fermat_factor 1022117 --json",
            "ferm call ecc.smart_attack --args-json @challenge.json",
        ),
    ),
    "functions": _CommandInfo(
        "List and search callable library functions",
        (
            "ferm functions",
            "ferm functions rsa",
            "ferm functions --module ecc --signatures",
            "ferm functions --json",
        ),
    ),
    "help": _CommandInfo(
        "Show help for a command, topic or every flag",
        (
            "ferm help",
            "ferm help rsa",
            "ferm help flags",
            "ferm help attacks",
        ),
    ),
}

_TOPICS: dict[str, str] = {
    "flags": "Every flag, its short aliases and shortest unambiguous prefix",
    "attacks": "Registered attacks by category, cost, inputs and optional dependency",
    "examples": "Recipes for common challenge shapes",
}

_QUICK_START = (
    "ferm solve challenge.txt",
    "ferm rsa --n 3233 --e 17 --c 2790",
    "ferm functions rsa",
    "ferm call numtheory.modinv --a 17 --m 3120",
    "ferm doctor",
    "ferm help flags",
)


def _terminal_width() -> int:
    columns = shutil.get_terminal_size(fallback=(100, 24)).columns
    return min(max(columns, 60), 120)


def _canonical_command(name: str) -> str | None:
    if name in _COMMAND_INFO:
        return name
    return _ALIAS_TO_COMMAND.get(name)


def _subparsers(parser: argparse.ArgumentParser) -> argparse._SubParsersAction | None:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    return None


def _command_parser(
    parser: argparse.ArgumentParser, name: str
) -> argparse.ArgumentParser | None:
    canonical = _canonical_command(name)
    if canonical is None:
        return None
    action = _subparsers(parser)
    if action is None:
        return None
    return action.choices.get(canonical)


def _command_name(parser: argparse.ArgumentParser) -> str | None:
    parts = parser.prog.split()
    if len(parts) < 2:
        return None
    return _canonical_command(parts[-1])


def _command_names(parser: argparse.ArgumentParser) -> list[str]:
    action = _subparsers(parser)
    return list(action.choices) if action is not None else []


def _help_hint(parser: argparse.ArgumentParser) -> str:
    command = _command_name(parser)
    return f"ferm help {command}" if command else "ferm help"


def _long_options(parser: argparse.ArgumentParser) -> list[str]:
    options: list[str] = []
    for action in parser._actions:
        options.extend(
            option for option in action.option_strings if option.startswith("--")
        )
    return options


def _shortest_prefix(parser: argparse.ArgumentParser, option: str) -> str | None:
    """Return the shortest unambiguous long form of ``option``."""
    if not option.startswith("--") or len(option) <= 2:
        return None
    known = _long_options(parser)
    for end in range(3, len(option) + 1):
        prefix = option[:end]
        if prefix == option:
            return option
        if sum(candidate.startswith(prefix) for candidate in known) == 1:
            return prefix
    return option


def _action_takes_value(action: argparse.Action) -> bool:
    return not isinstance(action, argparse._SubParsersAction) and action.nargs != 0


def _action_metavar(action: argparse.Action) -> str:
    if not _action_takes_value(action):
        return ""
    metavar = action.metavar
    if metavar is None and action.choices:
        metavar = "{" + ",".join(str(choice) for choice in action.choices) + "}"
    if metavar is None:
        metavar = action.dest.upper().replace("_", "-")
    if isinstance(metavar, tuple):
        metavar = " ".join(metavar)
    nargs = action.nargs
    if nargs in (None, 1):
        return f" {metavar}"
    if nargs == "?":
        return f" [{metavar}]"
    if nargs in ("*", "+"):
        return f" [{metavar} ...]"
    if isinstance(nargs, int):
        return " " + " ".join([metavar] * nargs)
    return f" {metavar}"


def _action_display(action: argparse.Action) -> str:
    parts = list(action.option_strings)
    if not parts:
        return ""
    value = _action_metavar(action)
    if value:
        parts[-1] += value
    return ", ".join(parts)


def _positional_display(action: argparse.Action) -> str:
    metavar = action.metavar or action.dest.upper().replace("_", "-")
    if action.nargs in ("*", "+", argparse.REMAINDER):
        return f"{metavar} ..."
    if action.nargs == "?":
        return f"[{metavar}]"
    return str(metavar)


def _flag_label(parser: argparse.ArgumentParser, action: argparse.Action) -> str:
    label = _action_display(action)
    longs = [option for option in action.option_strings if option.startswith("--")]
    if longs:
        prefix = _shortest_prefix(parser, longs[0])
        if prefix and prefix not in action.option_strings:
            label += f"  ({prefix})"
    return label


def _option_rows(
    parser: argparse.ArgumentParser, *, include_help: bool = True
) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for action in parser._actions:
        if not action.option_strings or isinstance(action, argparse._SubParsersAction):
            continue
        if not include_help and isinstance(action, argparse._HelpAction):
            continue
        if action.help is argparse.SUPPRESS:
            continue
        rows.append((_flag_label(parser, action), action.help or ""))
    return rows


def _positional_rows(parser: argparse.ArgumentParser) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for action in parser._actions:
        if action.option_strings or isinstance(action, argparse._SubParsersAction):
            continue
        if action.help is argparse.SUPPRESS:
            continue
        rows.append((_positional_display(action), action.help or ""))
    return rows


def _format_rows(rows: Sequence[tuple[str, str]], width: int) -> str:
    if not rows:
        return "  (none)"
    left_width = min(max(len(left) for left, _ in rows), max(24, width // 2))
    lines: list[str] = []
    for left, right in rows:
        if len(left) > left_width:
            lines.append(f"  {left}")
            prefix = " " * (left_width + 4)
        else:
            prefix = f"  {left:<{left_width}}  "
        available = max(20, width - len(prefix))
        wrapped = textwrap.wrap(right, width=available) or [""]
        lines.append(prefix + wrapped[0])
        lines.extend(" " * len(prefix) + extra for extra in wrapped[1:])
    return "\n".join(lines)


def _usage_chunks(parser: argparse.ArgumentParser) -> list[str]:
    chunks = [parser.prog]
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            chunks.append(f"{action.metavar or '<command>'} ...")
            continue
        if action.option_strings:
            option = action.option_strings[0]
            chunk = f"{option}{_action_metavar(action)}"
            chunks.append(chunk if action.required else f"[{chunk}]")
        elif action.nargs == argparse.REMAINDER:
            chunks.append(f"[{_positional_display(action)}]")
        else:
            chunks.append(_positional_display(action))
    return chunks


def _usage(parser: argparse.ArgumentParser, width: int) -> str:
    chunks = _usage_chunks(parser)
    lines = ["  " + chunks[0]]
    for chunk in chunks[1:]:
        candidate = f"{lines[-1]} {chunk}"
        if len(candidate) <= width:
            lines[-1] = candidate
        else:
            lines.append("    " + chunk)
    return "\n".join(lines)


def _option_dict(
    parser: argparse.ArgumentParser, action: argparse.Action
) -> dict[str, Any]:
    longs = [option for option in action.option_strings if option.startswith("--")]
    return {
        "flags": list(action.option_strings),
        "display": _action_display(action),
        "prefix": _shortest_prefix(parser, longs[0]) if longs else None,
        "takes_value": _action_takes_value(action),
        "description": action.help or "",
    }


def _render_overview(parser: argparse.ArgumentParser, width: int) -> str:
    lines = [
        f"{GRAPE} fermentanyl {__version__}",
        "CTF crypto triage and attack runner.",
        "",
        f"{GRAPE} Usage",
        "  ferm <command> [options]",
        "  ferm help [command|topic]",
        "  ferm help flags",
        "",
        f"{GRAPE} Commands",
    ]
    command_rows = []
    for name in _COMMAND_ORDER:
        aliases = _COMMAND_ALIASES.get(name, ())
        label = name if not aliases else f"{name} ({', '.join(aliases)})"
        command_rows.append((label, _COMMAND_INFO[name].summary))
    lines.append(_format_rows(command_rows, width))
    lines.extend(["", f"{GRAPE} Quick start"])
    lines.extend(f"  {example}" for example in _QUICK_START)
    lines.extend(["", f"{GRAPE} Topics"])
    lines.append(_format_rows(list(_TOPICS.items()), width))
    lines.extend(["", f"{GRAPE} Global options"])
    lines.append(_format_rows(_option_rows(parser), width))
    lines.extend(
        [
            "",
            f"{GRAPE} Flag abbreviations",
            "  Any unambiguous prefix works: --v is --verbose where available,",
            "  and --js is --json. Ambiguous prefixes list their candidates.",
            "  Run `ferm help <command>` or `ferm help flags` for details.",
        ]
    )
    return "\n".join(lines)


def _render_command(parser: argparse.ArgumentParser, command: str, width: int) -> str:
    info = _COMMAND_INFO[command]
    aliases = _COMMAND_ALIASES.get(command, ())
    title = f"{GRAPE} ferm {command}"
    if aliases:
        title += f"  (alias: {', '.join(aliases)})"
    lines = [title, ""]
    if parser.description:
        lines.extend([textwrap.fill(parser.description, width=width), ""])
    lines.extend([f"{GRAPE} Usage", _usage(parser, width), ""])
    positionals = _positional_rows(parser)
    if positionals:
        lines.extend([f"{GRAPE} Arguments", _format_rows(positionals, width), ""])
    lines.extend(
        [
            f"{GRAPE} Options",
            _format_rows(_option_rows(parser), width),
            "",
            f"{GRAPE} Examples",
        ]
    )
    lines.extend(f"  {example}" for example in info.examples)
    lines.extend(
        [
            "",
            f"{GRAPE} Shortcuts",
            "  Any unambiguous long-flag prefix works: --v is --verbose.",
            "  Run `ferm help flags` for every flag and its shortest prefix.",
        ]
    )
    return "\n".join(lines)


def _render_flags(parser: argparse.ArgumentParser, width: int) -> str:
    lines = [
        f"{GRAPE} fermentanyl {__version__} flag reference",
        "",
        "Any unambiguous long-flag prefix works: --v is --verbose where available.",
        "The value in parentheses is the shortest unambiguous prefix.",
        "In `ferm rsa`, --j is ambiguous; use --jo (--jobs) or --js (--json).",
        "",
    ]
    sections: list[tuple[str, argparse.ArgumentParser]] = [("Global", parser)]
    for name in _COMMAND_ORDER:
        sub = _command_parser(parser, name)
        if sub is not None:
            sections.append((f"ferm {name}", sub))
    for title, sub in sections:
        lines.extend(
            [
                f"{GRAPE} {title}",
                _format_rows(_option_rows(sub), width),
                "",
            ]
        )
    return "\n".join(lines).rstrip()


def _render_attacks(width: int) -> str:
    lines = [f"{GRAPE} Registered attacks", ""]
    for category in categories():
        group = [
            attack for attack in registered_attacks() if attack.category == category
        ]
        lines.append(f"{GRAPE} {category} ({len(group)})")
        rows = []
        for attack in group:
            deps = (
                f"  deps: {', '.join(attack.optional_deps)}"
                if attack.optional_deps
                else ""
            )
            description = (
                f"{attack.summary}  inputs: {', '.join(attack.input_types)}{deps}"
            )
            rows.append((f"{attack.name} [{attack.cost}]", description))
        lines.extend([_format_rows(rows, width), ""])
    return "\n".join(lines).rstrip()


def _render_examples() -> str:
    lines = [f"{GRAPE} Recipes", ""]
    for name in _COMMAND_ORDER:
        lines.append(f"{GRAPE} {name}")
        lines.extend(f"  {example}" for example in _COMMAND_INFO[name].examples)
        lines.append("")
    return "\n".join(lines).rstrip()


def _overview_json(parser: argparse.ArgumentParser) -> dict[str, Any]:
    return {
        "version": __version__,
        "commands": [
            {
                "name": name,
                "aliases": list(_COMMAND_ALIASES.get(name, ())),
                "summary": _COMMAND_INFO[name].summary,
            }
            for name in _COMMAND_ORDER
        ],
        "topics": [
            {"name": name, "description": description}
            for name, description in _TOPICS.items()
        ],
        "global_options": [
            _option_dict(parser, action)
            for action in parser._actions
            if action.option_strings
        ],
    }


def _command_json(parser: argparse.ArgumentParser, command: str) -> dict[str, Any]:
    return {
        "command": command,
        "aliases": list(_COMMAND_ALIASES.get(command, ())),
        "summary": _COMMAND_INFO[command].summary,
        "description": parser.description or "",
        "usage": parser.format_usage().strip(),
        "arguments": [
            {"display": _positional_display(action), "description": action.help or ""}
            for action in parser._actions
            if not action.option_strings
            and not isinstance(action, argparse._SubParsersAction)
        ],
        "options": [
            _option_dict(parser, action)
            for action in parser._actions
            if action.option_strings
        ],
        "examples": list(_COMMAND_INFO[command].examples),
    }


def _flags_json(parser: argparse.ArgumentParser) -> dict[str, Any]:
    global_options = _overview_json(parser)["global_options"]
    sections = [{"command": "global", "options": global_options}]
    for name in _COMMAND_ORDER:
        sub = _command_parser(parser, name)
        if sub is not None:
            sections.append(
                {
                    "command": name,
                    "aliases": list(_COMMAND_ALIASES.get(name, ())),
                    "options": [
                        _option_dict(sub, action)
                        for action in sub._actions
                        if action.option_strings
                    ],
                }
            )
    return {
        "abbreviation": "any unambiguous prefix of a long flag",
        "sections": sections,
    }


def render_help(parser: argparse.ArgumentParser) -> str:
    """Render the grape-branded help for ``parser``.

    Args:
        parser: The root ``ferm`` parser or one of its subparsers.

    Returns:
        The help text, including usage, options and examples.

    Example:
        >>> "ferm help flags" in render_help(build_parser())
        True
    """
    width = _terminal_width()
    command = _command_name(parser)
    if command is None:
        text = _render_overview(parser, width)
    else:
        text = _render_command(parser, command, width)
    return text if text.endswith("\n") else text + "\n"


def _suggest_options(parser: argparse.ArgumentParser, token: str) -> list[str]:
    if not token.startswith("--"):
        return []
    return difflib.get_close_matches(token, _long_options(parser), n=3, cutoff=0.6)


def _suggestion_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Return the active subparser for the most recent argv, if any."""
    raw_args = getattr(parser, "_raw_args", ())
    for token in raw_args:
        if token.startswith("-"):
            continue
        sub = _command_parser(parser, token)
        if sub is not None:
            return sub
    return parser


class FermentanylParser(argparse.ArgumentParser):
    """Argument parser with grape-branded help and typo suggestions."""

    def parse_args(
        self,
        args: Sequence[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> argparse.Namespace:
        self._raw_args = list(sys.argv[1:] if args is None else args)
        return super().parse_args(args, namespace)

    def format_help(self) -> str:
        return render_help(self)

    def error(self, message: str) -> None:
        hint = ""
        active = _suggestion_parser(self)
        unrecognized = re.search(r"unrecognized arguments: (--?[\w-]+)", message)
        if unrecognized:
            suggestions = _suggest_options(active, unrecognized.group(1))
            if suggestions:
                hint = f"\n{GRAPE} did you mean {', '.join(suggestions)}?"
        invalid = re.search(r"invalid choice: '([^']+)'", message)
        if invalid:
            suggestions = difflib.get_close_matches(
                invalid.group(1), _command_names(self), n=3
            )
            if suggestions:
                hint = f"\n{GRAPE} did you mean {', '.join(suggestions)}?"
        if "ambiguous option" in message:
            hint = f"\n{GRAPE} use a longer prefix or run `{_help_hint(self)}`."
        active.print_usage(sys.stderr)
        self.exit(
            2,
            f"{GRAPE} {self.prog}: error: {message}{hint}\n"
            f"{GRAPE} hint: run `{_help_hint(self)}`.\n",
        )


def _jsonable(value: Any) -> Any:
    """Convert bytes, dataclasses and containers into JSON-safe values."""
    return api.to_jsonable(value)


def _format_value(value: Any) -> str:
    if isinstance(value, bytes | bytearray | memoryview):
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(value).hex()
    if isinstance(value, dict):
        return json.dumps(_jsonable(value), sort_keys=True)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return json.dumps(_jsonable(value), sort_keys=True)
    return str(value)


def _read_input(path: Path) -> bytes:
    if str(path) == "-":
        return sys.stdin.buffer.read()
    return path.read_bytes()


def _read_optional_input(path: Path | None) -> bytes:
    """Read ``path``, falling back to standard input when it is omitted."""
    if path is not None:
        return _read_input(path)
    if sys.stdin.isatty():
        raise ValueError("provide a file or pipe data on standard input")
    return sys.stdin.buffer.read()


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
        call = {
            attack.parameter(field): params[field]
            for field in attack.input_types
            if field in params
        }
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
    print(f"{GRAPE} attacks matching the supplied inputs:")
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
        print(f"{GRAPE} {result.attack}: {_format_value(result.value)}")
        print(f"  confidence: {result.confidence:.2f}, elapsed: {result.elapsed:.3f}s")
    else:
        print(f"{GRAPE} no attack succeeded")
    if verbose:
        for attempt in result.tried:
            line = f"  {attempt.attack}: {attempt.status} ({attempt.elapsed:.3f}s)"
            if attempt.failure:
                line += f" - {attempt.failure}"
            print(line)


def _cmd_solve(args: argparse.Namespace) -> int:
    data = _read_optional_input(args.path)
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
                f"{GRAPE} classification: "
                f"{classification['kind']} "
                f"({classification['score']:.1f})"
            )
            print("  detection order: " + " -> ".join(_DETECTION_ORDER))
        print(f"{GRAPE} kind: {result['kind']}")
        print(f"  value: {_format_value(result['value'])}")
        if args.verbose or args.explain:
            details = result.get("details") or {}
            if details:
                print("  details: " + json.dumps(_jsonable(details), sort_keys=True))
    return 0 if result["kind"] != "raw" else 1


def _cmd_extract(args: argparse.Namespace) -> int:
    data = _read_optional_input(args.path)
    result = extract(data)
    if args.json:
        print(json.dumps(_jsonable(result), indent=2, sort_keys=True))
    else:
        print(f"{GRAPE} kind: {result['kind']}")
        print(f"  value: {_format_value(result['value'])}")
        details = result.get("details") or {}
        if details:
            print("  details: " + json.dumps(_jsonable(details), sort_keys=True))
    return 0 if result["kind"] != "raw" else 1


def _text_value(value: bytes) -> str | None:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _cmd_decode(args: argparse.Namespace) -> int:
    data = _read_optional_input(args.path)
    if args.all and args.raw:
        raise ValueError("--raw cannot be combined with --all")
    if args.json and args.raw:
        raise ValueError("--raw cannot be combined with --json")

    if args.all:
        candidates = decode_candidates(data)
        if args.json:
            payload = {
                "candidates": [
                    {
                        "kind": candidate.kind,
                        "score": candidate.score,
                        "value": _jsonable(candidate.value),
                        "text": _text_value(candidate.value),
                    }
                    for candidate in candidates
                ]
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
        elif not candidates:
            print("no decoding candidates")
        else:
            print(f"{GRAPE} candidates:")
            for candidate in candidates:
                print(
                    f"  {candidate.kind:<12} {candidate.score:7.3f}  "
                    f"{_format_value(candidate.value)}"
                )
        return 0 if candidates else 1

    decoded, steps = auto_decode(data, max_depth=args.max_depth)
    if args.raw:
        sys.stdout.buffer.write(decoded)
    elif args.json:
        payload = {
            "steps": steps,
            "value": _jsonable(decoded),
            "text": _text_value(decoded),
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"{GRAPE} decoded: {_format_value(decoded)}")
        print(f"  steps: {' -> '.join(steps) if steps else '(none)'}")
    return 0 if steps else 1


def _cmd_flag(args: argparse.Namespace) -> int:
    data = _read_optional_input(args.path)
    found = find_flags(
        data,
        patterns=args.pattern,
        prefixes=args.prefix,
        include_defaults=not args.no_defaults,
        ignore_case=not args.case_sensitive,
    )
    if not args.all:
        found = found[:1]
    if args.json:
        payload = {"flags": found, "count": len(found)}
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif not found:
        print("no flag found")
    else:
        for flag in found:
            print(flag)
    return 0 if found else 1


def _rsa_params(args: argparse.Namespace) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if args.file is not None:
        params.update(extract_rsa(_read_optional_input(args.file)))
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
            "provide at least one of --n, --e, --c, --c1, --e1, --c2, --e2 or --file"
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


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = diagnostics.diagnose()
    if args.json:
        print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
        return 0 if report.ok else 1

    print(f"{GRAPE} fermentanyl {report.version}")
    print(f"  python: {report.python} ({report.implementation})")
    print(f"  platform: {report.platform}")
    print(f"  package: {report.package_path}")
    native = "yes" if report.native else "no (pure-Python fallback)"
    print(f"  native seed search: {native}")
    print()
    print(f"{GRAPE} Dependencies")
    for dependency in report.dependencies:
        status = "ok" if dependency.available else "MISSING"
        kind = "required" if dependency.required else "optional"
        print(f"  {status:<8} {dependency.name:<16} {kind:<8} {dependency.purpose}")
        if not dependency.available and dependency.install:
            print(f"           install: {dependency.install}")
    print()
    print(f"{GRAPE} Corpus")
    summary = report.corpus
    if summary:
        print(f"  {summary['cases']} cases in {summary['path']}")
        print(f"  categories: {', '.join(summary['categories'])}")
    else:
        print("  no corpus manifest found; run `ferm corpus` from a checkout")
    if not report.ok:
        print()
        print(
            f"{GRAPE} Required dependencies are missing; "
            "reinstall with `pip install fermentanyl`."
        )
    return 0 if report.ok else 1


_SHELLS = ("bash", "zsh", "fish")


def _default_shell() -> str:
    """Infer a completion shell from ``$SHELL``, falling back to bash."""
    shell = Path(os.environ.get("SHELL", "")).name
    return shell if shell in _SHELLS else "bash"


def _completion_options(
    parser: argparse.ArgumentParser, command: str
) -> list[tuple[str, str]]:
    """Return every option string for ``command`` with its help text."""
    sub = _command_parser(parser, command)
    if sub is None:
        return []
    options: list[tuple[str, str]] = []
    for action in sub._actions:
        if not action.option_strings:
            continue
        help_text = " ".join((action.help or "").split())
        options.extend((option, help_text) for option in action.option_strings)
    return options


def _completion_pattern(command: str) -> str:
    """Return the shell ``case`` pattern for a command and its aliases."""
    return "|".join((command, *_COMMAND_ALIASES.get(command, ())))


def _bash_completion(parser: argparse.ArgumentParser) -> str:
    words = list(_COMMAND_ORDER)
    for aliases in _COMMAND_ALIASES.values():
        words.extend(aliases)
    words.extend(("-h", "--help", "-V", "--version"))
    lines = [
        "# bash completion for fermentanyl",
        '# install with: eval "$(ferm completion bash)"',
        "_ferm_completion() {",
        "    local cur opts",
        '    cur="${COMP_WORDS[COMP_CWORD]}"',
        '    local commands="' + " ".join(words) + '"',
        "    if [[ ${COMP_CWORD} -eq 1 ]]; then",
        '        COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )',
        "        return 0",
        "    fi",
        '    case "${COMP_WORDS[1]}" in',
    ]
    for command in _COMMAND_ORDER:
        options = " ".join(option for option, _ in _completion_options(parser, command))
        lines.extend(
            [
                f"        {_completion_pattern(command)})",
                f'            opts="{options}"',
                "            ;;",
            ]
        )
    lines.extend(
        [
            "        *)",
            '            opts=""',
            "            ;;",
            "    esac",
            "    if [[ ${cur} == -* ]]; then",
            '        COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )',
            "    else",
            '        COMPREPLY=( $(compgen -f -- "${cur}") )',
            "    fi",
            "    return 0",
            "}",
            "complete -o bashdefault -o default -F _ferm_completion ferm",
        ]
    )
    return "\n".join(lines)


def _zsh_completion(parser: argparse.ArgumentParser) -> str:
    lines = [
        "#compdef ferm",
        "# zsh completion for fermentanyl",
        "# install with: ferm completion zsh > ~/.zfunc/_ferm",
        "",
        "_ferm() {",
        "  local -a commands",
        "  commands=(",
    ]
    for command in _COMMAND_ORDER:
        summary = _COMMAND_INFO[command].summary.replace("'", "")
        lines.append(f"    '{command}:{summary}'")
    lines.extend(
        [
            "  )",
            "  if (( CURRENT == 2 )); then",
            "    _describe -t commands 'ferm command' commands",
            "    return",
            "  fi",
            "  local -a opts",
            '  case "${words[2]}" in',
        ]
    )
    for command in _COMMAND_ORDER:
        lines.append(f"    {_completion_pattern(command)})")
        lines.append("      opts=(")
        for option, help_text in _completion_options(parser, command):
            description = help_text.replace("'", "").replace("[", "(").replace("]", ")")
            lines.append(f"        '{option}[{description}]'")
        lines.extend(["      )", "      ;;"])
    lines.extend(
        [
            "    *) opts=() ;;",
            "  esac",
            "  _arguments -s $opts '*:file:_files'",
            "}",
            "",
            '_ferm "$@"',
        ]
    )
    return "\n".join(lines)


def _fish_completion(parser: argparse.ArgumentParser) -> str:
    lines = [
        "# fish completion for fermentanyl",
        "# install with: ferm completion fish | source",
        "complete -c ferm -e",
        "complete -c ferm -f",
    ]
    for command in _COMMAND_ORDER:
        summary = _COMMAND_INFO[command].summary.replace("'", "")
        lines.append(
            f"complete -c ferm -n '__fish_use_subcommand' -a {command} -d '{summary}'"
        )
    seen: set[tuple[str, str]] = set()
    for command in _COMMAND_ORDER:
        aliases = " ".join((command, *_COMMAND_ALIASES.get(command, ())))
        for option, help_text in _completion_options(parser, command):
            key = (aliases, option)
            if key in seen:
                continue
            seen.add(key)
            description = help_text.replace("'", "")
            flag = f"-l {option[2:]}" if option.startswith("--") else f"-s {option[1:]}"
            lines.append(
                f"complete -c ferm -n '__fish_seen_subcommand_from {aliases}' "
                f"{flag} -d '{description}'"
            )
    return "\n".join(lines)


def _render_completion(shell: str, parser: argparse.ArgumentParser) -> str:
    """Render a completion script for ``shell``."""
    renderers = {
        "bash": _bash_completion,
        "zsh": _zsh_completion,
        "fish": _fish_completion,
    }
    return renderers[shell](parser)


def _cmd_completion(args: argparse.Namespace) -> int:
    shell = args.shell or _default_shell()
    script = _render_completion(shell, build_parser())
    if args.output is not None:
        Path(args.output).write_text(script + "\n", encoding="utf-8")
    else:
        print(script)
    return 0


def _render_function_help(spec: api.FunctionSpec, width: int) -> str:
    lines = [f"{GRAPE} {spec.name}", ""]
    if spec.summary:
        lines.extend([textwrap.fill(spec.summary, width=width), ""])
    lines.extend([f"{GRAPE} Usage", f"  ferm call {spec.name} [options]", ""])
    rows: list[tuple[str, str]] = []
    for parameter in spec.parameters:
        flag = "--" + parameter.name.replace("_", "-")
        if parameter.annotation is bool:
            flag += " / " + "--no-" + parameter.name.replace("_", "-")
        else:
            flag += " VALUE"
        if parameter.kind == "var_positional":
            flag += " ..."
        if parameter.callback and parameter.required:
            flag += "  [callback]"
        detail = parameter.annotation_text
        if parameter.has_default:
            detail += f" (default: {parameter.default!r})"
        if parameter.description:
            detail += f" - {parameter.description}"
        rows.append((flag, detail))
    lines.extend([f"{GRAPE} Parameters", _format_rows(rows, width)])
    lines.extend(
        [
            "",
            f"{GRAPE} Values",
            "  hex:0011ff   hexadecimal bytes",
            "  b64:...      base64 bytes",
            "  str:...      literal text",
            "  @path        read a file",
            "  json:...     structured JSON",
            "",
            f"{GRAPE} Examples",
            f"  ferm call {spec.name} --help",
            f"  ferm functions {spec.module}",
        ]
    )
    return "\n".join(lines)


def _load_json_argument(text: str) -> Any:
    if text.startswith("@") and len(text) > 1:
        text = Path(text[1:]).expanduser().read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise FermentanylError(f"invalid JSON arguments: {exc}") from exc


def _parse_call_arguments(
    spec: api.FunctionSpec, tokens: Sequence[str]
) -> tuple[list[str], dict[str, Any], dict[str, Any]]:
    positional: list[str] = []
    options: dict[str, Any] = {}
    control: dict[str, Any] = {
        "json": False,
        "raw": False,
        "help": False,
        "output": None,
    }
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            positional.extend(tokens[index + 1 :])
            break
        if token in ("-h", "--help"):
            control["help"] = True
            index += 1
            continue
        if token in ("-j", "--json"):
            control["json"] = True
            index += 1
            continue
        if token in ("-r", "--raw"):
            control["raw"] = True
            index += 1
            continue
        if token in ("-o", "--output"):
            if index + 1 >= len(tokens):
                raise FermentanylError("--output needs a path")
            control["output"] = Path(tokens[index + 1]).expanduser()
            index += 2
            continue
        if token.startswith("--output="):
            control["output"] = Path(token.split("=", 1)[1]).expanduser()
            index += 1
            continue
        if token == "--args-json" or token.startswith("--args-json="):
            if token == "--args-json":
                if index + 1 >= len(tokens):
                    raise FermentanylError("--args-json needs a JSON object or @file")
                payload = _load_json_argument(tokens[index + 1])
                index += 2
            else:
                payload = _load_json_argument(token.split("=", 1)[1])
                index += 1
            if not isinstance(payload, dict):
                raise FermentanylError("--args-json must contain a JSON object")
            options.update(payload)
            continue
        if token.startswith("--"):
            name, separator, inline = token[2:].partition("=")
            negated = False
            try:
                parameter = spec.find_parameter(name)
            except FermentanylError:
                if not name.startswith("no-"):
                    raise
                parameter = spec.find_parameter(name[3:])
                negated = True
            if parameter.annotation is bool and (negated or separator):
                if negated:
                    options[parameter.name] = False
                else:
                    options[parameter.name] = inline
                index += 1
                continue
            if parameter.annotation is bool and not separator:
                if index + 1 < len(tokens) and tokens[index + 1].lower() in {
                    "true",
                    "false",
                    "yes",
                    "no",
                    "on",
                    "off",
                    "1",
                    "0",
                }:
                    options[parameter.name] = tokens[index + 1]
                    index += 2
                else:
                    options[parameter.name] = True
                    index += 1
                continue
            if separator:
                value = inline
            else:
                if index + 1 >= len(tokens):
                    raise FermentanylError(
                        f"--{parameter.name.replace('_', '-')} needs a value"
                    )
                value = tokens[index + 1]
                if value.startswith("--"):
                    raise FermentanylError(
                        f"--{parameter.name.replace('_', '-')} needs a value"
                    )
                index += 1
            if parameter.name in options:
                if not parameter.sequence:
                    raise FermentanylError(
                        f"--{parameter.name.replace('_', '-')} was given more than once"
                    )
                existing = options[parameter.name]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    options[parameter.name] = [existing, value]
            else:
                options[parameter.name] = value
            index += 1
            continue
        if (
            token.startswith("-")
            and token != "-"
            and re.fullmatch(r"-\d+(?:\.\d+)?", token) is None
        ):
            raise FermentanylError(f"unknown option {token!r}; use --name")
        positional.append(token)
        index += 1
    return positional, options, control


def _write_result(value: Any, path: Path) -> None:
    if isinstance(value, bytes | bytearray | memoryview):
        data = bytes(value)
        if str(path) == "-":
            sys.stdout.buffer.write(data)
        else:
            path.write_bytes(data)
        return
    text = api.format_result(value)
    if str(path) == "-":
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    else:
        path.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8")


def _cmd_call(args: argparse.Namespace) -> int:
    if not args.name:
        print(f"{GRAPE} usage: ferm call <module.function> [options]")
        print(f"{GRAPE} hint: run `ferm functions` to list functions.")
        return 2
    spec = api.resolve(args.name)
    positional, options, control = _parse_call_arguments(spec, args.values)
    if control["help"]:
        print(_render_function_help(spec, _terminal_width()))
        return 0

    result = api.call(spec, positional, options)
    truncated = False
    if isinstance(result, Iterator):
        items = list(itertools.islice(result, 1000))
        truncated = next(result, None) is not None
        result = items
    if truncated:
        print(f"{GRAPE} note: output truncated to 1000 items", file=sys.stderr)

    json_output = args.json or control["json"]
    raw_output = args.raw or control["raw"]
    output = args.output or control["output"]
    if output is not None:
        if json_output:
            payload = {"function": spec.name, "result": api.to_jsonable(result)}
            text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
            if str(output) == "-":
                sys.stdout.write(text)
            else:
                output.write_text(text, encoding="utf-8")
        else:
            _write_result(result, output)
        return 0

    if json_output:
        payload = {"function": spec.name, "result": api.to_jsonable(result)}
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif raw_output:
        if isinstance(result, bytes | bytearray | memoryview):
            sys.stdout.buffer.write(bytes(result))
        elif isinstance(result, str):
            sys.stdout.write(result)
        else:
            raise FermentanylError(
                "--raw needs a bytes or text result; use --json for structured data"
            )
    else:
        print(f"{GRAPE} {spec.name}: {api.format_result(result)}")
    return 0 if result is not None else 1


def _cmd_functions(args: argparse.Namespace) -> int:
    module = args.module
    query = args.query
    if module is None and query in api.modules():
        module, query = query, None
    specs = list(api.catalogue(module=module, query=query))
    if args.callbacks:
        specs = [spec for spec in specs if spec.requires_callback]
    if args.json:
        payload = {"functions": [spec.as_dict() for spec in specs]}
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if specs else 1

    width = _terminal_width()
    lines = [f"{GRAPE} fermentanyl API ({len(specs)} functions)", ""]
    for module_name in api.modules():
        group = [spec for spec in specs if spec.module == module_name]
        if not group:
            continue
        lines.append(f"{GRAPE} {module_name} ({len(group)})")
        rows: list[tuple[str, str]] = []
        for spec in group:
            label = spec.signature if args.signatures else spec.name
            if spec.requires_callback:
                label += "  [callback]"
            rows.append((label, spec.summary))
        lines.extend([_format_rows(rows, width), ""])
    if not specs:
        lines.append("  (none)")
    lines.extend(
        [
            f"{GRAPE} Tips",
            "  ferm call <function> --help   show parameters and value formats",
            "  ferm functions --json         machine-readable catalogue",
        ]
    )
    print("\n".join(lines))
    return 0 if specs else 1


def _cmd_help(args: argparse.Namespace) -> int:
    parser = build_parser()
    topic = args.topic
    width = _terminal_width()

    if topic is None or topic in {"commands", "overview"}:
        if args.json:
            print(json.dumps(_overview_json(parser), indent=2, sort_keys=True))
        else:
            print(_render_overview(parser, width))
        return 0

    command = _canonical_command(topic)
    if command is not None:
        sub = _command_parser(parser, command)
        if sub is not None:
            if args.json:
                payload = _command_json(sub, command)
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(_render_command(sub, command, width))
            return 0

    if topic == "flags":
        if args.json:
            print(json.dumps(_flags_json(parser), indent=2, sort_keys=True))
        else:
            print(_render_flags(parser, width))
        return 0
    if topic == "attacks":
        if args.json:
            payload = {"attacks": [attack.as_dict() for attack in registered_attacks()]}
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(_render_attacks(width))
        return 0
    if topic == "examples":
        if args.json:
            payload = {
                "commands": [
                    {
                        "name": name,
                        "examples": list(_COMMAND_INFO[name].examples),
                    }
                    for name in _COMMAND_ORDER
                ]
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(_render_examples())
        return 0

    choices = [*_COMMAND_ORDER, *_TOPICS, "commands", "overview"]
    suggestions = difflib.get_close_matches(topic, choices, n=3)
    print(f"{GRAPE} ferm: error: unknown help topic {topic!r}", file=sys.stderr)
    if suggestions:
        print(f"{GRAPE} did you mean: {', '.join(suggestions)}?", file=sys.stderr)
    print(
        f"{GRAPE} hint: run `ferm help` to list commands and topics.",
        file=sys.stderr,
    )
    return 2


def build_parser() -> argparse.ArgumentParser:
    """Build the ``ferm`` argument parser.

    Example:
        >>> parser = build_parser()
        >>> parser.prog
        'ferm'
    """
    parser = FermentanylParser(
        prog="ferm",
        description="CTF crypto triage and attack runner.",
        allow_abbrev=True,
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    solve_parser = subparsers.add_parser(
        "solve",
        aliases=list(_COMMAND_ALIASES["solve"]),
        help="identify and decode challenge data",
        description=(
            "Identify and decode challenge data: flags, encodings, hashes, "
            "RSA values, classical ciphers and more."
        ),
    )
    solve_parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=None,
        help="challenge file, or '-' / omit for standard input",
    )
    solve_parser.add_argument(
        "-j", "--json", action="store_true", help="emit JSON instead of text"
    )
    solve_parser.add_argument(
        "-v", "--verbose", action="store_true", help="show detection details"
    )
    solve_parser.add_argument(
        "-e",
        "--explain",
        action="store_true",
        help="show the detection order and details",
    )
    solve_parser.add_argument(
        "-d",
        "--max-depth",
        type=int,
        default=10,
        help="maximum encoding layers to peel (default: 10)",
    )
    solve_parser.add_argument(
        "-C",
        "--no-classical",
        action="store_true",
        help="skip Caesar and single-byte XOR heuristics",
    )
    solve_parser.set_defaults(handler=_cmd_solve)

    extract_parser = subparsers.add_parser(
        "extract",
        aliases=list(_COMMAND_ALIASES["extract"]),
        help="show structured RSA values, JSON or key material",
        description=(
            "Extract RSA integers from PEM/DER keys, JSON, Base64-wrapped JSON "
            "or labelled challenge text without running an attack."
        ),
    )
    extract_parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=None,
        help="challenge file, or '-' / omit for standard input",
    )
    extract_parser.add_argument(
        "-j", "--json", action="store_true", help="emit JSON instead of text"
    )
    extract_parser.set_defaults(handler=_cmd_extract)

    decode_parser = subparsers.add_parser(
        "decode",
        aliases=list(_COMMAND_ALIASES["decode"]),
        help="peel encoding and compression layers",
        description=(
            "Repeatedly decode encoding and compression layers, or list every "
            "single-layer candidate when the automatic ranking picks wrong."
        ),
    )
    decode_parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=None,
        help="challenge file, or '-' / omit for standard input",
    )
    decode_parser.add_argument(
        "-d",
        "--max-depth",
        type=int,
        default=10,
        help="maximum layers to peel (default: 10)",
    )
    decode_parser.add_argument(
        "-a",
        "--all",
        action="store_true",
        help="list every single-layer candidate instead of peeling",
    )
    decode_parser.add_argument("-j", "--json", action="store_true", help="emit JSON")
    decode_parser.add_argument(
        "-r",
        "--raw",
        action="store_true",
        help="write the decoded bytes to standard output without decoration",
    )
    decode_parser.set_defaults(handler=_cmd_decode)

    flag_parser = subparsers.add_parser(
        "flag",
        aliases=list(_COMMAND_ALIASES["flag"]),
        help="extract flag-shaped tokens from text or files",
        description=(
            "Find flag{...}, CTF{...} and event-prefixed tokens, or supply your "
            "own prefixes and regular expressions."
        ),
    )
    flag_parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=None,
        help="challenge file, or '-' / omit for standard input",
    )
    flag_parser.add_argument(
        "-a", "--all", action="store_true", help="print every match, not just the first"
    )
    flag_parser.add_argument(
        "-p",
        "--prefix",
        action="append",
        default=None,
        help="extra literal prefix such as HTB; repeat for several",
    )
    flag_parser.add_argument(
        "-P",
        "--pattern",
        action="append",
        default=None,
        help="extra regular expression; repeat for several",
    )
    flag_parser.add_argument(
        "--no-defaults",
        action="store_true",
        help="only use the supplied prefixes and patterns",
    )
    flag_parser.add_argument(
        "-c",
        "--case-sensitive",
        action="store_true",
        help="match prefixes and patterns case-sensitively",
    )
    flag_parser.add_argument("-j", "--json", action="store_true", help="emit JSON")
    flag_parser.set_defaults(handler=_cmd_flag)

    rsa_parser = subparsers.add_parser(
        "rsa",
        aliases=list(_COMMAND_ALIASES["rsa"]),
        help="run registered attacks against RSA values",
        description=(
            "Run every registered attack whose inputs are present, cheapest "
            "first, and verify each result against the supplied values."
        ),
    )
    rsa_parser.add_argument(
        "-f",
        "--file",
        type=Path,
        default=None,
        help="read n/e/c/... from a challenge file, PEM or DER key ('-' for stdin)",
    )
    rsa_parser.add_argument(
        "-n",
        "--n",
        type=int,
        action="append",
        help="modulus; repeat it for Hastad broadcast",
    )
    rsa_parser.add_argument("-e", "--e", type=int, help="public exponent")
    rsa_parser.add_argument(
        "-c",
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
        "-t",
        "--timeout",
        type=float,
        default=None,
        help="per-attack seconds (batch deadline when --jobs > 1)",
    )
    rsa_parser.add_argument(
        "-b", "--budget", type=float, default=None, help="total seconds for the sweep"
    )
    rsa_parser.add_argument(
        "-w",
        "--jobs",
        type=int,
        default=1,
        help="parallel worker processes (default: 1)",
    )
    rsa_parser.add_argument(
        "-m",
        "--max-cost",
        choices=COSTS,
        default=None,
        help="highest attack cost to run",
    )
    rsa_parser.add_argument(
        "-j", "--json", action="store_true", help="emit JSON instead of text"
    )
    rsa_parser.add_argument(
        "-v", "--verbose", action="store_true", help="show every attempt"
    )
    rsa_parser.add_argument(
        "-x",
        "--explain",
        action="store_true",
        help="show the matching attacks and why each one did or did not run",
    )
    rsa_parser.set_defaults(handler=_cmd_rsa)

    prng_parser = subparsers.add_parser(
        "prng",
        aliases=list(_COMMAND_ALIASES["prng"]),
        help="recover a toy generator state or search its seed",
        description=(
            "Recover a toy generator state from consecutive outputs, predict "
            "future values, or brute-force the seed."
        ),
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
        "-x", "--hex", action="store_true", help="parse outputs as hexadecimal"
    )
    prng_parser.add_argument(
        "-n", "--next", type=int, default=5, help="values to predict (default: 5)"
    )
    prng_parser.add_argument(
        "-b",
        "--bits",
        type=int,
        default=31,
        help="retained bits for partial MT (default: 31)",
    )
    prng_parser.add_argument(
        "-m", "--modulus", type=int, default=None, help="known LCG modulus"
    )
    prng_parser.add_argument(
        "-s", "--search-seed", action="store_true", help="brute-force the seed instead"
    )
    prng_parser.add_argument(
        "-M",
        "--max-seed",
        type=int,
        default=1 << 24,
        help="exclusive seed bound for --search-seed (default: 2**24)",
    )
    prng_parser.add_argument(
        "-w", "--jobs", type=int, default=1, help="parallel seed-search processes"
    )
    prng_parser.add_argument(
        "-c",
        "--checkpoint",
        type=Path,
        default=None,
        help="seed-search checkpoint file",
    )
    prng_parser.add_argument("-j", "--json", action="store_true", help="emit JSON")
    prng_parser.set_defaults(handler=_cmd_prng)

    crack_parser = subparsers.add_parser(
        "crack",
        aliases=list(_COMMAND_ALIASES["crack"]),
        help="crack a digest with masks, rules, hashcat or john",
        description=(
            "Crack a digest with the built-in mask, rule or dictionary engine, "
            "or delegate to hashcat or john."
        ),
    )
    crack_parser.add_argument("target", help="hex digest or raw hash")
    crack_parser.add_argument("-m", "--mask", default=None, help="hashcat-style mask")
    crack_parser.add_argument("-W", "--wordlist", default=None, help="wordlist path")
    crack_parser.add_argument(
        "-r",
        "--rules",
        action="append",
        default=None,
        help="hashcat rule; repeat for several rules",
    )
    crack_parser.add_argument(
        "-a",
        "--algorithm",
        default="sha256",
        help="hash algorithm (default: sha256)",
    )
    crack_parser.add_argument(
        "-M",
        "--mode",
        type=int,
        default=None,
        help="hashcat mode; overrides --algorithm",
    )
    crack_parser.add_argument(
        "-f", "--format", default=None, help="John format; overrides --algorithm"
    )
    crack_parser.add_argument(
        "-w",
        "--workers",
        "--jobs",
        dest="jobs",
        type=int,
        default=1,
        help="parallel workers",
    )
    crack_parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=None,
        help="external tool timeout in seconds",
    )
    crack_parser.add_argument(
        "-c",
        "--checkpoint",
        type=Path,
        default=None,
        help="resume file for mask attacks",
    )
    crack_parser.add_argument(
        "-H", "--hashcat", action="store_true", help="delegate to hashcat"
    )
    crack_parser.add_argument(
        "-J", "--john", action="store_true", help="delegate to john"
    )
    crack_parser.add_argument("-j", "--json", action="store_true", help="emit JSON")
    crack_parser.set_defaults(handler=_cmd_crack)

    jwt_parser = subparsers.add_parser(
        "jwt",
        aliases=list(_COMMAND_ALIASES["jwt"]),
        help="crack a JWT secret or forge alg=none/confusion tokens",
        description=(
            "Crack a JWT HMAC secret, rewrite a token with alg=none, or forge "
            "an RSA-to-HS256 algorithm-confusion token."
        ),
    )
    jwt_parser.add_argument("token", help="JWT string")
    jwt_parser.add_argument("-w", "--wordlist", default=None, help="wordlist path")
    jwt_parser.add_argument("-m", "--mask", default=None, help="hashcat-style mask")
    jwt_parser.add_argument(
        "-n",
        "--forge-none",
        action="store_true",
        help="rewrite the token with alg=none",
    )
    jwt_parser.add_argument(
        "-k",
        "--public-key",
        default=None,
        help="PEM public key for algorithm confusion",
    )
    jwt_parser.add_argument(
        "-a",
        "--algorithm",
        default="HS256",
        help="HMAC algorithm for confusion (default: HS256)",
    )
    jwt_parser.add_argument(
        "-W",
        "--workers",
        "--jobs",
        dest="jobs",
        type=int,
        default=1,
        help="parallel workers",
    )
    jwt_parser.add_argument("-j", "--json", action="store_true", help="emit JSON")
    jwt_parser.set_defaults(handler=_cmd_jwt)

    corpus_parser = subparsers.add_parser(
        "corpus",
        aliases=list(_COMMAND_ALIASES["corpus"]),
        help="run the bundled CTF-style regression corpus",
        description=(
            "Run the bundled CTF-style regression corpus, list cases, or filter "
            "by category."
        ),
    )
    corpus_parser.add_argument(
        "-p",
        "--path",
        type=Path,
        default=None,
        help="corpus directory (default: the repository corpus/)",
    )
    corpus_parser.add_argument(
        "-f", "--filter", default=None, help="only cases matching this text"
    )
    corpus_parser.add_argument(
        "-l",
        "--list",
        action="store_true",
        help="list matching cases without running them",
    )
    corpus_parser.add_argument(
        "-s", "--strict", action="store_true", help="treat skipped cases as failures"
    )
    corpus_parser.add_argument(
        "-t", "--timeout", type=float, default=None, help="per-case timeout in seconds"
    )
    corpus_parser.add_argument("-j", "--json", action="store_true", help="emit JSON")
    corpus_parser.set_defaults(handler=_cmd_corpus)

    doctor_parser = subparsers.add_parser(
        "doctor",
        aliases=list(_COMMAND_ALIASES["doctor"]),
        help="check the installation and optional dependencies",
        description=(
            "Show the package version, interpreter, platform, optional backend "
            "availability and corpus status.  Exit status is 1 when a required "
            "dependency is missing."
        ),
    )
    doctor_parser.add_argument(
        "-j", "--json", action="store_true", help="emit JSON instead of text"
    )
    doctor_parser.set_defaults(handler=_cmd_doctor)

    completion_parser = subparsers.add_parser(
        "completion",
        aliases=list(_COMMAND_ALIASES["completion"]),
        help="print a bash, zsh or fish completion script",
        description=(
            "Print a shell completion script for `ferm`, or write it with "
            "--output.  The shell defaults to the one named by $SHELL."
        ),
    )
    completion_parser.add_argument(
        "shell",
        nargs="?",
        choices=_SHELLS,
        default=None,
        help="target shell (default: guessed from $SHELL, then bash)",
    )
    completion_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="write the script to a file instead of standard output",
    )
    completion_parser.set_defaults(handler=_cmd_completion)

    call_parser = subparsers.add_parser(
        "call",
        aliases=list(_COMMAND_ALIASES["call"]),
        help="call any public library function",
        description=(
            "Call any public library function by name.  Values accept hex:, "
            "b64:, str:, @file and json: prefixes, and any unambiguous "
            "--parameter prefix works."
        ),
    )
    call_parser.add_argument(
        "name",
        nargs="?",
        help="module.function, or a function name that is unique",
    )
    call_parser.add_argument(
        "values",
        nargs=argparse.REMAINDER,
        help="positional values and --parameter options",
    )
    call_parser.add_argument(
        "-j", "--json", action="store_true", help="emit JSON instead of text"
    )
    call_parser.add_argument(
        "-r",
        "--raw",
        action="store_true",
        help="write a bytes or text result to standard output without decoration",
    )
    call_parser.add_argument(
        "-o", "--output", type=Path, default=None, help="write the result to a file"
    )
    call_parser.set_defaults(handler=_cmd_call)

    functions_parser = subparsers.add_parser(
        "functions",
        aliases=list(_COMMAND_ALIASES["functions"]),
        help="list and search callable library functions",
        description=(
            "List every public function exposed by `ferm call`, optionally "
            "filtered by module, name or summary."
        ),
    )
    functions_parser.add_argument(
        "query", nargs="?", default=None, help="filter by name or summary text"
    )
    functions_parser.add_argument(
        "-m", "--module", default=None, help="only functions from this module"
    )
    functions_parser.add_argument(
        "-s",
        "--signatures",
        action="store_true",
        help="show full signatures instead of names",
    )
    functions_parser.add_argument(
        "-c",
        "--callbacks",
        action="store_true",
        help="only functions that need a Python callback",
    )
    functions_parser.add_argument("-j", "--json", action="store_true", help="emit JSON")
    functions_parser.set_defaults(handler=_cmd_functions)

    help_parser = subparsers.add_parser(
        "help",
        aliases=list(_COMMAND_ALIASES["help"]),
        help="show help for a command, topic or every flag",
        description=(
            "Show the grape-branded help overview, one command's options and "
            "examples, or the flag reference."
        ),
    )
    help_parser.add_argument(
        "topic",
        nargs="?",
        default=None,
        help="command or topic: flags, attacks, examples",
    )
    help_parser.add_argument(
        "-j", "--json", action="store_true", help="emit machine-readable help"
    )
    help_parser.set_defaults(handler=_cmd_help)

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
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 2
    if getattr(args, "command", None) is None:
        sys.stdout.write(render_help(parser))
        return 0
    try:
        return int(args.handler(args))
    except (FermentanylError, OSError, TypeError, ValueError) as exc:
        print(f"{GRAPE} ferm: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised by the console script
    raise SystemExit(main())
