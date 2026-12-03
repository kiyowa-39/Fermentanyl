"""Discover and invoke the public library API.

The command line exposes most library functions through a single generic
``ferm call`` command.  This module provides the machinery behind it: a
catalogue built by introspection, a resolver for ``module.function`` names and
a small value parser that turns command-line text into the types the functions
expect.

The parser accepts a few explicit prefixes so binary and structured values can
be passed without ambiguity:

``hex:0011ff``
    Hexadecimal bytes.
``b64:ZmVybWVudGFueWw=``
    Base64 bytes.
``str:hello``
    Literal text (useful when the value itself starts with a prefix).
``@path``
    Read the file at ``path`` (bytes for byte parameters, text for strings).
``json:{"k": 1}``
    JSON text, parsed when the target annotation is structured.

Example:
    >>> from fermentanyl.api import invoke
    >>> invoke("numtheory.modinv", ["17", "3120"])
    2753
    >>> invoke("classical.caesar_decrypt", ["KHOOR", "3"])
    'HELLO'
"""

from __future__ import annotations

import base64
import dataclasses
import difflib
import importlib
import inspect
import itertools
import json
import math
import re
import types
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union, get_args, get_origin, get_type_hints

from .errors import FermentanylError

__all__ = [
    "FunctionSpec",
    "Parameter",
    "call",
    "catalogue",
    "format_result",
    "invoke",
    "modules",
    "parse_value",
    "resolve",
    "to_jsonable",
]

#: Public modules that are exposed through the generic CLI.  ``cli`` itself is
#: omitted to avoid recursion; ``registry`` and ``results`` are data helpers.
_MODULE_NAMES = (
    "aes",
    "bruteforce",
    "classical",
    "corpus",
    "decoders",
    "des",
    "dh",
    "ecc",
    "extract",
    "flags",
    "hashes",
    "lattice",
    "lfsr",
    "mitm",
    "numtheory",
    "prng",
    "rsa",
    "secretsharing",
    "solve",
    "utils",
)

_EMPTY = inspect.Parameter.empty
_NONE_TYPE = type(None)
_MISSING = object()

_BOOL_TRUE = {"1", "true", "yes", "on", "y"}
_BOOL_FALSE = {"0", "false", "no", "off", "n"}


@dataclass(frozen=True)
class Parameter:
    """One parameter of a public function."""

    name: str
    kind: str
    annotation: Any
    default: Any = _EMPTY
    required: bool = False
    description: str = ""

    @property
    def takes_value(self) -> bool:
        """Whether the parameter expects a value on the command line."""
        return self.kind != "var_keyword"

    @property
    def callback(self) -> bool:
        """Whether the parameter expects a callable."""
        return _contains_callable(self.annotation)

    @property
    def annotation_text(self) -> str:
        """The parameter annotation as readable text."""
        return _annotation_text(self.annotation)

    @property
    def has_default(self) -> bool:
        """Whether the parameter has a default value."""
        return self.default is not _EMPTY

    @property
    def sequence(self) -> bool:
        """Whether the parameter accepts a sequence of values."""
        return _sequence_element(self.annotation) is not None

    @property
    def display(self) -> str:
        """A compact ``name=default`` form used in usage lines."""
        prefix = ""
        if self.kind == "var_positional":
            prefix = "*"
        elif self.kind == "var_keyword":
            prefix = "**"
        elif self.kind == "keyword_only":
            prefix = ""
        text = f"{prefix}{self.name}"
        if self.default is not _EMPTY:
            text += f"={_default_text(self.default)}"
        return text

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe description of the parameter."""
        return {
            "name": self.name,
            "kind": self.kind,
            "annotation": _annotation_text(self.annotation),
            "default": (
                None if self.default is _EMPTY else _default_text(self.default)
            ),
            "required": self.required,
            "callback": self.callback,
            "description": self.description,
        }


@dataclass(frozen=True)
class FunctionSpec:
    """A public function discovered in the library."""

    name: str
    module: str
    function: str
    summary: str
    signature: str
    parameters: tuple[Parameter, ...]
    func: Callable[..., Any] = field(repr=False, compare=False)
    returns: Any = _EMPTY

    @property
    def return_text(self) -> str:
        """The return annotation as readable text."""
        return _annotation_text(self.returns)

    @property
    def callback(self) -> bool:
        """Whether any parameter expects a callable."""
        return any(parameter.callback for parameter in self.parameters)

    @property
    def requires_callback(self) -> bool:
        """Whether the function cannot be called without a callback."""
        return any(
            parameter.callback and parameter.required for parameter in self.parameters
        )

    @property
    def usage(self) -> str:
        """A compact call signature, without annotations."""
        parts: list[str] = []
        keyword_only_added = False
        for parameter in self.parameters:
            if parameter.kind == "keyword_only" and not keyword_only_added:
                parts.append("*")
                keyword_only_added = True
            parts.append(parameter.display)
        return f"{self.name}({', '.join(parts)})"

    def find_parameter(self, name: str) -> Parameter:
        """Resolve a parameter by exact name or unambiguous prefix.

        Example:
            >>> resolve("aes.cbc_encrypt").find_parameter("plain").name
            'plaintext'
        """
        return _find_parameter(self, name)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe description of the function."""
        return {
            "name": self.name,
            "module": self.module,
            "function": self.function,
            "summary": self.summary,
            "signature": self.signature,
            "usage": self.usage,
            "returns": self.return_text,
            "callback": self.callback,
            "requires_callback": self.requires_callback,
            "parameters": [parameter.as_dict() for parameter in self.parameters],
        }


def modules() -> tuple[str, ...]:
    """Return the module names exposed through the generic API.

    Example:
        >>> "rsa" in modules()
        True
    """
    return _MODULE_NAMES


def _module(name: str) -> Any:
    return importlib.import_module(f".{name}", __package__)


def _annotation_text(annotation: Any) -> str:
    if annotation is _EMPTY:
        return ""
    if annotation is Any:
        return "Any"
    if isinstance(annotation, type):
        return annotation.__name__
    text = str(annotation)
    return (
        text.replace("typing.", "")
        .replace("collections.abc.", "")
        .replace("<class '", "")
        .replace("'>", "")
    )


def _default_text(value: Any) -> str:
    if isinstance(value, str):
        return repr(value)
    if isinstance(value, bytes):
        return f"hex:{value.hex()}"
    if value is None or isinstance(value, int | float | bool):
        return str(value)
    if isinstance(value, Path):
        return str(value)
    return repr(value)


def _contains_callable(annotation: Any) -> bool:
    if annotation is _EMPTY:
        return False
    if annotation is Callable:
        return True
    if get_origin(annotation) is Callable:
        return True
    return any(_contains_callable(arg) for arg in get_args(annotation))


def _parameter_description(func: Callable[..., Any], name: str) -> str:
    doc = inspect.getdoc(func) or ""
    match = re.search(
        rf"^\s*{re.escape(name)}\s*:\s*(.+?)(?=^\s*\w+\s*:|\Z)",
        doc,
        re.MULTILINE | re.DOTALL,
    )
    if not match:
        return ""
    return " ".join(match.group(1).split())


def _build_spec(module_name: str, func: Callable[..., Any]) -> FunctionSpec:
    try:
        hints = get_type_hints(func)
    except Exception:  # pragma: no cover - defensive for exotic annotations
        hints = getattr(func, "__annotations__", {})
    signature = inspect.signature(func)
    parameters: list[Parameter] = []
    for item in signature.parameters.values():
        annotation = hints.get(item.name, item.annotation)
        parameters.append(
            Parameter(
                name=item.name,
                kind=item.kind.name.lower(),
                annotation=annotation,
                default=item.default,
                required=item.default is _EMPTY
                and item.kind
                not in (
                    inspect.Parameter.VAR_POSITIONAL,
                    inspect.Parameter.VAR_KEYWORD,
                ),
                description=_parameter_description(func, item.name),
            )
        )
    doc = inspect.getdoc(func) or ""
    summary = doc.splitlines()[0].strip() if doc else ""
    return FunctionSpec(
        name=f"{module_name}.{func.__name__}",
        module=module_name,
        function=func.__name__,
        summary=summary,
        signature=f"{func.__name__}{signature}",
        parameters=tuple(parameters),
        func=func,
        returns=hints.get("return", signature.return_annotation),
    )


def catalogue(
    module: str | None = None, query: str | None = None
) -> tuple[FunctionSpec, ...]:
    """Return public functions, optionally filtered by module or text.

    Args:
        module: Only return functions from this module.
        query: Case-insensitive substring matched against the qualified name
            and the summary.

    Returns:
        Function specs sorted by module and function name.

    Example:
        >>> names = [spec.name for spec in catalogue(module="numtheory")]
        >>> "numtheory.factorint" in names
        True
    """
    selected = (module,) if module else _MODULE_NAMES
    specs: list[FunctionSpec] = []
    for module_name in selected:
        if module_name not in _MODULE_NAMES:
            raise FermentanylError(f"unknown module: {module_name}")
        obj = _module(module_name)
        for name, func in vars(obj).items():
            if name.startswith("_"):
                continue
            if not inspect.isfunction(func):
                continue
            if func.__module__ != obj.__name__:
                continue
            specs.append(_build_spec(module_name, func))
    specs.sort(key=lambda spec: (spec.module, spec.function))
    if query:
        needle = query.lower()
        specs = [
            spec
            for spec in specs
            if needle in spec.name.lower() or needle in spec.summary.lower()
        ]
    return tuple(specs)


def _all_specs() -> tuple[FunctionSpec, ...]:
    return catalogue()


def resolve(name: str) -> FunctionSpec:
    """Resolve a qualified function name to a spec.

    ``module.function`` always works.  A bare function name is accepted when it
    is unique across the exposed modules.  Hyphens and case are normalised.

    Args:
        name: Function name such as ``rsa.fermat_factor`` or ``factorint``.

    Returns:
        The matching :class:`FunctionSpec`.

    Raises:
        FermentanylError: if the name is unknown or ambiguous.

    Example:
        >>> resolve("numtheory.modinv").module
        'numtheory'
        >>> resolve("caesar_decrypt").name
        'classical.caesar_decrypt'
    """
    normalised = name.strip().replace("-", "_")
    specs = _all_specs()
    exact = [spec for spec in specs if spec.name.lower() == normalised.lower()]
    if exact:
        return exact[0]

    if "." in normalised:
        module_name, _, function = normalised.partition(".")
        matches = [
            spec
            for spec in specs
            if spec.module.lower() == module_name.lower()
            and spec.function.lower() == function.lower()
        ]
        if len(matches) == 1:
            return matches[0]

    bare = [spec for spec in specs if spec.function.lower() == normalised.lower()]
    if len(bare) == 1:
        return bare[0]
    if len(bare) > 1:
        options = ", ".join(spec.name for spec in bare)
        raise FermentanylError(f"ambiguous function {name!r}; use one of: {options}")

    choices = [spec.name for spec in specs]
    suggestions = difflib.get_close_matches(normalised, choices, n=3, cutoff=0.6)
    hint = f"; did you mean {', '.join(suggestions)}?" if suggestions else ""
    raise FermentanylError(f"unknown function {name!r}{hint}")


def _looks_like_json(text: str) -> bool:
    stripped = text.lstrip()
    return stripped.startswith(("{", "["))


def _json_value(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise FermentanylError(f"invalid JSON value: {exc}") from exc


def _read_path(path: str, *, binary: bool) -> Any:
    target = Path(path).expanduser()
    if binary:
        return target.read_bytes()
    return target.read_text(encoding="utf-8")


def _bytes_value(text: str) -> bytes:
    if text.startswith("@") and len(text) > 1:
        return _read_path(text[1:], binary=True)
    if text.startswith("file:"):
        return _read_path(text[5:], binary=True)
    if text.startswith("hex:"):
        cleaned = re.sub(r"[\s:_]", "", text[4:])
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise FermentanylError(f"invalid hexadecimal bytes: {exc}") from exc
    if text.startswith(("b64:", "base64:")):
        payload = text.split(":", 1)[1]
        try:
            return base64.b64decode(payload, validate=True)
        except ValueError as exc:
            raise FermentanylError(f"invalid base64 bytes: {exc}") from exc
    if text.startswith(("b32:", "base32:")):
        payload = text.split(":", 1)[1]
        try:
            return base64.b32decode(payload)
        except ValueError as exc:
            raise FermentanylError(f"invalid base32 bytes: {exc}") from exc
    if text.startswith(("b58:", "base58:")):
        payload = text.split(":", 1)[1]
        return _module("decoders").base58_decode(payload)
    if text.startswith(("str:", "text:", "utf8:")):
        return text.split(":", 1)[1].encode("utf-8")
    return text.encode("utf-8")


def _text_value(text: str) -> str:
    if text.startswith("@") and len(text) > 1:
        return _read_path(text[1:], binary=False)
    if text.startswith("file:"):
        return _read_path(text[5:], binary=False)
    if text.startswith(("str:", "text:", "utf8:")):
        return text.split(":", 1)[1]
    if text.startswith("hex:"):
        return _bytes_value(text).decode("utf-8")
    if text.startswith(("b64:", "base64:")):
        return _bytes_value(text).decode("utf-8")
    return text


def _bool_value(text: str | bool) -> bool:
    if isinstance(text, bool):
        return text
    lowered = text.strip().lower()
    if lowered in _BOOL_TRUE:
        return True
    if lowered in _BOOL_FALSE:
        return False
    raise FermentanylError(f"expected a boolean, got {text!r}")


def _int_value(text: str | int) -> int:
    if isinstance(text, int):
        return text
    cleaned = text.strip().replace("_", "")
    try:
        return int(cleaned, 0)
    except ValueError:
        try:
            return int(cleaned, 10)
        except ValueError as exc:
            raise FermentanylError(f"expected an integer, got {text!r}") from exc


def _float_value(text: str | float) -> float:
    if isinstance(text, float | int):
        return float(text)
    try:
        return float(text)
    except ValueError as exc:
        raise FermentanylError(f"expected a number, got {text!r}") from exc


def _union_args(annotation: Any) -> tuple[Any, ...]:
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        return get_args(annotation)
    return ()


def _sequence_element(annotation: Any) -> Any | None:
    origin = get_origin(annotation)
    if origin in (list, set, frozenset, Sequence, Iterable, Iterator):
        args = get_args(annotation)
        return args[0] if args else Any
    return None


def _has_bytes_prefix(text: str) -> bool:
    return text.startswith(
        ("@", "file:", "hex:", "b64:", "base64:", "b32:", "base32:", "b58:", "base58:")
    )


def _looks_like_int(text: str) -> bool:
    try:
        _int_value(text)
    except FermentanylError:
        return False
    return True


def _coerce_union(text: str, annotation: Any) -> Any:
    args = _union_args(annotation)
    if _NONE_TYPE in args and text.strip().lower() in {"", "none", "null", "nil"}:
        return None
    if _has_bytes_prefix(text) and bytes in args:
        return _bytes_value(text)
    if int in args and _looks_like_int(text):
        return _int_value(text)
    if float in args:
        try:
            return _float_value(text)
        except FermentanylError:
            pass
    if bool in args and text.strip().lower() in _BOOL_TRUE | _BOOL_FALSE:
        return _bool_value(text)
    if str in args:
        return _text_value(text)
    for candidate in args:
        if candidate is _NONE_TYPE:
            continue
        try:
            return _coerce(text, candidate)
        except FermentanylError:
            continue
    raise FermentanylError(f"cannot convert {text!r} to {_annotation_text(annotation)}")


def _split_items(text: str, element: Any) -> list[str]:
    if text.strip().startswith("["):
        parsed = _json_value(text)
        if not isinstance(parsed, list):
            raise FermentanylError("expected a JSON array")
        return [item if isinstance(item, str) else json.dumps(item) for item in parsed]
    if get_origin(element) in (tuple, dict) or dataclasses.is_dataclass(element):
        raise FermentanylError("use a JSON array for nested values")
    if "," in text:
        return [item.strip() for item in text.split(",")]
    numeric = _union_args(element)
    if element in (int, float, bool) or (
        numeric and all(arg in (int, float, bool) for arg in numeric)
    ):
        return text.split()
    return [text]


def _sequence_value(text: str, annotation: Any) -> list[Any]:
    element = _sequence_element(annotation) or Any
    return [_coerce(item, element) for item in _split_items(text, element)]


def _tuple_value(text: str, annotation: Any) -> tuple[Any, ...]:
    args = get_args(annotation)
    if text.strip().startswith("["):
        parsed = _json_value(text)
        if not isinstance(parsed, list):
            raise FermentanylError("expected a JSON array")
        raw = [item if isinstance(item, str) else json.dumps(item) for item in parsed]
    else:
        raw = [item.strip() for item in text.split(",")]
    if not args:
        return tuple(raw)
    if len(args) == 2 and args[1] is Ellipsis:
        return tuple(_coerce(item, args[0]) for item in raw)
    if len(raw) != len(args):
        raise FermentanylError(
            f"expected {len(args)} comma-separated values, got {len(raw)}"
        )
    return tuple(_coerce(item, arg) for item, arg in zip(raw, args, strict=True))


def _mapping_value(text: str, annotation: Any) -> dict[Any, Any]:
    if text.strip().startswith("{"):
        parsed = _json_value(text)
        if not isinstance(parsed, dict):
            raise FermentanylError("expected a JSON object")
    else:
        parsed = {}
        for item in text.split(","):
            if not item.strip():
                continue
            key, separator, value = item.partition("=")
            if not separator:
                raise FermentanylError(
                    "expected JSON or comma-separated key=value pairs"
                )
            parsed[key.strip()] = value.strip()
    args = get_args(annotation)
    if len(args) != 2:
        return dict(parsed)
    key_type, value_type = args
    return {
        _coerce(str(key), key_type): _coerce(value, value_type)
        for key, value in parsed.items()
    }


def _dataclass_hints(annotation: Any) -> dict[str, Any]:
    try:
        return get_type_hints(annotation)
    except Exception:  # pragma: no cover - defensive
        return {item.name: item.type for item in dataclasses.fields(annotation)}


def _dataclass_from_json(parsed: Mapping[str, Any], annotation: Any) -> Any:
    hints = _dataclass_hints(annotation)
    kwargs: dict[str, Any] = {}
    for item in dataclasses.fields(annotation):
        if item.name.startswith("_") or item.name not in parsed:
            continue
        kwargs[item.name] = _coerce_json(
            parsed[item.name], hints.get(item.name, item.type)
        )
    return annotation(**kwargs)


def _coerce_json(value: Any, annotation: Any) -> Any:
    if annotation is _EMPTY or annotation is Any:
        return value
    if isinstance(value, str):
        return _coerce(value, annotation)
    args = _union_args(annotation)
    if args:
        if value is None and _NONE_TYPE in args:
            return None
        for candidate in args:
            if candidate is _NONE_TYPE:
                continue
            try:
                return _coerce_json(value, candidate)
            except (FermentanylError, TypeError, ValueError):
                continue
        return value
    if dataclasses.is_dataclass(annotation) and isinstance(value, Mapping):
        return _dataclass_from_json(value, annotation)
    origin = get_origin(annotation)
    if isinstance(value, Mapping) and origin in (dict, Mapping):
        mapping_args = get_args(annotation)
        key_type = mapping_args[0] if mapping_args else Any
        value_type = mapping_args[1] if len(mapping_args) > 1 else Any
        return {
            _coerce_json(key, key_type): _coerce_json(item, value_type)
            for key, item in value.items()
        }
    if isinstance(value, list) and origin in (
        list,
        set,
        frozenset,
        Sequence,
        Iterable,
        Iterator,
        tuple,
    ):
        if origin is tuple:
            element_args = get_args(annotation)
            if len(element_args) == 2 and element_args[1] is Ellipsis:
                return tuple(_coerce_json(item, element_args[0]) for item in value)
            return tuple(
                _coerce_json(item, element)
                for item, element in zip(value, element_args, strict=False)
            )
        element = _sequence_element(annotation) or Any
        return [_coerce_json(item, element) for item in value]
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and annotation is float:
        return float(value)
    return value


def _dataclass_value(text: str, annotation: Any) -> Any:
    hints = _dataclass_hints(annotation)
    fields = [
        item for item in dataclasses.fields(annotation) if not item.name.startswith("_")
    ]

    if text.strip().startswith("{"):
        parsed = _json_value(text)
        if not isinstance(parsed, dict):
            raise FermentanylError("expected a JSON object")
        return _dataclass_from_json(parsed, annotation)

    if text.strip().startswith("["):
        parsed = _json_value(text)
        if not isinstance(parsed, list):
            raise FermentanylError("expected a JSON array")
        raw = [item if isinstance(item, str) else json.dumps(item) for item in parsed]
    else:
        raw = [item.strip() for item in text.split(",")]

    if annotation.__name__ == "Point" and len(raw) == 5:
        curve = _module("ecc").EllipticCurve(
            p=_int_value(raw[2]), a=_int_value(raw[3]), b=_int_value(raw[4])
        )
        return annotation(x=_int_value(raw[0]), y=_int_value(raw[1]), curve=curve)
    if len(raw) != len(fields):
        names = ", ".join(item.name for item in fields)
        raise FermentanylError(
            f"expected {len(fields)} comma-separated values ({names}), got {len(raw)}"
        )
    return annotation(
        **{
            item.name: _coerce(value, hints.get(item.name, item.type))
            for item, value in zip(fields, raw, strict=True)
        }
    )


def _coerce(text: Any, annotation: Any) -> Any:
    """Convert command-line text to the annotated type.

    Example:
        >>> _coerce("0x10", int)
        16
        >>> _coerce("hex:4142", bytes)
        b'AB'
    """
    if annotation is _EMPTY or annotation is Any:
        if isinstance(text, str) and _looks_like_json(text):
            return _json_value(text)
        return text
    if not isinstance(text, str):
        return _coerce_json(text, annotation)
    if annotation is str:
        return _text_value(text)
    if annotation is bool:
        return _bool_value(text)
    if annotation is int:
        return _int_value(text)
    if annotation is float:
        return _float_value(text)
    if annotation is bytes:
        return _bytes_value(text)
    if annotation is Path:
        return Path(text).expanduser()
    if annotation is _NONE_TYPE:
        if text.strip().lower() in {"", "none", "null"}:
            return None
        raise FermentanylError(f"expected None, got {text!r}")
    if _union_args(annotation):
        return _coerce_union(text, annotation)
    origin = get_origin(annotation)
    if origin in (list, set, frozenset, Sequence, Iterable, Iterator):
        return _sequence_value(text, annotation)
    if origin is tuple:
        return _tuple_value(text, annotation)
    if origin in (dict, Mapping):
        return _mapping_value(text, annotation)
    if origin is Callable:
        raise FermentanylError(
            "callback parameters cannot be supplied from the CLI; use the "
            "Python API for oracle-driven attacks"
        )
    if dataclasses.is_dataclass(annotation):
        return _dataclass_value(text, annotation)
    if isinstance(annotation, type) and issubclass(annotation, Path):
        return annotation(text).expanduser()
    if isinstance(annotation, type):
        try:
            return annotation(text)
        except (TypeError, ValueError) as exc:
            raise FermentanylError(
                f"cannot convert {text!r} to {_annotation_text(annotation)}"
            ) from exc
    return text


def parse_value(text: str, annotation: Any) -> Any:
    """Convert command-line text to an annotated Python value.

    Args:
        text: The command-line text, optionally prefixed with ``hex:``,
            ``b64:``, ``str:``, ``@`` or ``json:``.
        annotation: The target type, usually taken from a function signature.

    Returns:
        The converted value.

    Example:
        >>> parse_value("0x10", int)
        16
        >>> parse_value("1,2", tuple[int, int])
        (1, 2)
    """
    return _coerce(text, annotation)


def _option_name(parameter: Parameter) -> str:
    return parameter.name.replace("_", "-")


def _find_parameter(spec: FunctionSpec, name: str) -> Parameter:
    normalised = name.strip().lstrip("-").replace("-", "_")
    exact = [item for item in spec.parameters if item.name == normalised]
    if exact:
        return exact[0]
    matches = [item for item in spec.parameters if item.name.startswith(normalised)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        options = ", ".join(_option_name(item) for item in matches)
        raise FermentanylError(f"ambiguous parameter {name!r}; use one of: {options}")
    choices = [_option_name(item) for item in spec.parameters]
    suggestions = difflib.get_close_matches(normalised, choices, n=3, cutoff=0.6)
    hint = f"; did you mean {', '.join(suggestions)}?" if suggestions else ""
    raise FermentanylError(f"unknown parameter {name!r}{hint}")


def _coerce_option(parameter: Parameter, value: Any) -> Any:
    if isinstance(value, list):
        element = _sequence_element(parameter.annotation)
        if element is None:
            raise FermentanylError(
                f"parameter {_option_name(parameter)!r} does not accept repeats"
            )
        return [_coerce(item, element) for item in value]
    return _coerce(value, parameter.annotation)


def call(
    spec: FunctionSpec | str,
    positional: Sequence[str] = (),
    options: Mapping[str, Any] | None = None,
) -> Any:
    """Call a function with command-line style arguments.

    Args:
        spec: A :class:`FunctionSpec` or a resolvable function name.
        positional: Values for positional parameters, in signature order.
        options: Values keyed by parameter name.  Names may be unambiguous
            prefixes.  A list of values is accepted for sequence parameters.

    Returns:
        Whatever the function returns.

    Raises:
        FermentanylError: if a parameter is unknown, ambiguous, missing or
            cannot be converted to its annotated type.

    Example:
        >>> call("numtheory.modinv", ["17", "3120"])
        2753
        >>> call("classical.caesar_encrypt", options={"text": "HELLO", "shift": 3})
        'KHOOR'
    """
    function = resolve(spec) if isinstance(spec, str) else spec
    for parameter in function.parameters:
        if parameter.kind == "var_keyword":
            raise FermentanylError(
                f"{function.name} accepts **{parameter.name}; use the Python API"
            )
        if parameter.callback and parameter.required:
            raise FermentanylError(
                f"{function.name} needs a callable for {_option_name(parameter)!r}; "
                "use the Python API for oracle-driven attacks"
            )

    resolved: dict[str, Any] = {}
    for name, value in (options or {}).items():
        parameter = _find_parameter(function, name)
        if parameter.kind == "var_keyword":
            raise FermentanylError(
                f"{function.name} accepts **{parameter.name}; use the Python API"
            )
        resolved[parameter.name] = value

    var_positional: Parameter | None = None
    remaining = list(positional)
    for parameter in function.parameters:
        if parameter.kind == "var_positional":
            var_positional = parameter
            break
        if parameter.kind == "keyword_only":
            continue
        if parameter.name in resolved:
            continue
        if remaining:
            resolved[parameter.name] = remaining.pop(0)

    arguments: list[Any] = []
    if remaining:
        if var_positional is None:
            positional_count = len(
                [
                    parameter
                    for parameter in function.parameters
                    if parameter.kind.startswith("positional")
                ]
            )
            raise FermentanylError(
                f"{function.name} takes at most {positional_count} "
                "positional argument(s)"
            )
        arguments = [_coerce(item, var_positional.annotation) for item in remaining]

    kwargs: dict[str, Any] = {}
    for parameter in function.parameters:
        if parameter.kind in ("var_positional", "var_keyword"):
            continue
        if parameter.name in resolved:
            kwargs[parameter.name] = _coerce_option(parameter, resolved[parameter.name])
        elif parameter.required:
            raise FermentanylError(
                f"missing required parameter --{_option_name(parameter)} "
                f"for {function.name}"
            )

    positional_values: list[Any] = []
    for parameter in function.parameters:
        if parameter.kind != "positional_only":
            continue
        if parameter.name in kwargs:
            positional_values.append(kwargs.pop(parameter.name))
        elif parameter.default is not _EMPTY:
            positional_values.append(parameter.default)
        else:
            raise FermentanylError(
                f"missing required parameter --{_option_name(parameter)} "
                f"for {function.name}"
            )
    return function.func(*positional_values, *arguments, **kwargs)


def invoke(
    name: str,
    arguments: Sequence[str] = (),
    *,
    options: Mapping[str, Any] | None = None,
) -> Any:
    """Resolve ``name`` and call it with positional arguments and options.

    Example:
        >>> invoke("utils.to_hex", ["hi"])
        '6869'
    """
    return call(resolve(name), arguments, options)


def to_jsonable(value: Any) -> Any:
    """Convert a return value into JSON-safe data.

    Bytes become hexadecimal strings, paths become strings and dataclasses
    become dictionaries.

    Example:
        >>> to_jsonable(b"AB")
        '4142'
        >>> to_jsonable((1, b"x"))
        [1, '78']
    """
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    if isinstance(value, Path):
        return str(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: to_jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
            if not field.name.startswith("_")
        }
    if isinstance(value, Mapping):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, tuple | list | set | frozenset):
        return [to_jsonable(item) for item in value]
    if isinstance(value, float) and math.isnan(value):
        return "nan"
    if value is None or isinstance(value, int | float | str | bool):
        return value
    return repr(value)


def format_result(value: Any) -> str:
    """Format a return value for terminal output.

    Example:
        >>> format_result(b"AB")
        'AB'
        >>> print(format_result({"a": 1}))
        {
          "a": 1
        }
    """
    if isinstance(value, bytes | bytearray | memoryview):
        data = bytes(value)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.hex()
    if isinstance(value, str):
        return value
    if dataclasses.is_dataclass(value) or isinstance(
        value, Mapping | tuple | list | set | frozenset
    ):
        return json.dumps(to_jsonable(value), indent=2, sort_keys=True)
    if isinstance(value, Iterator):
        items = list(itertools.islice(value, 1000))
        return json.dumps(to_jsonable(items), indent=2)
    return str(value)
