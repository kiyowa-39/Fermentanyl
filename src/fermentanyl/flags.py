"""Find CTF flags in text with the usual prefixes or your own patterns.

Flags are ordinary text, so there is no way to be certain that a brace-delimited
token is the challenge flag.  These helpers are deliberately small: they collect
matches in document order, remove duplicates and leave the decision to you.

Example:
    >>> find_flags("noise flag{fermenting} more CTF{wine}")
    ['flag{fermenting}', 'CTF{wine}']
    >>> first_flag("nothing to see here") is None
    True
"""

from __future__ import annotations

import re
from collections.abc import Sequence

__all__ = ["DEFAULT_PATTERN", "find_flags", "first_flag", "has_flag"]

DEFAULT_PATTERN = r"(?:\bflag|\b[a-z0-9_]*ctf)\{[^{}\r\n]{1,256}\}"
"""Matches ``flag{...}``, ``CTF{...}`` and event prefixes such as ``picoCTF{...}``."""

_MAX_FLAG_LENGTH = 256


def _as_text(data: str | bytes | bytearray | memoryview) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data).decode("utf-8", "replace")
    raise TypeError(f"expected text or bytes, got {type(data).__name__}")


def _compile(
    patterns: Sequence[str] | None,
    prefixes: Sequence[str] | None,
    include_defaults: bool,
    ignore_case: bool,
) -> list[re.Pattern[str]]:
    sources: list[str] = []
    if include_defaults:
        sources.append(DEFAULT_PATTERN)
    if patterns is not None:
        for pattern in patterns:
            if not isinstance(pattern, str) or not pattern:
                raise ValueError("patterns must be non-empty strings")
            sources.append(pattern)
    if prefixes is not None:
        for prefix in prefixes:
            if not isinstance(prefix, str) or not prefix:
                raise ValueError("prefixes must be non-empty strings")
            sources.append(
                rf"\b{re.escape(prefix)}\{{[^{{}}\r\n]{{1,{_MAX_FLAG_LENGTH}}}}}"
            )
    if not sources:
        raise ValueError("no flag patterns to search for")
    flags = re.IGNORECASE if ignore_case else 0
    return [re.compile(source, flags) for source in sources]


def find_flags(
    data: str | bytes | bytearray | memoryview,
    *,
    patterns: Sequence[str] | None = None,
    prefixes: Sequence[str] | None = None,
    include_defaults: bool = True,
    ignore_case: bool = True,
) -> list[str]:
    """Return every distinct flag match, in the order it first appears.

    Args:
        data: Text or bytes to search.  Bytes are decoded as UTF-8 with
            replacement characters so a binary blob cannot raise.
        patterns: Extra regular expressions.  The whole match is returned, so
            capturing groups do not change the result.
        prefixes: Extra literal prefixes, such as ``("HTB", "DUCTF")``.  The
            prefix is escaped before it is compiled.
        include_defaults: Keep :data:`DEFAULT_PATTERN` in the search.  Set to
            ``False`` when only the supplied patterns should match.
        ignore_case: Compile every pattern with :data:`re.IGNORECASE`.

    Returns:
        Distinct matches in first-seen order.

    Raises:
        TypeError: if ``data`` is not text or bytes.
        ValueError: if a pattern or prefix is empty, or no patterns remain.
        re.error: if a supplied regular expression is invalid.

    Example:
        >>> find_flags("picoCTF{onion} and flag{onion}", include_defaults=True)
        ['picoCTF{onion}', 'flag{onion}']
        >>> find_flags("HTB{wine}", prefixes=["HTB"], include_defaults=False)
        ['HTB{wine}']
    """
    text = _as_text(data)
    compiled = _compile(patterns, prefixes, include_defaults, ignore_case)
    matches: list[tuple[int, str]] = []
    for regex in compiled:
        matches.extend(
            (match.start(), match.group(0)) for match in regex.finditer(text)
        )
    matches.sort(key=lambda item: item[0])
    found: list[str] = []
    seen: set[str] = set()
    for _, value in matches:
        if value not in seen:
            seen.add(value)
            found.append(value)
    return found


def first_flag(
    data: str | bytes | bytearray | memoryview,
    *,
    patterns: Sequence[str] | None = None,
    prefixes: Sequence[str] | None = None,
    include_defaults: bool = True,
    ignore_case: bool = True,
) -> str | None:
    """Return the first flag match, or ``None``.

    Accepts the same keyword arguments as :func:`find_flags`.

    Example:
        >>> first_flag("prefix flag{first} flag{second}")
        'flag{first}'
    """
    matches = find_flags(
        data,
        patterns=patterns,
        prefixes=prefixes,
        include_defaults=include_defaults,
        ignore_case=ignore_case,
    )
    return matches[0] if matches else None


def has_flag(
    data: str | bytes | bytearray | memoryview,
    *,
    patterns: Sequence[str] | None = None,
    prefixes: Sequence[str] | None = None,
    include_defaults: bool = True,
    ignore_case: bool = True,
) -> bool:
    """Is at least one flag present?

    Accepts the same keyword arguments as :func:`find_flags`.

    Example:
        >>> has_flag("the answer is CTF{grapes}")
        True
        >>> has_flag("the answer is 42")
        False
    """
    return (
        first_flag(
            data,
            patterns=patterns,
            prefixes=prefixes,
            include_defaults=include_defaults,
            ignore_case=ignore_case,
        )
        is not None
    )
