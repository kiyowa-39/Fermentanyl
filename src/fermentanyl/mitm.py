"""Generic meet-in-the-middle searches.

Meet-in-the-middle trades memory for time: enumerate one half of a search
space, store the results in a dictionary, then enumerate the other half and look
for a complementary value.  The same idea breaks double DES (see
:mod:`fermentanyl.des`), XOR key splits and small subset-sum challenges.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from .utils import to_bytes

__all__ = ["meet_in_the_middle_xor", "subset_sum_mitm"]


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def meet_in_the_middle_xor(
    target: bytes | str,
    left_candidates: Iterable[bytes | str],
    right_candidates: Iterable[bytes | str],
) -> tuple[bytes, bytes] | None:
    """Find ``left XOR right == target`` from two candidate lists.

    This is the standard split-key XOR meet-in-the-middle: build a table of the
    left candidates, then for each right candidate look up ``target XOR right``.

    Returns:
        ``(left, right)`` or ``None`` when no pair matches.  The first match in
        iteration order wins.

    Raises:
        ValueError: if the candidate lists are empty or a candidate has the
            wrong length.

    Example:
        >>> left, right = meet_in_the_middle_xor(
        ...     b"\\x01\\x02",
        ...     [b"\\x00\\x00", b"\\x10\\x20"],
        ...     [b"\\x11\\x22", b"\\x01\\x02"],
        ... )
        >>> bytes(a ^ b for a, b in zip(left, right)) == b"\\x01\\x02"
        True
    """
    wanted = to_bytes(target)
    left_table: dict[bytes, bytes] = {}
    for candidate in left_candidates:
        raw = to_bytes(candidate)
        if len(raw) != len(wanted):
            raise ValueError("left candidates must match the target length")
        left_table.setdefault(raw, raw)
    if not left_table:
        raise ValueError("at least one left candidate is required")

    seen_right = False
    for candidate in right_candidates:
        raw = to_bytes(candidate)
        if len(raw) != len(wanted):
            raise ValueError("right candidates must match the target length")
        seen_right = True
        left = left_table.get(_xor(wanted, raw))
        if left is not None:
            return left, raw
    if not seen_right:
        raise ValueError("at least one right candidate is required")
    return None


def _subsets(values: Sequence[int], offset: int) -> Iterable[tuple[int, int]]:
    """Yield ``(sum, index_mask)`` for every subset of ``values``."""
    for mask in range(1 << len(values)):
        total = 0
        for bit, value in enumerate(values):
            if mask >> bit & 1:
                total += value
        yield total, mask << offset


def subset_sum_mitm(
    values: Sequence[int],
    target: int,
    *,
    max_subsets: int = 1 << 22,
) -> list[int] | None:
    """Find one subset of ``values`` that sums to ``target``.

    The search splits the input in half, enumerates both halves and matches
    complementary sums, giving ``O(2**(n/2))`` time and memory instead of
    ``O(2**n)``.

    Args:
        values: Integer weights.  Negative values are allowed but unusual.
        target: Desired subset sum.
        max_subsets: Refuse inputs whose larger half would exceed this many
            subsets.

    Returns:
        Sorted indices of a matching subset, or ``None`` if no subset matches.

    Raises:
        ValueError: if the search would exceed ``max_subsets``.

    Example:
        >>> subset_sum_mitm([3, 34, 4, 12, 5, 2], 9)
        [2, 4]
        >>> subset_sum_mitm([1, 2, 3], 7) is None
        True
    """
    if max_subsets < 1:
        raise ValueError("max_subsets must be positive")
    items = [int(value) for value in values]
    split = len(items) // 2
    left, right = items[:split], items[split:]
    if (1 << max(len(left), len(right))) > max_subsets:
        raise ValueError(f"search needs more than {max_subsets} subsets")

    left_table: dict[int, int] = {}
    for total, mask in _subsets(left, 0):
        left_table.setdefault(total, mask)
    for total, mask in _subsets(right, split):
        complement = target - total
        if complement in left_table:
            combined = left_table[complement] | mask
            indices = [index for index in range(len(items)) if combined >> index & 1]
            if sum(items[index] for index in indices) == target:
                return indices
    return None
