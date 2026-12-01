"""Fallback shim for :mod:`fermentanyl._native`.

When the optional C++ extension is built it shadows this module, so importing
``fermentanyl._native`` transparently selects the fast implementation.  Without
the extension the same import works and delegates to the pure-Python reference.
"""

from __future__ import annotations

from ._native_fallback import seed_search

__all__ = ["IS_NATIVE", "seed_search"]

IS_NATIVE = False
