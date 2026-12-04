"""Run the :command:`ferm` command line with ``python -m fermentanyl``.

The module keeps the package runnable without the console script, which is
handy in a virtual environment where ``~/.local/bin`` is not on ``PATH``.

Example:
    >>> from fermentanyl.__main__ import main
    >>> callable(main)
    True
"""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":  # pragma: no cover - exercised by the interpreter
    raise SystemExit(main())
