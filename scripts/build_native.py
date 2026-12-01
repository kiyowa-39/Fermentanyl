"""Build a native wheel on demand.

The default wheel is pure Python.  Run this script (or set
``SKBUILD_WHEEL_CMAKE=true`` yourself) to compile ``fermentanyl._native``.

Example:
    python scripts/build_native.py
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    env = os.environ.copy()
    env["SKBUILD_WHEEL_CMAKE"] = "true"
    root = Path(__file__).resolve().parent.parent
    return subprocess.call(
        [sys.executable, "-m", "build", "--wheel"], cwd=root, env=env
    )


if __name__ == "__main__":
    raise SystemExit(main())
