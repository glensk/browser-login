#!/usr/bin/env python3
"""Refuse a `bin/browser.py` that is no longer the small launcher.

The program moved to `bin/browser_impl.py`. An old worktree still holds the
whole program as `bin/browser.py`; copying that over the launcher would undo
the move and lose every later change of the module. The commit test gate
(.test-gate.toml) runs this check for `git commit` and `ai.py push`.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

MAX_BYTES = 8192


def problem(root: Path) -> str:
    """Why `root` does not hold launcher + program module; "" when it does."""
    launcher = root / "bin" / "browser.py"
    impl = root / "bin" / "browser_impl.py"
    if not launcher.is_file() or not impl.is_file():
        return "bin/browser.py (launcher) and bin/browser_impl.py must both exist"
    data = launcher.read_bytes()
    if len(data) > MAX_BYTES or b"\nimport browser_impl" not in data:
        return (
            f"bin/browser.py is not the small launcher ({len(data)} bytes, at most "
            f"{MAX_BYTES}): the program is bin/browser_impl.py. Put your change "
            "there (the patch with bin/browser_impl.py in its header lines) and "
            "restore bin/browser.py from HEAD"
        )
    return ""


def main() -> int:
    """Exit 0 when the launcher is in place, 1 with the reason otherwise."""
    parser = argparse.ArgumentParser(
        description="Check that bin/browser.py is still the small launcher of "
        "bin/browser_impl.py. Exit 0 ok, 1 not.",
        epilog="Example: check_launcher.py -r ~/code/browser-login",
    )
    parser.add_argument(
        "-r",
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repo root (default: this script's repo)",
    )
    why = problem(parser.parse_args().root)
    if why:
        print(f"❌ {why}", file=sys.stderr)
    return 1 if why else 0


if __name__ == "__main__":
    sys.exit(main())
