#!/usr/bin/env python3
"""Launcher of the shared-Chromium CLI; the program is `browser_impl.py`.

Python compiles a script on every run but caches an imported module, so this
file stays tiny and imports the program from its cached bytecode
(`bin/__pycache__/browser_impl.cpython-*.pyc`). Callers run this path; code
that needs the functions loads `bin/browser_impl.py`. Never put the program
back here: `scripts/check_launcher.py` refuses the commit (.test-gate.toml).
"""

import importlib.util
import os
import sys

if __name__ != "__main__":
    raise ImportError("load bin/browser_impl.py, not the launcher")

# As `browser_impl.ensure_deps` does, only before the big import: an interpreter
# without the browser packages goes on in the browser venv, when there is one.
VENV_PYTHON = os.path.expanduser("~/.cache/claude-browser/venv/bin/python3")
if (
    any(importlib.util.find_spec(m) is None for m in ("playwright", "websockets"))
    and sys.executable != VENV_PYTHON
    and os.path.exists(VENV_PYTHON)
):
    os.execv(VENV_PYTHON, [VENV_PYTHON, os.path.abspath(sys.argv[0]), *sys.argv[1:]])

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:  # `python -P` / `-I`
    sys.path.insert(0, HERE)
import browser_impl  # noqa: E402  # pylint: disable=wrong-import-position

sys.exit(browser_impl.main())
