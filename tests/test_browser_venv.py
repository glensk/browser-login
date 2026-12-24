"""`ensure_deps` creates browser.py's own venv with the repo's pinned Python.

Hermetic: a temporary home, no real `uv`, venv or re-exec.
"""

from __future__ import annotations

# pylint: disable=import-error
import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "browser_venv_under_test", REPO / "bin" / "browser.py"
)
assert _spec and _spec.loader
browser: Any = importlib.util.module_from_spec(_spec)
sys.modules["browser_venv_under_test"] = browser
_spec.loader.exec_module(browser)


class _Reexec(Exception):
    """Stands in for `os.execv`, which never returns."""


@pytest.mark.parametrize("have_uv", [True, False])
def test_new_venv_gets_the_pinned_python_in_any_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, have_uv: bool
) -> None:
    """Regression: `uv venv` ran without a version, so a venv created from
    outside the repo got the default Python, on which greenlet crashes."""
    pin = (REPO / ".python-version").read_text(encoding="utf-8").strip()
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".python-version").write_text("3.99\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)  # another folder, with a pin of its own
    monkeypatch.setitem(sys.modules, "playwright", None)  # not importable
    monkeypatch.setattr(sys, "argv", ["browser.py", "status"])
    calls: list[list[str]] = []

    def run(argv: list[str], **_kw: Any) -> None:
        if argv[0] == "uv" and not have_uv:
            raise FileNotFoundError("uv")
        calls.append(argv)

    def execv(path: str, _argv: list[str]) -> None:
        raise _Reexec(path)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(browser.os, "execv", execv)
    monkeypatch.setattr(browser.shutil, "which", lambda name: f"/fake/{name}")
    venv = tmp_path / ".cache" / "claude-browser" / "venv"
    with pytest.raises(_Reexec, match=str(venv / "bin" / "python3")):
        browser.ensure_deps()
    if have_uv:
        assert calls[0] == ["uv", "venv", "--python", pin, str(venv)]
    else:
        assert calls[0] == [f"/fake/python{pin}", "-m", "venv", str(venv)]
