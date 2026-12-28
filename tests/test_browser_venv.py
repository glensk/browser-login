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
    "browser_venv_under_test", REPO / "bin" / "browser_impl.py"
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


def test_dependency_probe_imports_nothing() -> None:
    """Regression: the probe imported all four packages (requests: urllib3 and
    ssl) in every command only to learn that they exist."""
    script = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('browser_probe', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "sys.modules['browser_probe'] = mod\n"
        "spec.loader.exec_module(mod)\n"
        "def refuse(*_a, **_k): raise SystemExit('a dependency is missing')\n"
        "mod.os.execv = refuse\n"
        "mod.subprocess.run = refuse\n"
        "mod.ensure_deps()\n"
        "names = ('playwright', 'pyotp', 'requests', 'websockets')\n"
        "print([n for n in names if n in sys.modules])\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", script, str(REPO / "bin" / "browser_impl.py")],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert (done.returncode, done.stdout.strip()) == (0, "[]"), done.stderr


@pytest.mark.parametrize("missing", ["playwright", "pyotp", "requests", "websockets"])
def test_one_missing_dependency_reexecs_into_the_venv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, missing: str
) -> None:
    """Regression: a probe that overlooks one package goes on in an interpreter
    that fails later, at that package's first use."""
    monkeypatch.setenv("HOME", str(tmp_path))
    venv = tmp_path / ".cache" / "claude-browser" / "venv"
    venv.mkdir(parents=True)
    monkeypatch.setitem(sys.modules, missing, None)  # not importable
    monkeypatch.setattr(sys, "argv", ["/x/browser.py", "status"])
    seen: list[list[str]] = []

    def execv(_path: str, argv: list[str]) -> None:
        seen.append(argv)
        raise _Reexec

    monkeypatch.setattr(browser.os, "execv", execv)
    with pytest.raises(_Reexec):
        browser.ensure_deps()
    assert seen == [[str(venv / "bin" / "python3"), "/x/browser.py", "status"]]


@pytest.mark.parametrize(("arg", "probes"), [("status", 1), ("-h", 0)])
def test_a_run_parses_and_probes_once(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    arg: str,
    probes: int,
) -> None:
    """Regression: the `__main__` block parsed and probed, then `main()` did
    both again; `-h` must stay free of any probe."""
    calls: list[str] = []
    real_parse = browser.parse_args

    def parse_args() -> Any:
        calls.append("parse")
        return real_parse()

    monkeypatch.setattr(sys, "argv", ["browser.py", arg])
    monkeypatch.setattr(browser, "parse_args", parse_args)
    monkeypatch.setattr(browser, "ensure_deps", lambda: calls.append("probe"))
    monkeypatch.setattr(browser, "_set_purpose", lambda _purpose: None)
    monkeypatch.setattr(browser, "_journal_set_argv", lambda _args: None)
    monkeypatch.setattr(browser, "_preflight", lambda _cmd, _port: None)
    monkeypatch.setattr(browser, "_journaled_dispatch", lambda _args, _port: 0)
    source = (REPO / "bin" / "browser_impl.py").read_text(encoding="utf-8")
    block = source[source.rindex('\nif __name__ == "__main__":') :]
    with pytest.raises(SystemExit) as exc:
        # pylint: disable-next=exec-used
        exec(block, {**vars(browser), "__name__": "__main__"})
    assert exc.value.code == 0
    assert calls == ["parse"] + ["probe"] * probes
    assert ("usage" in capsys.readouterr().out) == (arg == "-h")
