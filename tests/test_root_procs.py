"""Root-process lookup: one `pgrep -lf` answers for the whole browser tree.

Every command looks up the root browser process; one `ps` per process of the
tree made that a dozen subprocesses per lookup.

Hermetic: `subprocess.run` and the CDP answer are fakes, no browser is touched.

Run: uv run --no-sync pytest tests/test_root_procs.py -q
"""

from __future__ import annotations

# pylint: disable=protected-access,import-error,redefined-outer-name
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest
from ports import unused_port

_REPO = Path(__file__).resolve().parent.parent
PORT = unused_port()


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load("browser_root_procs_test", _REPO / "bin" / "browser_impl.py")


class _Procs:
    """Fake `subprocess.run`: canned `pgrep` output and `ps` answers, calls kept."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.ps: dict[int, str] = {}
        self.calls: list[list[str]] = []

    def run(self, argv, **_kwargs):
        """Answer one `pgrep -lf` or `ps -p <pid>` call."""
        self.calls.append(argv)
        if argv[0] == "pgrep":
            assert argv[1:] == ["-lf", f"remote-debugging-port={PORT}"]
            out = "".join(f"{line}\n" for line in self.lines)
        else:
            assert argv[:2] == ["ps", "-p"]
            out = self.ps.get(int(argv[2]), "")
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")


@pytest.fixture
def procs(tmp_path, monkeypatch):
    """The fake process table, with the profile below `tmp_path`."""
    fake = _Procs()
    monkeypatch.setattr(browser, "PROFILE_DIR", tmp_path / "profile")
    monkeypatch.setattr(browser.subprocess, "run", fake.run)
    return fake


def _cmd(*extra: str, profile: Path | None = None) -> str:
    return " ".join(
        [
            "/x/Google Chrome for Testing",
            f"--user-data-dir={profile or browser.PROFILE_DIR}",
            f"--remote-debugging-port={PORT}",
            *extra,
        ]
    )


def test_whole_tree_costs_one_subprocess(procs, tmp_path):
    """Regression: every process of the tree cost its own `ps`."""
    procs.lines = [f"{pid} {_cmd('--type=renderer')}" for pid in range(100, 109)]
    procs.lines.insert(4, f"92 {_cmd('--headless=new')}")
    procs.lines.append(f"93 {_cmd(profile=tmp_path / 'someone-else')}")
    assert len(procs.lines) == 11
    assert browser._find_root_pids(PORT) == [92]
    assert len(procs.calls) == 1


@pytest.mark.parametrize("line", ["92", "92 ", "92 Google Chrome for Testing"])
def test_entry_without_arguments_is_read_with_ps(procs, line):
    """Regression: a root whose arguments pgrep does not print would be missed."""
    procs.lines = [line, f"100 {_cmd('--type=renderer')}"]
    procs.ps = {92: _cmd()}
    assert browser._root_procs(PORT) == [(92, _cmd())]
    assert [c[0] for c in procs.calls] == ["pgrep", "ps"]


def test_line_break_in_an_argument_does_not_make_a_child_a_root(procs):
    """Regression: a `--type=` after a line break must still mark a child."""
    procs.lines = [f"100 {_cmd('--lang=a')}", "b --type=renderer", f"92 {_cmd()}"]
    assert browser._find_root_pids(PORT) == [92]


@pytest.mark.parametrize(
    ("flag", "mode"), [("--headless=new", "headless"), ("--mute-audio", "headed")]
)
def test_mode_comes_from_the_same_lookup(procs, monkeypatch, flag, mode):
    """Regression: with a plain User-Agent the mode cost a second `ps` per root."""
    plain = {"Browser": "Chrome/156.0.0.0", "User-Agent": "Mozilla/5.0 Chrome/156"}
    monkeypatch.setattr(browser, "_cdp_get", lambda _port, _path: plain)
    procs.lines = [f"92 {_cmd(flag)}", f"100 {_cmd('--type=gpu-process')}"]
    assert browser._browser_mode(PORT) == mode
    assert len(procs.calls) == 1
