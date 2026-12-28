"""`bin/browser.py` is a small launcher, `bin/browser_impl.py` the program.

Hermetic: a copy of the launcher next to a stub program, a temporary home; no
browser, no network, no real venv.
"""

from __future__ import annotations

# pylint: disable=protected-access,missing-function-docstring
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))
from chromium_page import load_script  # noqa: E402  # pylint: disable=wrong-import-position

import agent_login_jobs as jobs  # noqa: E402  # pylint: disable=wrong-import-position

LAUNCHER = REPO / "bin" / "browser.py"
browser = load_script("bin/browser_impl.py", "browser_launcher_test")


def _run(argv: list[str], **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *argv],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def _stub(bin_dir: Path, word: str) -> Path:
    """The real launcher beside a program that prints `word` and its argv."""
    bin_dir.mkdir(exist_ok=True)
    launcher = bin_dir / "browser.py"
    shutil.copy(LAUNCHER, launcher)
    new = bin_dir / "new"
    new.write_text(
        f"import sys\ndef main():\n    print({word!r}, sys.argv)\n    return 7\n",
        encoding="utf-8",
    )
    os.replace(new, bin_dir / "browser_impl.py")
    return launcher


def test_help_runs_through_the_launcher() -> None:
    """Regression: the split must keep `browser.py -h` and its program name
    (other repos probe the subcommands there)."""
    done = _run([str(LAUNCHER), "-h"])
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("usage: browser.py ")
    assert "broker-sites" in done.stdout


def test_importing_the_launcher_is_refused() -> None:
    """Regression: a path loader of the launcher would get a module without
    the program's functions and patch the wrong one."""
    with pytest.raises(ImportError, match="browser_impl.py"):
        load_script("bin/browser.py", "browser_launcher_refused")


@pytest.mark.parametrize(
    ("flags", "venv", "reexec"),
    [([], True, False), (["-S"], True, True), (["-S"], False, False)],
    ids=["deps present", "deps missing", "deps missing, no venv"],
)
def test_reexec_only_without_the_dependencies(
    tmp_path: Path, flags: list[str], venv: bool, reexec: bool
) -> None:
    """Regression: an interpreter that has the packages (the repo's .venv) must
    not move to the browser venv; `-S` hides them. Argv and exit code pass."""
    launcher = _stub(tmp_path / "bin", "program")
    python = tmp_path / ".cache" / "claude-browser" / "venv" / "bin" / "python3"
    if venv:
        python.parent.mkdir(parents=True)
        python.write_text('#!/bin/sh\necho venv "$@"\nexit 9\n', encoding="utf-8")
        python.chmod(0o755)
    done = _run([*flags, str(launcher), "open", "a b"], HOME=str(tmp_path))
    if reexec:
        assert (done.returncode, done.stdout) == (9, f"venv {launcher} open a b\n")
    else:
        want = f"program {[str(launcher), 'open', 'a b']}\n"
        assert (done.returncode, done.stdout) == (7, want), done.stderr


def test_bytecode_is_cached_and_an_update_is_seen_by_parallel_starts(
    tmp_path: Path,
) -> None:
    """Regression: without the cached bytecode every run compiles the program;
    a stale cache would run the old one after an update."""
    for word in ("first", "second one"):
        launcher = _stub(tmp_path / "bin", word)
        procs = [
            subprocess.Popen(  # pylint: disable=consider-using-with
                [sys.executable, str(launcher)], stdout=subprocess.PIPE, text=True
            )
            for _ in range(2)
        ]
        for proc in procs:
            assert proc.communicate(timeout=300)[0].startswith(word)
        assert len(list((tmp_path / "bin/__pycache__").glob("browser_impl.*"))) == 1


def test_every_self_spawn_runs_the_launcher(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression: a self-spawn of `__file__` would compile the whole program
    again in each child, and change the command line other tools look for."""
    seen: list[str] = []

    def record(argv: list[str], **_kw: Any) -> Any:
        seen.append(argv[1])
        return SimpleNamespace(pid=1, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(browser.subprocess, "run", record)
    monkeypatch.setattr(browser.subprocess, "Popen", record)
    monkeypatch.setattr(browser.os, "execve", lambda _exe, argv, _env: record(argv))
    monkeypatch.setattr(browser, "INSTANCE_PORTS", {"": 1})
    monkeypatch.setattr(browser, "_is_up", lambda _port: True)
    monkeypatch.setattr(browser, "CACHE_DIR", tmp_path)

    browser._self_run(1, "status")
    browser._spawn_watchdog(1, "0" * 32)
    browser._start_viewer(SimpleNamespace(port=1), "T1")
    browser._instance_children(["reap"])
    assert browser._reap_after_up(1)
    browser._reexec_in_instance("admin")
    assert seen == [str(LAUNCHER)] * 6
    # a further spawn site must use the launcher path as well
    source = (REPO / "bin" / "browser_impl.py").read_text(encoding="utf-8")
    assert source.count("_launcher_path()") == 1 + len(seen)
    assert not re.search(
        r"sys\.executable,\s*(str\(Path\(|os\.path\.\w+\()__file__", source
    )


def test_the_tab_reaper_job_runs_the_launcher() -> None:
    """Regression: the plist must not name the uncached program."""
    assert f"<string>{LAUNCHER}</string>" in jobs.tab_reaper_plist()


def _loads_launcher(source: str) -> list[str]:
    """The loader calls, `-c` children and `read_text` calls of `source` that
    name bin/browser.py, directly or through a variable."""
    if 'browser.py"' not in source:
        return []
    lines = [s for s in source.splitlines() if s.endswith('browser.py"')]
    names = [m[1] for s in lines if (m := re.match(r" *(\w+) = ", s))]
    target = "|".join([r'browser\.py"', *(rf"\b{name}\b" for name in names)])
    found: list[str] = []
    for call in ("spec_from_file_location", "_load", "load_script", "_script"):
        found += re.findall(rf"{call}\([^()]*(?:{target})", source)
    found += re.findall(rf'"-c",\s*\w+,\s*str\([^()]*(?:{target})', source)
    reads = [s for s in source.splitlines() if ".read_text" in s]
    return found + [s for s in reads if re.search(rf"(?:{target})\)?\.read_text", s)]


@pytest.mark.parametrize(
    "source",
    [
        'x = _load("n", REPO / "bin" / "browser.py")\n',
        'spec_from_file_location(\n    "n", REPO / "bin/browser.py"\n)\n',
        'P = Path(__file__).parent / "bin" / "browser.py"\n_load("n", P)\n',
        'P = REPO / "bin" / "browser.py"\nrun([PY, "-c", CODE, str(P)])\n',
        'P = REPO / "bin" / "browser.py"\nrun([\n"-c",\nCODE,\nstr(P),\n])\n',
        's = (REPO / "bin" / "browser.py").read_text()\n',
    ],
)
def test_the_scan_finds_each_way_to_load_the_launcher(source: str) -> None:
    """Regression: a scan that matches nothing would pass forever."""
    assert _loads_launcher(source)
    assert not _loads_launcher(source.replace("browser.py", "browser_impl.py"))


def test_no_test_loads_the_launcher() -> None:
    """Regression: a test that loads or reads bin/browser.py checks the
    launcher instead of the program."""
    found = {
        path.name: hits
        for path in sorted((REPO / "tests").glob("*.py"))
        if path.name != Path(__file__).name
        and (hits := _loads_launcher(path.read_text(encoding="utf-8")))
    }
    assert not found


@pytest.mark.parametrize("whole_program", [False, True])
def test_the_commit_check_refuses_the_program_as_launcher(
    tmp_path: Path, whole_program: bool
) -> None:
    """Regression: an old worktree's bin/browser.py (the whole program) copied
    over the launcher would undo the split."""
    (tmp_path / "bin").mkdir()
    shutil.copy(REPO / "bin" / "browser_impl.py", tmp_path / "bin")
    source = REPO / "bin" / "browser_impl.py" if whole_program else LAUNCHER
    shutil.copy(source, tmp_path / "bin" / "browser.py")
    done = _run([str(REPO / "scripts" / "check_launcher.py"), "-r", str(tmp_path)])
    assert done.returncode == int(whole_program), done.stderr
    assert ("not the small launcher" in done.stderr) == whole_program
