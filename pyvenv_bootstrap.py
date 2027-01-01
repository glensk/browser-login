# pyvenv_bootstrap v10 — managed copy; edit the canonical, then pyvenv.py -S
"""Run a repo's Python scripts under the repo's own ``.venv``, from any cwd, creating
the venv on first use. A byte-identical managed copy: change it only at the source.

Usage, inside ``main()`` and AFTER ``parse_args()`` so ``-h`` needs no venv::

    from pyvenv_bootstrap import ensure_venv  # pylint: disable=import-outside-toplevel

    ensure_venv(__file__, requires=("requests", "dotenv"))

A script below the dependency root inserts the root first::

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

The import is lazy, so importing the script as a module never needs this file.

Dependency root: the directory of this copy, or ``root=``. It owns ``.venv`` and ONE
dependency source, the first of:

* ``pyproject.toml`` with a ``[project]`` table AND a ``uv.lock`` that lists packages
  → ``uv sync --frozen`` (needs ``uv``). A tool-only pyproject or an empty lock does
  not count: ``uv sync`` would give an empty venv. The sync that follows a creation
  gets the pinned Python too (below), a repair sync does not.
* ``requirements.lock``, else ``requirements.txt`` → ``uv pip install -r``; without
  ``uv``: ``python -m venv`` + ``pip install -r``.

Pinned Python: an exact ``X.Y.Z`` (or ``cpython@X.Y.Z``) in ``<root>/.python-version``
is the version ``uv`` creates the venv with, so the venv does not follow uv's minor
link to the next patch. A pin below ``python_min`` fails before anything is deleted. An
existing venv is not migrated; without ``uv`` the pin is not used.

What happens:

* ``python_min`` holds and every ``requires`` name really imports → return
  (``force_repo_venv=True`` skips this).
* no venv → create, install, probe, re-exec; a venv that is broken or whose
  dependency source changed → ONE repair install, then the same; still broken → fail
  with the repair command, never an exec loop.
* ``allow_create=False`` → ``VenvMissing`` instead of any install; a venv that works
  but is out of date is used as it is.
* the re-exec restarts ``__main__`` (a script, ``-m pkg.mod``, a dir/zipapp), never
  the calling library; ``-c`` and the REPL cannot be restarted → fail.

Constraints, do not break these:

* stdlib only, Python 3.9 syntax: this runs before any dependency exists.
* never ``os.chdir()``: scripts resolve relative paths against the caller's cwd.
* at most one exec per process. ``PYVENV_BOOTSTRAPPED=<root>`` marks it; outside the
  venv an inherited marker is cleared.
* installs run under a lock in ``~/.cache/pyvenv/locks/``; ``.venv/.pyvenv-incomplete``
  marks an unfinished one, and a marked venv is rebuilt.
* ``.venv/.pyvenv-input-sha256`` holds the digest of the dependency source, taken
  BEFORE the install, so an edit during the install is installed by the next start.

``PYVENV_DEBUG=1`` prints one ``pyvenv: <decision>`` line per decision on stderr.
"""

from __future__ import annotations

import fcntl
import hashlib
import importlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any, NoReturn, TextIO

VERSION = 10

_SENTINEL_ENV = "PYVENV_BOOTSTRAPPED"
_STAMP = ".pyvenv-input-sha256"
_INCOMPLETE = ".pyvenv-incomplete"
_LOCK_DIR = os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
    "pyvenv",
    "locks",
)
_LOCK_TIMEOUT_S = 900
_LOCK_NOTE_EVERY_S = 30

# The directory holding this copy == the default dependency root.
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))


class VenvMissing(RuntimeError):
    """The venv is absent/unusable and ``allow_create=False`` forbade a fix.

    Raised ONLY on that path, for callers with a machine-readable stdout
    contract that must answer ``reason=deps`` instead of silently spending
    minutes in uv/pip. The message is the reason, ready to forward.
    """


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def _debug(message: str) -> None:
    if os.environ.get("PYVENV_DEBUG"):
        sys.stderr.write(f"pyvenv: {message}\n")


def _fail(message: str) -> NoReturn:
    """Abort with one actionable line on stderr — never a traceback."""
    sys.stderr.write(f"ERROR: pyvenv: {message}\n")
    raise SystemExit(1)


def _venv_dir(root: str) -> str:
    return os.path.join(root, ".venv")


def _venv_python(root: str) -> str:
    return os.path.join(_venv_dir(root), "bin", "python3")


def _same_path(a: str, b: str) -> bool:
    return os.path.realpath(a) == os.path.realpath(b)


def _version_ok(
    python_min: tuple[int, int] | None, info: tuple[int, ...] | None = None
) -> bool:
    if python_min is None:
        return True
    current = sys.version_info[:2] if info is None else (info[0], info[1])
    return current >= (python_min[0], python_min[1])


def _imports_ok(requires: tuple[str, ...]) -> bool:
    """Every name really imports in THIS interpreter (side effects included —
    that is the point: a package whose spec exists but whose import raises is
    not usable)."""
    importlib.invalidate_caches()
    for name in requires:
        try:
            importlib.import_module(name)
        except Exception:  # noqa: BLE001  # pylint: disable=broad-exception-caught
            return False
    return True


def _usable(requires: tuple[str, ...], python_min: tuple[int, int] | None) -> bool:
    return _version_ok(python_min) and _imports_ok(requires)


def _run(argv: list[str], **kwargs: Any) -> bool:
    """Run ``argv`` quietly; True on exit 0, False on failure or a missing binary."""
    try:
        return (
            subprocess.call(
                argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs
            )
            == 0
        )
    except OSError:
        return False


def _probe_venv(
    venv_python: str, requires: tuple[str, ...], python_min: tuple[int, int] | None
) -> bool:
    """True when ``venv_python`` runs, satisfies ``python_min`` and imports
    every ``requires`` name — real imports in a short subprocess."""
    if not os.path.exists(venv_python):
        return False
    floor = list(python_min) if python_min else [0, 0]
    code = (
        "import importlib,sys\n"
        f"sys.exit(3) if tuple(sys.version_info[:2]) < tuple({floor!r}) else None\n"
        f"[importlib.import_module(m) for m in {list(requires)!r}]\n"
    )
    return _run([venv_python, "-c", code])


# --------------------------------------------------------------------------- #
# Dependency input (what gets installed) and its stamp
# --------------------------------------------------------------------------- #
def _dep_input(root: str) -> tuple[str, list[str]]:
    """``(mode, files)``: ``("project", [pyproject, uv.lock])`` when the
    pyproject has a ``[project]`` table and the lock lists packages,
    ``("requirements", [requirements.lock | requirements.txt])`` otherwise,
    ``("none", [])`` when the root declares nothing."""
    pyproject = os.path.join(root, "pyproject.toml")
    lock = os.path.join(root, "uv.lock")
    if os.path.isfile(pyproject) and os.path.isfile(lock):
        try:
            with open(pyproject, encoding="utf-8") as fh:
                has_project = re.search(r"(?m)^\[project\]\s*$", fh.read()) is not None
            with open(lock, encoding="utf-8") as fh:
                has_packages = "[[package]]" in fh.read()
        except OSError:
            has_project = has_packages = False
        if has_project and has_packages:
            return "project", [pyproject, lock]
    for name in ("requirements.lock", "requirements.txt"):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            return "requirements", [path]
    return "none", []


def _input_digest(files: list[str]) -> str:
    digest = hashlib.sha256()
    for path in files:
        digest.update(os.path.basename(path).encode())
        try:
            with open(path, "rb") as fh:
                digest.update(fh.read())
        except OSError:
            digest.update(b"<unreadable>")
    return digest.hexdigest()


def _read_stamp(root: str) -> str:
    try:
        with open(os.path.join(_venv_dir(root), _STAMP), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _write_stamp(root: str, digest: str) -> None:
    try:
        with open(os.path.join(_venv_dir(root), _STAMP), "w", encoding="utf-8") as fh:
            fh.write(digest + "\n")
    except OSError:
        pass  # a missing stamp only costs one extra install later


def _incomplete(root: str) -> bool:
    """An install was started in this venv and never finished (crash, kill)."""
    return os.path.exists(os.path.join(_venv_dir(root), _INCOMPLETE))


def _venv_ready(
    root: str, requires: tuple[str, ...], python_min: tuple[int, int] | None
) -> bool:
    """The venv can be exec'd into as is: complete, current, and it imports."""
    return (
        not _incomplete(root)
        and _stamp_current(root)
        and _probe_venv(_venv_python(root), requires, python_min)
    )


def _stamp_current(root: str) -> bool:
    _mode, files = _dep_input(root)
    if not files:
        return True
    return _read_stamp(root) == _input_digest(files)


# --------------------------------------------------------------------------- #
# Creation / repair (always under the root lock)
# --------------------------------------------------------------------------- #
def _find_python(python_min: tuple[int, int] | None) -> str | None:
    """An interpreter for ``python -m venv`` (the no-uv path): this one when it
    satisfies the floor, else the newest ``python3.Y`` on PATH that does."""
    if _version_ok(python_min):
        return sys.executable
    floor_minor = python_min[1] if python_min else 0
    for minor in range(20, floor_minor - 1, -1):
        found = shutil.which(f"python3.{minor}")
        if found:
            return found
    return None


def _pinned_python(root: str) -> str | None:
    """The exact Python ``<root>/.python-version`` asks for, as a uv request.

    ``X.Y.Z`` → ``X.Y.Z``; ``cpython@X.Y.Z`` / ``cpython-X.Y.Z`` → ``cpython@X.Y.Z``.
    Only the first line that is neither blank nor a comment counts; anything else
    (``3.12``, ``pypy@…``, a range, no readable file) → None, no exact pin."""
    try:
        with open(os.path.join(root, ".python-version"), encoding="utf-8") as fh:
            lines = [line.strip() for line in fh]
    except (OSError, UnicodeDecodeError):
        return None
    first = next((line for line in lines if line and not line.startswith("#")), "")
    match = re.fullmatch(r"(cpython[@-])?([0-9]+\.[0-9]+\.[0-9]+)", first)
    if match is None:
        return None
    return ("cpython@" if match[1] else "") + match[2]


def _check_pin(root: str, pin: str, python_min: tuple[int, int] | None) -> None:
    """Fail when the pin contradicts the floor: no venv could satisfy both."""
    version = tuple(int(part) for part in pin.rpartition("@")[2].split("."))
    if python_min and not _version_ok(python_min, version):
        _fail(
            f"{root}/.python-version pins {pin}, below python_min "
            f"{python_min[0]}.{python_min[1]}; raise .python-version or lower python_min"
        )


def _lock_path(root: str) -> str:
    """Per-root lock file OUTSIDE the repo (no untracked file to gitignore):
    ``~/.cache/pyvenv/locks/<sha256 of the root path>.lock``."""
    digest = hashlib.sha256(os.path.realpath(root).encode()).hexdigest()[:32]
    try:
        os.makedirs(_LOCK_DIR, exist_ok=True)
        return os.path.join(_LOCK_DIR, digest + ".lock")
    except OSError:
        import tempfile  # pylint: disable=import-outside-toplevel

        return os.path.join(tempfile.gettempdir(), f"pyvenv-{digest}.lock")


class _RootLock:
    """``fcntl.flock`` on the root's lock file with a bounded wait."""

    def __init__(self, root: str) -> None:
        self.path = _lock_path(root)
        self.fh: TextIO | None = None

    def __enter__(self) -> _RootLock:
        self.fh = open(self.path, "a", encoding="utf-8")  # noqa: SIM115  # pylint: disable=consider-using-with
        deadline = time.monotonic() + _LOCK_TIMEOUT_S
        last_note = time.monotonic()
        fh = self.fh
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                now = time.monotonic()
                if now >= deadline:
                    _fail(f"gave up waiting {_LOCK_TIMEOUT_S}s for {self.path}")
                if now - last_note >= _LOCK_NOTE_EVERY_S:
                    sys.stderr.write(
                        f"pyvenv: waiting for another process to finish {self.path}\n"
                    )
                    last_note = now
                time.sleep(0.5)

    def __exit__(self, *_exc: object) -> None:
        if self.fh is not None:
            try:
                fcntl.flock(self.fh, fcntl.LOCK_UN)
            finally:
                self.fh.close()


def _install(  # pylint: disable=too-many-arguments
    root: str,
    mode: str,
    files: list[str],
    uv: str | None,
    venv_python: str,
    *,
    pin: str | None,
) -> bool:
    """Install the dependency source; ``pin`` is set only right after a creation."""
    if mode == "project":
        if uv is None:
            _fail(
                f"{root} is a uv project ([project] + uv.lock) but `uv` is not on PATH; "
                "install uv or export requirements: uv export --format requirements-txt "
                "> requirements.txt"
            )
        argv = [uv, "sync", "--frozen", "--project", root]
        return _run(argv + (["--python", pin] if pin else []))
    if mode == "requirements":
        if uv is not None:
            return _run([uv, "pip", "install", "--python", venv_python, "-r", files[0]])
        return _run([venv_python, "-m", "pip", "install", "-r", files[0]])
    return True  # nothing declared, nothing to install


def _make_venv(
    venv_dir: str,
    venv_python: str,
    python_min: tuple[int, int] | None,
    uv: str | None,
    pin: str | None,
) -> None:
    """Create the bare venv directory (no packages yet) with uv or python -m venv."""
    if uv is not None:
        request = pin or (f">={python_min[0]}.{python_min[1]}" if python_min else "")
        _debug(f"create {venv_dir}" + (f" python {pin} (pinned)" if pin else ""))
        args = ["venv", venv_dir] + (["--python", request] if request else [])
        if _run([uv, *args]) and os.path.exists(venv_python):
            return
        # A half-made venv must not pass for a venv on the next start.
        shutil.rmtree(venv_dir, ignore_errors=True)
        _fail(
            f"could not create {venv_dir} with python {request or '(any)'}; "
            f"run by hand: {shlex.join(['uv', *args])}"
            + (
                f" (not installed? uv python install {pin.rpartition('@')[2]})"
                if pin
                else ""
            )
        )
    _debug(f"create {venv_dir}")
    base = _find_python(python_min)
    if base is None:
        floor = f"{python_min[0]}.{python_min[1]}" if python_min else "3"
        _fail(
            f"no interpreter >= {floor} found and `uv` is not on PATH; install uv "
            f"(https://docs.astral.sh/uv/) or a python{floor}"
        )
    if not (_run([base, "-m", "venv", venv_dir]) and os.path.exists(venv_python)):
        _fail(f"could not create {venv_dir} (tried python -m venv)")


def _create_or_repair(
    root: str,
    requires: tuple[str, ...],
    python_min: tuple[int, int] | None,
    *,
    reason: str,
) -> str:
    """Create ``<root>/.venv`` or re-install into it; return its interpreter.

    Serialised per root; re-checks the state after acquiring the lock, so the
    second of two concurrent cold starts finds the venv the first one built.
    """
    venv_dir = _venv_dir(root)
    venv_python = _venv_python(root)
    mode, files = _dep_input(root)
    if requires and mode == "none":
        _fail(
            f"{root} declares no dependencies (no requirements.txt/.lock, no [project] + "
            f"uv.lock) but the script requires {', '.join(requires)}"
        )
    uv = shutil.which("uv")
    with _RootLock(root):
        # Another process may have finished the job while we waited.
        if reason != "repair" and _venv_ready(root, requires, python_min):
            return venv_python
        pin = _pinned_python(root)
        if pin:
            _check_pin(root, pin, python_min)  # before any rmtree
        incomplete = os.path.join(venv_dir, _INCOMPLETE)
        if os.path.exists(incomplete) or (
            os.path.isdir(venv_dir) and not os.path.exists(venv_python)
        ):
            _debug(f"rebuild {venv_dir} (incomplete)")
            shutil.rmtree(venv_dir, ignore_errors=True)
        if os.path.exists(venv_python) and not _probe_venv(venv_python, (), python_min):
            _debug(f"rebuild {venv_dir} (interpreter below the floor)")
            shutil.rmtree(venv_dir, ignore_errors=True)
        if not os.path.exists(venv_python):
            _make_venv(venv_dir, venv_python, python_min, uv, pin)
        else:
            _debug(f"repair {venv_dir}")
            pin = None  # a repair keeps the interpreter the venv has
        try:
            with open(incomplete, "w", encoding="utf-8") as fh:
                fh.write(reason + "\n")
        except OSError:
            pass
        # Digest what is about to be installed, not what exists afterwards: an
        # input edited mid-install must leave the stamp stale.
        digest = _input_digest(files) if files else ""
        if not _install(root, mode, files, uv, venv_python, pin=pin):
            _fail(
                f"installing into {venv_dir} failed; run by hand: "
                + (
                    f"uv sync --frozen --project {root}"
                    if mode == "project"
                    else f"uv pip install --python {venv_python} -r {files[0]}"
                    if files
                    else "(nothing declared)"
                )
            )
        if not _probe_venv(venv_python, requires, python_min):
            _fail(
                f"{venv_dir} exists but cannot import {', '.join(requires) or '(nothing)'}"
                + (
                    f" under python >= {python_min[0]}.{python_min[1]}"
                    if python_min
                    else ""
                )
                + f"; inspect {files[0] if files else root}"
            )
        _write_stamp(root, digest)
        try:
            os.remove(incomplete)
        except OSError:
            pass
    return venv_python


def _settle_in_venv(
    root: str,
    requires: tuple[str, ...],
    python_min: tuple[int, int] | None,
    after_exec: bool,
    allow_create: bool,
) -> None:
    """The process already runs under ``<root>/.venv``: return when it is
    usable and current, repair it when it is stale, fail (never loop) when it
    is broken right after the re-exec."""
    venv_dir = _venv_dir(root)
    if _stamp_current(root) and not _incomplete(root):
        if _usable(requires, python_min):
            _debug("usable (in the venv)")
            return
        if after_exec:
            message = (
                f"{venv_dir} cannot import {', '.join(requires)} after the re-exec; "
                f"repair it: uv pip install --python {_venv_python(root)} -r "
                f"{root}/requirements.txt"
            )
            if not allow_create:
                raise VenvMissing(message)
            _fail(message)
        _debug("repair (in the venv)")
    else:
        _debug("incomplete" if _incomplete(root) else "stale-stamp")
        if not allow_create and not _incomplete(root) and _usable(requires, python_min):
            # Selection, not repair: the stamp stays stale, so the next
            # run that may install re-syncs the venv and writes it.
            _debug("usable (in the venv, stale stamp kept: repair not allowed)")
            return
    if not allow_create:
        raise VenvMissing(
            f"{venv_dir} is stale or incomplete and repairing it is not allowed here"
        )
    _create_or_repair(root, requires, python_min, reason="repair")
    importlib.invalidate_caches()
    if not _usable(requires, python_min):
        _fail(f"{venv_dir} still cannot import {', '.join(requires)} after repair")


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def _entry_argv() -> list[str] | None:
    """The interpreter arguments that restart THIS process's ``__main__``.

    The exec target is the program being run, never the module that happens to
    call ``ensure_venv`` — a library bootstrapping at import time would
    otherwise re-exec itself with the importer's argv.

    ``python -m pkg.mod`` → ``["-m", "pkg.mod"]``; a directory/zipapp run →
    ``[abspath(argv[0])]``; a plain script → ``[abspath(__main__.__file__)]``;
    ``-c``, the REPL or an embedded interpreter → ``None`` (nothing to re-exec).
    """
    main = sys.modules.get("__main__")
    if main is None:
        return None
    spec = getattr(main, "__spec__", None)
    if spec is not None:
        if spec.name != "__main__":
            return ["-m", spec.name]
        if sys.argv and sys.argv[0]:
            return [os.path.abspath(sys.argv[0])]
        return None
    main_file = getattr(main, "__file__", None)
    if isinstance(main_file, str) and main_file:
        return [os.path.abspath(main_file)]
    return None


def _exec_entry(
    venv_python: str, entry: list[str], root: str, script_file: str
) -> NoReturn:
    """Replace this process with ``venv_python`` restarting ``entry``."""
    os.environ[_SENTINEL_ENV] = root
    if entry[0] != "-m":
        if sys.argv:
            sys.argv[0] = entry[0]  # a relative argv[0] would not survive the exec
        if not _same_path(entry[0], script_file):
            _debug(f"exec {venv_python} (entry {entry[0]}; called from {script_file})")
        else:
            _debug(f"exec {venv_python}")
    else:
        _debug(f"exec {venv_python} (entry -m {entry[1]}; called from {script_file})")
    try:
        os.execv(venv_python, [venv_python] + entry + sys.argv[1:])
    except OSError as exc:
        _fail(f"could not re-exec {' '.join(entry)} under {venv_python}: {exc}")


# Stable public API of every managed copy; all options are keyword-only.
def ensure_venv(  # pylint: disable=too-many-arguments
    script_file: str,
    *,
    requires: tuple[str, ...],
    python_min: tuple[int, int] | None = None,
    root: str | None = None,
    force_repo_venv: bool = False,
    allow_create: bool = True,
) -> None:
    """Make sure the script runs under a usable interpreter; re-exec if not.

    Args:
        script_file: the caller's ``__file__`` — a hint for the debug line only.
            The re-exec restarts ``__main__`` (see ``_entry_argv``), so a library
            that bootstraps at import time restarts its importer, not itself.
        requires: module names that must import for the interpreter to count as
            usable. REQUIRED — ``()`` means "no third-party modules, this
            interpreter is fine" (a bare call is a TypeError on purpose).
        python_min: ``(3, 10)``-style floor, part of the usability test for the
            current AND the venv interpreter; passed to ``uv venv --python``
            unless ``.python-version`` pins an exact version (which must meet it).
        root: the dependency root (owns ``.venv`` + the dependency source);
            default = the directory of this copy.
        force_repo_venv: run under ``<root>/.venv`` even when the current
            interpreter would do.
        allow_create: False → never create/install; raise ``VenvMissing``
            instead (selection into an already-working venv is still allowed).
    """
    if not isinstance(requires, tuple):
        raise TypeError("requires must be a tuple of module names, e.g. ('requests',)")
    root = os.path.abspath(root or REPO_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)  # root packages import from any cwd

    venv_python = _venv_python(root)
    in_venv = _same_path(sys.prefix, _venv_dir(root))

    sentinel = os.environ.get(_SENTINEL_ENV)
    if sentinel == root and not in_venv:
        # Inherited by a child started with a bare interpreter — not ours.
        del os.environ[_SENTINEL_ENV]
        sentinel = None

    if in_venv:
        _settle_in_venv(root, requires, python_min, sentinel == root, allow_create)
        return

    if not force_repo_venv and _usable(requires, python_min):
        _debug("usable")
        return

    entry = _entry_argv()
    if entry is None:
        message = (
            f"cannot re-exec a -c/interactive entry under {venv_python}; run a "
            f"script file, or install {', '.join(requires)} into {sys.executable}"
        )
        if not allow_create:
            raise VenvMissing(message)
        _fail(message)

    if not _venv_ready(root, requires, python_min):
        if allow_create:
            reason = "repair" if os.path.exists(venv_python) else "create"
            venv_python = _create_or_repair(root, requires, python_min, reason=reason)
        elif not _incomplete(root) and _probe_venv(venv_python, requires, python_min):
            # A stale or missing stamp (a fresh clone, a lock change, a venv made
            # by `uv sync`) is not a missing venv: select it and keep the stamp
            # stale, so the next run that may install re-syncs it.
            _debug("stale-stamp (selected: repair not allowed)")
        else:
            raise VenvMissing(
                f"{_venv_dir(root)} is missing or cannot import {', '.join(requires)} "
                "and creating/repairing it is not allowed here"
            )

    _exec_entry(venv_python, entry, root, script_file)


if __name__ == "__main__":
    # Diagnostics only; the module is normally imported, never run.
    _mode, _files = _dep_input(REPO_ROOT)
    print(f"pyvenv_bootstrap v{VERSION}")
    print(f"dependency root: {REPO_ROOT}")
    print(
        f"venv python:     {_venv_python(REPO_ROOT)} "
        f"({'present' if os.path.exists(_venv_python(REPO_ROOT)) else 'absent'})"
    )
    print(f"this python:     {sys.executable} ({sys.version.split()[0]})")
    _is_root_venv = _same_path(sys.prefix, _venv_dir(REPO_ROOT))
    print(
        f"sys.prefix:      {sys.prefix} ({'IS' if _is_root_venv else 'not'} the root venv)"
    )
    print(f"dependency mode: {_mode} {_files}")
    print(f"stamp current:   {_stamp_current(REPO_ROOT)}")
    print(f"uv:              {shutil.which('uv') or 'not on PATH'}")
