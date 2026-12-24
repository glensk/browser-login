"""Where another code repo's checkout is on this host: the one adapter to coderoot.

This repo reaches into others by id: credentials (``credctl.py``,
``secret-broker-client.py``, ``tools/vault-touchid``), mac-services
(``safari.py``), mac-regular-running-tasks (``log-ts.py``) and decide
(``config/edge.json``). Code repos leave the vault one at a time for
``$CODE_ROOT/<host>/<owner>/<repo>``. When the host installs the stdlib-only
coderoot resolver read-only at ``~/.local/lib/coderoot/coderoot.py``, it reads
the host's registry (``~/.config/repos/registry.json``, honours
``XDG_CONFIG_HOME``), where every entry carries its state here (``legacy``: the
vault path, ``moved``: the code-root path). This module only LOADS that
resolver; the routing rules live there. Shell users ask ``repos path <id>`` for
the same answer.

Without the resolver (no file, another API version, no or an unreadable
registry: a standalone checkout) :func:`repo_dir` answers the layout this repo
always used, :data:`LEGACY_BASE` ``/ <legacy key>``, so the callers keep their
behaviour. A repo id the registry cannot place is answered the same way, an
unknown one silently and an ambiguous or retired one with one stderr line; the
caller's own existence check then decides.

``pinned=True`` reads only ``~/.config/repos/registry.json`` (never
``XDG_CONFIG_HOME``): a credential step runs ``safari.py`` from a path its
environment cannot redirect. ``CLAUDE_BROWSER_NO_CODEROOT=1`` switches the
resolver off (the test suite does, so import-time constants are the legacy
layout); that only ever selects the fixed legacy path.

Stdlib only, no subprocess, no network. Module constants of the callers resolve
once per process.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from types import ModuleType

#: The installed resolver (tests re-point the attribute, never the environment).
MODULE_PATH: Path | None = Path.home() / ".local" / "lib" / "coderoot" / "coderoot.py"
#: The resolver API this adapter was written against (``coderoot.__version__``).
API_VERSION = "1"
#: Set to ``1`` to answer every lookup the legacy way (tests, a standalone run).
OFF_ENV = "CLAUDE_BROWSER_NO_CODEROOT"
#: The vault's code collection, the layout without a registry.
LEGACY_BASE = Path.home() / "obsidian" / "42-Git"
#: The registry a ``pinned`` lookup reads (XDG_CONFIG_HOME ignored).
PINNED_REGISTRY = Path.home() / ".config" / "repos" / "registry.json"

_MODULES: dict[str, ModuleType | None] = {}


def reset() -> None:
    """Forget the loaded resolver (tests re-point :data:`MODULE_PATH`)."""
    _MODULES.clear()


def module() -> ModuleType | None:
    """The resolver module, loaded once per file; None when switched off, absent,
    broken or of another API version."""
    if os.environ.get(OFF_ENV, "").strip() == "1" or MODULE_PATH is None:
        return None
    key = str(MODULE_PATH)
    if key not in _MODULES:
        _MODULES[key] = _load(MODULE_PATH)
    return _MODULES[key]


def _load(path: Path) -> ModuleType | None:
    if not path.is_file():
        return None
    name = f"_browser_login_coderoot_{len(_MODULES)}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        return None
    found = importlib.util.module_from_spec(spec)
    sys.modules[name] = found  # dataclasses look their module up while the file runs
    try:
        spec.loader.exec_module(found)
    except (
        ImportError,
        OSError,
        SyntaxError,
        ValueError,
        AttributeError,
        NameError,
        TypeError,
    ):
        sys.modules.pop(name, None)
        return None
    if str(getattr(found, "__version__", "")) != API_VERSION:
        return None
    return found


def resolved(repo_id: str, *, pinned: bool = False) -> Path | None:
    """The checkout the registry names for `repo_id` (its state on this host; not
    checked on disk), or None when there is no resolver or registry, or the
    registry cannot place the id (an ambiguous or retired one prints one line)."""
    cr = module()
    if cr is None:
        return None
    try:
        reg = cr.registry(PINNED_REGISTRY if pinned else None)
    except cr.CodeRootError:
        return None
    try:
        return Path(cr.repo_dir(repo_id, reg, check=False))
    except cr.CodeRootError as exc:
        if getattr(exc, "kind", "") != "unknown":
            print(f"[repos] {repo_id}: {exc}; using its legacy path", file=sys.stderr)
        return None


def repo_dir(repo_id: str, legacy: str, *, pinned: bool = False) -> Path:
    """`repo_id`'s checkout: :func:`resolved`, else :data:`LEGACY_BASE` / `legacy`
    (the vault key, e.g. ``home/mac-services``)."""
    found = resolved(repo_id, pinned=pinned)
    return found if found is not None else LEGACY_BASE / legacy


def hint(repo_id: str) -> str:
    """How a message names another repo: ``<id> (`repos path <id>`)``."""
    return f"{repo_id} (`repos path {repo_id}`)"


__all__ = [
    "API_VERSION",
    "LEGACY_BASE",
    "MODULE_PATH",
    "OFF_ENV",
    "PINNED_REGISTRY",
    "hint",
    "module",
    "repo_dir",
    "reset",
    "resolved",
]
