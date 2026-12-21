"""Every module a broker release ships can import what it needs from the release.

Regression: ``broker/access_team.py`` gained ``import repo_resolver`` (the
repo-root module), but install.sh's ``git archive`` list did not ship
``repo_resolver.py``; the new release's daemon died with ModuleNotFoundError,
its selfcheck failed and the install rolled back. The release list is read
from install.sh's ``RELEASE_FILES`` (the one list the archive uses); every
module-level import of each shipped ``.py`` must be the stdlib, a runtime
dependency from pyproject.toml (the only ones the release venv installs) or a
module inside the shipped set, found from the release root (the entry points
put that root on ``sys.path``; the script's own dir is not, ``python -I``).
"""

from __future__ import annotations

import ast
import re
import shlex
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import tomllib

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO / "install" / "install.sh"


def release_entries(text: str) -> list[str]:
    """The paths of install.sh's single ``RELEASE_FILES=(...)`` array."""
    found = re.findall(r"^RELEASE_FILES=\(([^)]*)\)\s*$", text, re.MULTILINE)
    assert len(found) == 1, "install.sh must define RELEASE_FILES exactly once"
    return shlex.split(found[0])


def shipped_files(entries: list[str]) -> set[str]:
    """Tracked files `git archive HEAD -- <entries>` would ship (repo-relative)."""
    out = subprocess.run(
        ["git", "-C", str(REPO), "ls-files", "-z", "--", *entries],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    return {name for name in out.split("\0") if name}


def runtime_deps() -> set[str]:
    """Import names of pyproject's runtime dependencies (``uv export --no-dev``)."""
    project = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]
    names = set()
    for spec in project.get("dependencies", []):
        match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", spec)
        assert match, spec
        names.add(match.group(0).lower().replace("-", "_").replace(".", "_"))
    return names


def _module_level(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Statements run at import time (into if/try/with, not into defs)."""
    for node in body:
        yield node
        if isinstance(node, (ast.If, ast.Try, ast.With)):
            for field in ("body", "orelse", "finalbody"):
                yield from _module_level(getattr(node, field, []))
            for handler in getattr(node, "handlers", []):
                yield from _module_level(handler.body)


def _imported(path: Path, rel: str) -> Iterator[str]:
    """Dotted names `path` imports at module level (relative ones made absolute)."""
    package = rel.removesuffix(".py").replace("/", ".").rsplit(".", 1)[0]
    if rel.endswith("/__init__.py"):
        package = rel.removesuffix("/__init__.py").replace("/", ".")
    tree = ast.parse(path.read_text(), filename=str(path))
    for node in _module_level(tree.body):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package.split(".")
                base = base[: len(base) - node.level + 1]
                yield ".".join([*base, *([node.module] if node.module else [])])
            elif node.module and node.module != "__future__":
                yield node.module


def _resolves(name: str, shipped: set[str]) -> bool:
    parts = name.split(".")
    for depth in range(len(parts), 0, -1):
        stem = "/".join(parts[:depth])
        if f"{stem}.py" in shipped or f"{stem}/__init__.py" in shipped:
            return True
    return False


def unresolved_imports(entries: list[str]) -> list[str]:
    """``file: module`` for every shipped import the release could not satisfy."""
    shipped = shipped_files(entries)
    allowed = set(sys.stdlib_module_names) | runtime_deps()
    missing = []
    for rel in sorted(name for name in shipped if name.endswith(".py")):
        for name in _imported(REPO / rel, rel):
            if name.split(".")[0] in allowed or _resolves(name, shipped):
                continue
            missing.append(f"{rel}: {name}")
    return missing


def test_shipped_modules_import_only_shipped_code() -> None:
    entries = release_entries(INSTALL_SH.read_text())
    missing = unresolved_imports(entries)
    assert not missing, f"not shipped (add to RELEASE_FILES): {missing}"
