"""Other repos' files are found in either checkout layout (repo_resolver.py).

Regression: every path into credentials (credctl, secret-broker-client.py,
vault-touchid's build.sh), mac-services (safari.py), mac-regular-running-tasks
(log-ts.py) and decide (config/edge.json) spelled the vault layout
``~/obsidian/42-Git/<category>/<name>`` and broke once a repo moved to
``$CODE_ROOT/<host>/<owner>/<repo>``. A child process with a
temp ``HOME`` (holding a copy of the installed coderoot resolver) and a temp
``XDG_CONFIG_HOME`` registry prints the import-time constants; they follow the
registry with every target ``moved`` and with every target ``legacy``.
safari.py alone reads the registry at its fixed home path, never the one
``XDG_CONFIG_HOME`` names. Without the resolver every constant is the legacy
vault path, exactly as before. A same-named tool on PATH is never taken.
"""

from __future__ import annotations

# pylint: disable=missing-function-docstring,import-error,wrong-import-position
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import repo_resolver  # noqa: E402

INSTALLED = Path.home() / ".local" / "lib" / "coderoot" / "coderoot.py"
#: id -> legacy key of every repo this one reaches.
TARGETS = {
    "credentials": "home/credentials",
    "mac-services": "home/mac-services",
    "mac-regular-running-tasks": "home/mac-regular-running-tasks",
    "decide": "infra/decide",
}
#: The import-time constants (and the scrub client) a child process prints.
CHILD = """
import sys
sys.path.insert(0, sys.argv[1])
import agent_login_cred, agent_login_jobs, agent_login_keychain
import agent_login_safari, agent_login_toolchain
from broker import access_team
print(agent_login_cred.DAILY)
print(agent_login_cred.CREDCTL)
print(agent_login_jobs.LOG_TS)
print(agent_login_keychain._scrub_client())
print(agent_login_toolchain.VAULT_TOUCHID_BUILD)
print(access_team.DEFAULT_EDGE_FILE)
print(agent_login_safari.DEFAULT_SAFARI_PY)
"""


def _tool(path: Path) -> None:
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(0o755)


def _registry(config: Path, root: Path, legacy: Path, state: str) -> dict[str, Path]:
    """`config`/repos/registry.json holding TARGETS in `state`; their checkouts."""
    entries, where = {}, {}
    for rid, key in TARGETS.items():
        where[rid] = (
            root / "github.com/glensk" / rid if state == "moved" else legacy / key
        )
        bin_dir = where[rid] / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        _tool(bin_dir / "secret-broker-client.py")
        entries[rid] = {
            "id": rid,
            "legacy": key,
            "category": key.split("/", maxsplit=1)[0],
            "host": "github.com",
            "owner": "glensk",
            "repo": rid,
            "aliases": [],
            "state": state,
        }
    (config / "repos").mkdir(parents=True)
    body = {"version": 1, "host": "m1", "root": str(root), "legacyBase": str(legacy)}
    (config / "repos" / "registry.json").write_text(
        json.dumps({**body, "repos": entries}), encoding="utf-8"
    )
    return where


def _child(home: Path, xdg: Path, off: bool = False) -> list[str]:
    on_path = home / "path"
    on_path.mkdir(exist_ok=True)
    for name in ("secret-broker-client.py", "safari.py", "log-ts.py", "credctl.py"):
        _tool(on_path / name)
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(xdg),
        "PATH": f"{on_path}:/usr/bin:/bin",
    }
    if off:
        env[repo_resolver.OFF_ENV] = "1"
    out = subprocess.run(
        [sys.executable, "-c", CHILD, str(REPO)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return out.stdout.splitlines()


def _home(tmp_path: Path) -> Path:
    home = Path(os.path.realpath(tmp_path)) / "home"
    lib = home / ".local" / "lib" / "coderoot"
    lib.mkdir(parents=True)
    shutil.copy2(INSTALLED, lib / "coderoot.py")
    return home


needs_resolver = pytest.mark.skipif(
    not INSTALLED.is_file(), reason="no installed coderoot resolver"
)


@needs_resolver
@pytest.mark.parametrize("state", ["moved", "legacy"])
def test_constants_follow_the_registry(tmp_path: Path, state: str) -> None:
    home = _home(tmp_path)
    xdg = home / "xdg"
    where = _registry(xdg, home / "code", home / "vault", state)
    # The registry at the fixed home path: safari.py's only source.
    pinned = _registry(home / ".config", home / "pinned", home / "vault2", "moved")
    creds = where["credentials"]
    assert _child(home, xdg) == [
        str(creds / "bin/credctl-daily.sh"),
        str(creds / "bin/credctl.py"),
        str(where["mac-regular-running-tasks"] / "log-ts.py"),
        str(creds / "bin/secret-broker-client.py"),
        str(creds / "tools/vault-touchid/build.sh"),
        str(where["decide"] / "config/edge.json"),
        str(pinned["mac-services"] / "bin/safari.py"),
    ]


@needs_resolver
def test_without_resolver_the_legacy_vault_paths_stay(tmp_path: Path) -> None:
    home = _home(tmp_path)
    xdg = home / "xdg"
    _registry(xdg, home / "code", home / "vault", "moved")
    legacy = home / "obsidian/42-Git"
    creds = legacy / "home/credentials"
    expected = [
        str(creds / "bin/credctl-daily.sh"),
        str(creds / "bin/credctl.py"),
        str(legacy / "home/mac-regular-running-tasks/log-ts.py"),
        "None",
        str(creds / "tools/vault-touchid/build.sh"),
        str(legacy / "infra/decide/config/edge.json"),
        str(legacy / "home/mac-services/bin/safari.py"),
    ]
    assert _child(home, xdg, off=True) == expected
    (home / ".local/lib/coderoot/coderoot.py").unlink()
    assert _child(home, xdg) == expected
