"""Helpers of agent-login.py: LaunchAgents, mail, network wait, Safari sessions,
the shared Chromium's window mode (guided logins under the headed lease)."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Literal

import repo_resolver
from broker import safari_cookies

MAIL_TO = "albert.glensk@gmail.com"
SCRIPT = Path(__file__).resolve().parent / "agent-login.py"
# The LaunchAgents name their interpreter instead of `/usr/bin/env python3`:
# while Homebrew relinks python@3.x, /opt/homebrew/bin/python3 is briefly
# absent and `env` falls through to /usr/bin/python3 (3.9), which cannot import
# agent-login.py (tp#947). The repo's uv venv is not touched by brew relinks.
VENV_PYTHON = SCRIPT.parent / ".venv" / "bin" / "python3"


def job_python() -> str:
    """Absolute interpreter for the generated LaunchAgents: the repo venv when
    it exists, else the interpreter running the install (never a PATH lookup)."""
    if VENV_PYTHON.exists():
        return str(VENV_PYTHON)
    return sys.executable


# tp#1963: every LaunchAgent runs under mac-regular-running-tasks' log-ts.py
# (`repos path mac-regular-running-tasks` + log-ts.py, through repo_resolver),
# which stamps each log line and keeps each run's CPU and wall time in
# ~/.local/state/job-cpu/<label>.json (decide's routing page colours a job by
# its CPU). Started by the job's own interpreter (tp#947: no `env python3`);
# where it does not exist `install_daily` installs nothing.
LOG_TS = (
    repo_resolver.repo_dir(
        "mac-regular-running-tasks", "home/mac-regular-running-tasks"
    )
    / "log-ts.py"
)


def log_ts_prefix(python: str) -> tuple[str, ...]:
    """The ProgramArguments in front of a job's own command: `python
    log-ts.py --`, or nothing (`-P` only) when log-ts.py is not installed."""
    return (python, str(LOG_TS), "--") if LOG_TS.is_file() else ()


BROWSER_PY = Path(__file__).resolve().parent / "bin" / "browser.py"
LAUNCH_LABEL = "com.albert.agent-login-check"
LAUNCH_PLIST = Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_LABEL}.plist"
LAUNCH_LOG = Path.home() / "Library" / "Logs" / f"{LAUNCH_LABEL}.log"
LAUNCH_HOUR, LAUNCH_MINUTE = 9, 15


SNAPSHOT_LABEL = "com.albert.agent-login-snapshot"
SNAPSHOT_INTERVAL_S = 1800  # tp#1963: was 10 min
# WS1b: the refresh-only pass (`-R`): renews refreshable tokens (NPM's 1-day
# JWT) between daily checks; never logs in, never submits a password.
REFRESH_LABEL = "com.albert.agent-login-refresh"
REFRESH_INTERVAL_S = 6 * 3600
# tp#1109, tp#1759: the tab reaper (`browser.py reap -A -q`) of every running
# shared-browser instance: dead owners' tabs + orphan markers, extra blanks,
# unpinned tabs idle past the threshold, orphaned Playwright MCP servers.
TAB_REAPER_LABEL = "com.albert.browser-tab-reaper"
TAB_REAPER_INTERVAL_S = 2 * 3600
# tp#1421: the Claude Console balance reader (`console-balance.py -q`): writes
# each account's credit balance + spend limit for ccc's `balance_json` source.
CONSOLE_BALANCE_LABEL = "com.albert.console-balance"
CONSOLE_BALANCE_INTERVAL_S = 4 * 3600  # tp#1963: was hourly
CONSOLE_BALANCE_PY = Path(__file__).resolve().parent / "console-balance.py"
# tp#1468: the Access team-cookie sweep (`browser.py sweep-access -A -q -S`) of
# every running shared-browser instance: drops a Cloudflare Access team-domain
# cookie within a minute, whichever client navigated there. `-S`: a busy pass
# (guided login, gate held) exits 0 instead of 75. Background priority.
ACCESS_SWEEP_LABEL = "com.albert.browser-access-sweep"
ACCESS_SWEEP_INTERVAL_S = 60
# tp#1963: its entry runs `browser.py sweep-access` in-process and exits at
# once when no instance listens (no per-run compile of browser.py, no
# Playwright import, no child interpreter per instance).
ACCESS_SWEEP_PY = BROWSER_PY.parent / "access_sweep.py"
ACCESS_SWEEP_LOG = Path.home() / "Library" / "Logs" / f"{ACCESS_SWEEP_LABEL}.log"
# tp#1644 B19: the Safari keep-alive (`agent-login.py -k`): proves Albert's
# Safari session of each keep-alive site in a background tab and, only on a
# definite logged-out while he is active, logs Safari in again (the one
# exemption from "`-L` is agent-invoked only"; agent_login_keepalive.py).
SAFARI_KEEPALIVE_LABEL = "com.albert.agent-login-safari-keepalive"
SAFARI_KEEPALIVE_INTERVAL_S = 1800
# bin/focus_watch.py's own LaunchAgent (its `AGENT_LABEL`; installed by its -I).
FOCUS_WATCH_LABEL = "com.albert.focus-watch"
# home-manager (infra/nix-config modules/home/launchd/) installs these jobs as its
# own read-only plists, so -I and -U never write, boot out or remove them (a second
# writer of the label would undo the other); `agent_plists()` keeps rendering them
# as the reference (-P). tp#3152 B71: the Console balance (singleton.nix, primary
# Mac only); tp#3152 B69: every other agent-login job and the focus watcher
# (per-machine.nix).
HM_OWNED: frozenset[str] = frozenset(
    {
        CONSOLE_BALANCE_LABEL,
        LAUNCH_LABEL,
        REFRESH_LABEL,
        SAFARI_KEEPALIVE_LABEL,
        SNAPSHOT_LABEL,
        ACCESS_SWEEP_LABEL,
        TAB_REAPER_LABEL,
        FOCUS_WATCH_LABEL,
    }
)
# Set in every agent-login LaunchAgent: a scheduled run. `-L` (the Safari
# login, which drives Albert's real Safari) refuses to run with it; only
# `-k`'s keep-alive sites are exempt.
SCHEDULED_ENV = "AGENT_LOGIN_SCHEDULED"


def _plist_path(label: str) -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"


def snapshot_plist() -> str:
    """The every-10-min LaunchAgent (`agent-login.py -S`), as text. Pure."""
    return launchagent_plist(
        label=SNAPSHOT_LABEL,
        args=("-S",),
        schedule=(
            f"<key>StartInterval</key>\n    <integer>{SNAPSHOT_INTERVAL_S}</integer>"
        ),
        run_at_load=True,
    )


def launchagent_plist(
    *,
    label: str = LAUNCH_LABEL,
    args: tuple[str, ...] = ("-c",),
    schedule: str = "",
    run_at_load: bool = False,
    script: Path = SCRIPT,
    python: str | None = None,
    background: bool = False,
) -> str:
    """A LaunchAgent running this script; default: daily `-c` at 09:15, no mail
    (logged-out sites are an infra/status item). `background`: launchd runs
    it at background priority (`ProcessType Background` + `LowPriorityIO`).
    The command runs under `log-ts.py --` (`log_ts_prefix`). Pure."""
    if not schedule:
        schedule = f"""<key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>{LAUNCH_HOUR}</integer>
        <key>Minute</key>
        <integer>{LAUNCH_MINUTE}</integer>
    </dict>"""
    log = Path.home() / "Library" / "Logs" / f"{label}.log"
    python = python or job_python()
    argv = (*log_ts_prefix(python), python, str(script), *args)
    arg_xml = "".join(f"\n        <string>{a}</string>" for a in argv)
    search_path = ":".join(
        [
            str(Path.home() / ".local" / "bin"),
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            # lsof (role-browser client check) and ioreg live here
            "/usr/sbin",
            "/sbin",
        ]
    )
    priority = (
        "\n    <key>ProcessType</key>\n    <string>Background</string>"
        "\n    <key>LowPriorityIO</key>\n    <true/>"
        if background
        else ""
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>{arg_xml}
    </array>
    {schedule}
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>{search_path}</string>
        <key>{SCHEDULED_ENV}</key>
        <string>1</string>
    </dict>
    <key>RunAtLoad</key>
    <{"true" if run_at_load else "false"}/>{priority}
</dict>
</plist>
"""


def refresh_plist() -> str:
    """The 6-hourly refresh-only LaunchAgent (`agent-login.py -R`), as text. Pure."""
    return launchagent_plist(
        label=REFRESH_LABEL,
        args=("-R",),
        schedule=(
            f"<key>StartInterval</key>\n    <integer>{REFRESH_INTERVAL_S}</integer>"
        ),
        run_at_load=False,
    )


def tab_reaper_plist() -> str:
    """The every-2-h tab reaper LaunchAgent (`browser.py reap`, tp#1109,
    tp#1759), as text. Pure."""
    return launchagent_plist(
        label=TAB_REAPER_LABEL,
        args=("reap", "-A", "-q"),
        schedule=(
            f"<key>StartInterval</key>\n    <integer>{TAB_REAPER_INTERVAL_S}</integer>"
        ),
        run_at_load=False,
        script=BROWSER_PY,
    )


def console_balance_plist() -> str:
    """The 4-hourly Claude Console balance LaunchAgent (tp#1421), as text. Pure."""
    return launchagent_plist(
        label=CONSOLE_BALANCE_LABEL,
        args=("-q",),
        schedule=(
            "<key>StartInterval</key>\n    "
            f"<integer>{CONSOLE_BALANCE_INTERVAL_S}</integer>"
        ),
        run_at_load=True,
        script=CONSOLE_BALANCE_PY,
    )


def access_sweep_plist() -> str:
    """The every-minute Access team-cookie sweep LaunchAgent (tp#1468), as
    text, at background priority. Pure."""
    return launchagent_plist(
        label=ACCESS_SWEEP_LABEL,
        args=("-A", "-q", "-S"),
        schedule=(
            "<key>StartInterval</key>\n    "
            f"<integer>{ACCESS_SWEEP_INTERVAL_S}</integer>"
        ),
        run_at_load=False,
        script=ACCESS_SWEEP_PY,
        background=True,
    )


def safari_keepalive_plist() -> str:
    """The every-30-min Safari keep-alive LaunchAgent (`agent-login.py -k`,
    tp#1644 B19), as text. Pure."""
    return launchagent_plist(
        label=SAFARI_KEEPALIVE_LABEL,
        args=("-k",),
        schedule=(
            "<key>StartInterval</key>\n    "
            f"<integer>{SAFARI_KEEPALIVE_INTERVAL_S}</integer>"
        ),
        run_at_load=False,
    )


def agent_plists() -> list[tuple[str, str, str]]:
    """(label, plist text, what) of every agent-login LaunchAgent. Pure."""
    return [
        (
            LAUNCH_LABEL,
            launchagent_plist(),
            f"daily {LAUNCH_HOUR:02d}:{LAUNCH_MINUTE:02d}, -c; log {LAUNCH_LOG}",
        ),
        (
            SNAPSHOT_LABEL,
            snapshot_plist(),
            f"every {SNAPSHOT_INTERVAL_S // 60} min, -S: site list + agents file",
        ),
        (
            REFRESH_LABEL,
            refresh_plist(),
            f"every {REFRESH_INTERVAL_S // 3600} h, -R: refresh-only pass",
        ),
        (
            TAB_REAPER_LABEL,
            tab_reaper_plist(),
            f"every {TAB_REAPER_INTERVAL_S // 3600} h, browser.py reap -A -q",
        ),
        (
            CONSOLE_BALANCE_LABEL,
            console_balance_plist(),
            f"every {CONSOLE_BALANCE_INTERVAL_S // 3600} h, console-balance.py -q",
        ),
        (
            SAFARI_KEEPALIVE_LABEL,
            safari_keepalive_plist(),
            f"every {SAFARI_KEEPALIVE_INTERVAL_S // 60} min, -k: Safari keep-alive "
            "(cscs; a login only on a proven logged-out while Albert is active)",
        ),
        (
            ACCESS_SWEEP_LABEL,
            access_sweep_plist(),
            f"every {ACCESS_SWEEP_INTERVAL_S} s, access_sweep.py -A -q -S "
            "(browser.py sweep-access); "
            f"log {ACCESS_SWEEP_LOG}",
        ),
    ]


def managed_plists() -> list[tuple[str, str, str]]:
    """`agent_plists()` minus the jobs home-manager owns (`HM_OWNED`): the set
    -I installs and -U removes. Pure."""
    return [job for job in agent_plists() if job[0] not in HM_OWNED]


def _launchctl(*args: str) -> int:
    """`launchctl ARGS` (output discarded); its exit code."""
    return subprocess.run(
        ["launchctl", *args], check=False, capture_output=True
    ).returncode


def _bootout(label: str) -> None:
    _launchctl("bootout", f"gui/{os.getuid()}/{label}")


def _loaded(label: str) -> bool:
    """Is `label` loaded in the user's GUI domain right now?"""
    return _launchctl("print", f"gui/{os.getuid()}/{label}") == 0


def _bootstrap(path: Path) -> int:
    return _launchctl("bootstrap", f"gui/{os.getuid()}", str(path))


def daily_loaded() -> bool:
    """Is the daily check's LaunchAgent loaded? (The refresh pass runs only
    with it: both are off until the final acceptance.)"""
    return _loaded(LAUNCH_LABEL)


def install_daily() -> int:
    """Write + (re)load every LaunchAgent of `agent_plists()` (daily check,
    snapshot, refresh pass, tab reaper, Console balance, Access team-cookie
    sweep, Safari keep-alive) as ONE transaction: on any failure every label it touched
    is booted out, the previous plist files are restored and the agents
    that were loaded before are loaded again — never a partial set. The jobs
    home-manager owns (`HM_OWNED`) are left alone. Without log-ts.py (`LOG_TS`)
    nothing is installed."""
    for label in sorted(HM_OWNED):
        print(f"⏭ skipped {label}: home-manager owns it (infra/nix-config launchd)")
    jobs = managed_plists()
    if jobs and not LOG_TS.is_file():
        owner = repo_resolver.hint("mac-regular-running-tasks")
        print(f"❌ log-ts.py is missing in {owner} — nothing installed")
        return 1
    before = {label: _loaded(label) for label, _t, _w in jobs}
    backups: dict[str, str | None] = {}
    for label, _text, _what in jobs:
        path = _plist_path(label)
        try:
            backups[label] = path.read_text(encoding="utf-8")
        except OSError:
            backups[label] = None
    done: list[str] = []
    for label, text, what in jobs:
        path = _plist_path(label)
        done.append(label)  # before the write: a half-written file is undone too
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"❌ writing {path} failed ({exc.strerror or exc}) — rolling back")
            _rollback(done, backups, before)
            return 1
        _bootout(label)
        rc = _bootstrap(path)
        if rc != 0:
            print(f"❌ launchctl bootstrap {path} failed (exit {rc}) — rolling back")
            _rollback(done, backups, before)
            return 1
        print(f"✅ installed {label} ({what})")
    return 0


def _rollback(
    labels: list[str], backups: dict[str, str | None], before: dict[str, bool]
) -> None:
    """Undo `install_daily` for `labels`: unload, restore the old plist (or
    remove it), reload what was loaded before. A file error is reported and
    the rest still rolled back (N3)."""
    for label in labels:
        _bootout(label)
        path = _plist_path(label)
        old = backups.get(label)
        try:
            if old is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(old, encoding="utf-8")
        except OSError as exc:
            print(f"❌ rollback: {path} could not be restored ({exc.strerror or exc})")
            continue
        if old is not None and before.get(label) and _bootstrap(path) != 0:
            print(f"❌ rollback: {label} could not be reloaded")
            continue
        print(f"↩ rolled back {label}")


def uninstall_daily() -> int:
    """Unload + remove every agent-login LaunchAgent home-manager does not own."""
    for label, _text, _what in managed_plists():
        _bootout(label)
        _plist_path(label).unlink(missing_ok=True)
        print(f"removed {label}")
    return 0


def gog_bin() -> str | None:
    """gog: $GOG_BIN, then PATH, then ~/.local/bin/gog; None when absent."""
    for cand in (
        os.environ.get("GOG_BIN"),
        shutil.which("gog"),
        str(Path.home() / ".local" / "bin" / "gog"),
    ):
        if cand and Path(cand).is_file():
            return cand
    return None


def send_mail(subject: str, body: str) -> bool:
    """Mail Albert through gog's Gmail API; False (after a message) on failure."""
    gog = gog_bin()
    if gog is None:
        print(
            "❌ gog not found — set GOG_BIN or run a Home Manager switch "
            "(nix-config modules/home/gog.nix); no mail sent"
        )
        return False
    res = subprocess.run(
        [
            gog,
            "gmail",
            "send",
            "-a",
            MAIL_TO,
            "--to",
            MAIL_TO,
            "--subject",
            subject,
            "--body-file",
            "-",
            "--no-input",
        ],
        input=body,
        text=True,
        check=False,
        capture_output=True,
    )
    if res.returncode != 0:
        print(f"❌ gog gmail send failed (exit {res.returncode}): {res.stderr.strip()}")
        return False
    print(f"✉️  mailed {MAIL_TO}: {subject}")
    return True


# The daily run fires right after the Mac wakes, often before the network is up.
NETWORK_HOST = "vaultwarden.dom42.space"
NETWORK_WAIT_S = 300


def wait_for_network(
    host: str = NETWORK_HOST,
    timeout_s: float = NETWORK_WAIT_S,
    *,
    sleep=time.sleep,
    clock=time.monotonic,
) -> bool:
    """True once `host` resolves (polled every 15 s), False after `timeout_s`."""
    deadline = clock() + timeout_s
    while True:
        try:
            socket.getaddrinfo(host, 443)
            return True
        except OSError:
            if clock() >= deadline:
                return False
            sleep(15)


def safari_sessions(sites: list[str]) -> dict[str, dict]:
    """Per site: does Safari hold usable cookies, and until when (names/expiry only).

    ``{"safari": True/False/None, "safari_cookies": n, "safari_expires": "YYYY-MM-DD"
    or None, "safari_error": ""}`` — ``None`` when Safari's cookie file is unreadable.
    """
    try:
        jar = safari_cookies.read_binarycookies()
    except (OSError, ValueError) as exc:
        err = str(getattr(exc, "strerror", None) or exc)
        return {
            s: {
                "safari": None,
                "safari_cookies": 0,
                "safari_expires": None,
                "safari_error": err,
            }
            for s in sites
        }
    out = {}
    for site in sites:
        # only the cookies that ARE the login count (fnmatch patterns)
        picked = [
            c
            for c in safari_cookies.site_cookies(jar, site)
            if safari_cookies.is_session_cookie(c.name, site)
        ]
        latest = max((c.expires for c in picked), default=None)
        out[site] = {
            "safari": bool(picked),
            "safari_cookies": len(picked),
            "safari_expires": (
                time.strftime("%Y-%m-%d", time.localtime(latest)) if latest else None
            ),
            "safari_error": "",
        }
    return out


# --- running bin/browser.py: every call has an explicit time budget (tp#843) ---
# browser.py bounds an unattended `login`/`logged-in` itself (its LoginDeadline
# exits 124/125); the runner's subprocess timeout is the last resort for when
# that inner layer fails too. It derives from the SAME env var + a margin for
# interpreter start, venv bootstrap and the inner 15 s tab cleanup.

LOGIN_TIMEOUT_ENV = "CLAUDE_BROWSER_LOGIN_TIMEOUT_S"
LOGIN_TIMEOUT_DEFAULT_S = 480.0  # browser.py's own default (pinned equal)
RUNNER_MARGIN_S = 90.0
# browser.py's exit codes of a fired LoginDeadline: tabs closed / unconfirmed.
LOGIN_TIMEOUT_RC = 124
LOGIN_TIMEOUT_DIRTY_RC = 125
# `_browser`'s exit code after the RUNNER killed browser.py (never BUSY_RC).
KILLED_RC = -9
# Fixed budgets of the other subcommands (seconds; `logged-in` = 120 + margin;
# `eval`/`eval-fresh` are always called with `-t 30`).
BROWSER_TIMEOUTS = {
    "logged-in": 120.0 + RUNNER_MARGIN_S,
    # the explicit Safari import: cookie copy + the logged-in check
    "import-safari": 120.0 + RUNNER_MARGIN_S,
    "status": 30.0,
    "up": 120.0,
    "switch": 120.0,
    "down": 60.0,
    "open": 60.0,
    "eval": 60.0,
    "eval-fresh": 60.0,
    "reap-owned": 60.0,
    # WS3 removal (`agent-login.py -D`): the broker's profile, the scoped
    # cookies and the declared storage keys (one owned tab per origin)
    "logout": 120.0 + RUNNER_MARGIN_S,
    # Stale-record recovery (`recover_stale_guided_login`): close the owned
    # tabs (15 s), reap (gate wait + raw CDP), revert headed, resume clients.
    "maintenance-watchdog": 120.0,
}


def env_seconds(raw: str | None, default: float) -> float:
    """browser.py's `_env_seconds`: a finite number > 0, else `default` (pinned
    to the same answers by tests/test_login_timeout.py)."""
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if math.isfinite(value) and value > 0 else default


def login_timeout_s() -> float:
    """browser.py's inner `login` deadline ($CLAUDE_BROWSER_LOGIN_TIMEOUT_S)."""
    return env_seconds(os.environ.get(LOGIN_TIMEOUT_ENV), LOGIN_TIMEOUT_DEFAULT_S)


def browser_timeout(cmd: str) -> float:
    """The runner's budget for `browser.py CMD` (KeyError for an unknown CMD)."""
    if cmd == "login":
        return login_timeout_s() + RUNNER_MARGIN_S
    return BROWSER_TIMEOUTS[cmd]


@dataclass
class BrowserRun:
    """One `browser.py` run: its exit code (None when the runner killed it)
    and, for `result=True`, the phase record browser.py wrote (`-R`)."""

    rc: int | None
    killed: bool
    stdout: str
    elapsed_s: float
    result: dict | None = None
    # False: the child could not even be started (the exec failed) — rc is
    # None, nothing ran, so nothing can have been sent (WS3: a trial refund)
    started: bool = True
    # stderr of a finished `capture=True` run ("" otherwise): the reason a
    # failing command gave, e.g. for console-balance's `page_error` (tp#3307)
    stderr: str = ""


def run_browser(
    *args: str,
    timeout_s: float | None,
    capture: bool = False,
    quiet: bool = False,
    result: bool = False,
) -> BrowserRun:
    """Run bin/browser.py with `args`, killed after `timeout_s` (None = never:
    only for a guided login, which waits for Albert).

    `capture` collects stdout and stderr (`.stderr`); `quiet` discards
    both; neither = they go to our terminal. On a timeout ``subprocess.run``
    SIGKILLs browser.py only — its `security` children run in their own
    session and are left alone (tp#504). A killed run cannot close the tab it
    owned, so `reap_owned_tabs` runs right after (tp#845). `result`: pass
    ``-R <file>`` (login / logged-in) and return what browser.py recorded
    there (None when it wrote nothing — then the exit code is all we know).
    """
    if result:
        with tempfile.TemporaryDirectory(prefix="agent-login-") as tmp:
            path = Path(tmp) / "result.json"
            run = run_browser(
                *args,
                "-R",
                str(path),
                timeout_s=timeout_s,
                capture=capture,
                quiet=quiet,
            )
            run.result = read_result(path)
            return run
    argv = [sys.executable, str(BROWSER_PY), *args]
    t0 = time.monotonic()
    res: subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]
    try:
        if capture:
            res = subprocess.run(
                argv, check=False, capture_output=True, text=True, timeout=timeout_s
            )
        else:
            out = subprocess.DEVNULL if quiet else None
            res = subprocess.run(
                argv, check=False, stdout=out, stderr=out, timeout=timeout_s
            )
    except OSError:
        # Raised by Popen's exec (no interpreter, no permission, no fork):
        # the child never ran. (`run` raises OSError only there; a child that
        # started ends in a return code or TimeoutExpired.)
        return BrowserRun(None, False, "", time.monotonic() - t0, started=False)
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode(errors="replace")
        killed = BrowserRun(None, True, partial, time.monotonic() - t0)
        if args[:1] not in (("reap-owned",), ("status",)):
            # `status` is a read-only probe that owns no tab; a reap after
            # it timed out would only meet the same busy browser (tp#3206)
            reap_owned_tabs()
        return killed
    stdout = res.stdout if capture and isinstance(res.stdout, str) else ""
    stderr = res.stderr if capture and isinstance(res.stderr, str) else ""
    return BrowserRun(
        res.returncode, False, stdout, time.monotonic() - t0, stderr=stderr
    )


def read_result(path: Path) -> dict | None:
    """browser.py's result record at `path` (None: missing or not a JSON object)."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:  # not written: killed, or an older browser.py
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def reap_owned_tabs() -> int | None:
    """`browser.py reap-owned`: close the tabs dead browser.py runs left
    (after a kill, and at the start of the daily check). Its exit code, None
    when it had to be killed itself or could not run; never raises."""
    try:
        run = run_browser(
            "reap-owned", timeout_s=browser_timeout("reap-owned"), quiet=True
        )
    except OSError:
        return None
    return run.rc


def _browser(*args: str, quiet: bool = False, timeout_s: float | None) -> int:
    """`run_browser` → its exit code, KILLED_RC after an outer kill."""
    run = run_browser(*args, timeout_s=timeout_s, quiet=quiet)
    return KILLED_RC if run.rc is None else run.rc


# `browser.py status -a`'s exit code when CDP listens but does not answer
# within its liveness budget: busy or overloaded, NOT down (tp#3206).
UNRESPONSIVE_RC = 76

# What `browser_liveness` answers: a running browser's mode, "down" (nothing
# listens on CDP) or "unknown" (it did not answer, or the probe itself failed).
Liveness = Literal["headless", "headed", "down", "unknown"]


def browser_liveness() -> Liveness:
    """The shared (current-instance) Chromium's liveness from `browser.py
    status -a` (one JSON object ``{"state", "mode"}``), read through the
    bounded runner. Only a confirmed ``down`` may start a browser; a failed
    exec, a killed child, unparsable output or exit 76 (unresponsive) are
    ``unknown`` — never "down", never a reason to start or stop anything."""
    run = run_browser("status", "-a", timeout_s=browser_timeout("status"), capture=True)
    if not run.started or run.killed or run.rc == UNRESPONSIVE_RC:
        return "unknown"
    try:
        data = json.loads((run.stdout.strip().splitlines() or [""])[-1])
    except ValueError:
        return "unknown"
    if not isinstance(data, dict):
        return "unknown"
    state, mode = data.get("state"), data.get("mode")
    if state == "down" and run.rc == 1:
        return "down"
    if state == "up" and run.rc == 0 and mode in ("headless", "headed"):
        return "headed" if mode == "headed" else "headless"
    return "unknown"


def browser_mode() -> str | None:
    """ "headless" / "headed" for the running shared Chromium, None when down
    or unknown (`browser_liveness` tells the two apart)."""
    live = browser_liveness()
    return live if live in ("headless", "headed") else None


def _browser_module() -> ModuleType:
    """bin/browser.py loaded as a module, fresh, for the CURRENT instance.

    browser.py reads $CLAUDE_BROWSER_INSTANCE (and so its cache dir, where the
    headed lease lives) at import time, and `site_instance` changes it per
    site — hence a fresh load per guided login instead of a cached import.
    """
    spec = importlib.util.spec_from_file_location("browser_py_guided", BROWSER_PY)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {BROWSER_PY}")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except SystemExit as exc:  # e.g. an unknown $CLAUDE_BROWSER_INSTANCE
        raise RuntimeError(f"cannot load {BROWSER_PY}: {exc.code}") from None
    return mod


# browser.py's exit code while a guided login owns the browser (EX_TEMPFAIL):
# busy, re-check later — never "logged out", never a reason to log in or mail.
BUSY_RC = 75


def guided_busy() -> str | None:
    """``busy: guided login for SITE …`` while one owns the shared browser."""
    try:
        mod = _browser_module()
        rec = mod._maint_live()  # pylint: disable=protected-access
    except (RuntimeError, OSError):
        return None
    if rec is None:
        return None
    return str(mod._maint_refusal(rec)).splitlines()[0]  # pylint: disable=protected-access


@dataclass
class GuidedWindow:
    """What `guided_window` reports back: did the window go away again?"""

    restored: bool = True


def hide_window(mod: ModuleType | None = None, nonce: str | None = None) -> bool:
    """`browser.py switch headless`, one retry; False (loudly) when both fail.

    With `mod`/`nonce` (the guided login's own lease) it first checks the lease
    file: when ANOTHER owner's lease is live now (ours was lost and a new
    guided login took over), that window is not ours to close — skip, True.
    Our own live lease, or none at all, means switch back.

    Never silent: a browser left headed outside the lease is exactly what the
    headless invariant forbids — the next browser.py command would revert it,
    but the human must know now.
    """
    if mod is not None and nonce is not None:
        live = mod._headed_lease_live()  # pylint: disable=protected-access
        if live is not None and live.get("owner_nonce") != nonce:
            print(
                "⚠ another guided login holds the headed lease now — leaving its "
                "window alone (not switching headless)."
            )
            return True
    print("▶ hiding the Chromium window again (switch headless) …")
    for attempt in (1, 2):
        if _browser("switch", "headless", timeout_s=browser_timeout("switch")) == 0:
            return True
        print(f"❌ browser.py switch headless failed (attempt {attempt}/2)")
        if attempt == 1:
            time.sleep(2)
    print(
        "❌ the shared Chromium is still HEADED after the guided login. Every "
        "browser.py command will try to revert it; fix it now: "
        f"{BROWSER_PY} switch headless   (-f if an unregistered client blocks it)"
    )
    return False


@contextlib.contextmanager
def guided_window(site: str, force: bool = False) -> Iterator[GuidedWindow]:
    """Show the shared Chromium for a guided login, then hide it again.

    Order (tp#836): enter the guided-login maintenance transaction in mode A
    (`_maintenance(site, "A")`: pauses registered long-lived clients, takes the
    gate and the interaction lease, writes the record whose nonce every child
    browser.py inherits, starts the recovery watchdog) → `switch headed` → the
    block → `switch headless` (one retry, loud on failure) → the transaction's
    cleanup (owned tabs closed, record cleared, clients resumed). A failed
    `switch headed` raises RuntimeError after reverting whatever is left
    headed. The yielded `GuidedWindow.restored` says whether the window is gone.
    `force` (agent-login -g SITE -F): start even with unregistered CDP clients
    attached.
    """
    state = GuidedWindow()
    with contextlib.ExitStack() as stack:
        try:
            mod = _browser_module()
            tx = stack.enter_context(
                mod._maintenance(  # pylint: disable=protected-access
                    site, "A", force=force
                )
            )
            nonce = tx.nonce
        except RuntimeError as exc:  # MaintenanceRefused/HeadedLease*, load failure
            print(f"❌ guided login refused: {exc}")
            raise
        print("▶ showing the shared Chromium window (guided login) …")
        if _browser("switch", "headed", timeout_s=browser_timeout("switch")) != 0:
            # only a CONFIRMED headed window is hidden again: an unknown
            # (unresponsive) browser is left alone (tp#3206)
            if browser_liveness() == "headed":
                hide_window(mod, nonce)
            raise RuntimeError("browser.py switch headed failed")
        try:
            yield state
        finally:
            state.restored = hide_window(mod, nonce)


# How long a not-live record without a known watchdog pid must sit before the
# backstop treats it as abandoned: a watchdog the owner spawned but never got
# to record polls every 2 s, so it would have cleared the record long before.
STALE_NO_WATCHDOG_S = 120.0


def _watchdog_gone(mod: ModuleType, rec: dict) -> bool:
    """True only when the record's watchdog is certainly not running.

    A recorded pid that is gone (or, when the record carries a
    ``watchdog_start_time``, reused by a later process) is dead. No pid at all
    (the spawn failed, or the owner died before noting it) counts as dead only
    once the heartbeat is older than STALE_NO_WATCHDOG_S. Anything else —
    a live pid, a malformed value, an unreadable start time — is "maybe
    alive": the backstop does nothing.
    """
    # pylint: disable=protected-access
    pid = rec.get("watchdog_pid")
    if pid is None:
        beat = rec.get("heartbeat")
        if not isinstance(beat, (int, float)) or isinstance(beat, bool):
            return False
        return time.time() - float(beat) > STALE_NO_WATCHDOG_S
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if not mod._pid_alive(pid):
        return True
    want = rec.get("watchdog_start_time")
    if not want:
        return False
    lstart = mod._proc_lstart(pid)
    return lstart is not None and lstart != want


def _record_port(mod: ModuleType, rec: dict) -> int:
    """The CDP port a maintenance record's recovery must act on.

    The record's own ``port`` (the transaction writes it); for a record
    without one, the port of the instance whose cache dir holds it
    (`mod.DEFAULT_CDP_PORT`, derived exactly as browser.py does:
    $CLAUDE_BROWSER_CDP_PORT, else the instance's INSTANCE_PORTS entry).
    Never an implicit default: a non-default instance must not act on 9222.
    """
    port = rec.get("port")
    if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
        return port
    return int(mod.DEFAULT_CDP_PORT)


def recover_stale_guided_login() -> str | None:
    """Backstop for a guided login whose owner AND its watchdog both died.

    Reads browser.py's maintenance record (the current instance's cache dir);
    when it is NOT live and its detached watchdog is certainly gone
    (`_watchdog_gone`), runs ``browser.py --cdp-port <port>
    maintenance-watchdog -n <prefix>`` against the record's port
    (`_record_port`) — the watchdog's own recovery (owned tabs closed, reap, headed reverted,
    record cleared, paused clients resumed) — bounded by the runner. Returns
    one ✅/❌ line, or None when there is nothing to do. A live record is
    never touched. The owner nonce is a token: it never appears in the
    output (the subprocess gets the same prefix the watchdog itself is
    started with, `WATCHDOG_NONCE_LEN`).
    """
    # pylint: disable=protected-access
    try:
        mod = _browser_module()
        rec = mod._read_json_dict(mod.MAINTENANCE_FILE)
        if rec is None:
            return None
        state = str(mod._headed_lease_state(rec))
        if state == "live" or not _watchdog_gone(mod, rec):
            return None
        prefix_len = int(mod.WATCHDOG_NONCE_LEN)
    except (RuntimeError, OSError):
        return None
    nonce = rec.get("owner_nonce")
    if not isinstance(nonce, str) or len(nonce) < 8:
        return None  # maintenance-watchdog refuses a short prefix anyway
    site = str(rec.get("site") or "?")
    budget = browser_timeout("maintenance-watchdog")
    run = run_browser(
        "--cdp-port",
        str(_record_port(mod, rec)),
        "maintenance-watchdog",
        "-n",
        nonce[:prefix_len],
        timeout_s=budget,
        quiet=True,
    )
    what = f"stale guided login for {site} (owner: {state}, watchdog gone)"
    problem = _recovery_problem(mod, run, nonce, budget)
    return (
        f"❌ {what}: {problem}" if problem else f"✅ recovered {what}: record cleared"
    )


def _recovery_problem(
    mod: ModuleType, run: BrowserRun, nonce: str, budget: float
) -> str | None:
    """Why the `maintenance-watchdog` run did not clear the record, or None."""
    if run.killed:
        return f"browser.py maintenance-watchdog killed after {budget:.0f} s"
    if run.rc != 0:
        return f"browser.py maintenance-watchdog exit {run.rc}"
    try:
        cur = mod._read_json_dict(mod.MAINTENANCE_FILE)  # pylint: disable=protected-access
    except OSError:
        cur = None
    if cur is not None and cur.get("owner_nonce") == nonce:
        return "the maintenance record is still in place"
    return None
