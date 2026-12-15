#!/usr/bin/env python3
"""Shared, logged-in Chromium that Claude can drive — two ways at once.

This launches a single persistent Chromium (dedicated profile, remote-debugging
on a fixed port) that you log into *once*. Two clients then attach to that same
browser over the Chrome DevTools Protocol (CDP):

  * Option 2 — Playwright MCP connects via ``--cdp-endpoint http://localhost:<port>``
    so Claude Code gets native browser tools (navigate/click/type/snapshot).
  * Option 3 — this script's ``open``/``eval``/``token`` subcommands connect via
    ``connect_over_cdp`` so Claude can script the browser from Bash.

Because both share one profile, you authenticate (Keycloak SSO) a single time;
the session persists in the profile dir across browser restarts.

Generic lifecycle:
  up        Launch the shared browser, always HEADLESS (idempotent; -H is a
            no-op kept for compatibility). Headed exists only inside a guided
            login (agent-login.py -g SITE holds the headed lease); a headed
            browser without a live lease is reverted by every command.
  status    Show CDP health, browser version, open tabs (origins only; -f full
            URLs), and the lifecycle record. [-p|--probe] also probes every tab
            over raw CDP and marks the ones that answer nothing.
  close-hung [-y|--yes]
            Close tabs whose renderer answers no CDP command — one such tab
            blocks every Playwright attach. Only tabs that failed three
            consecutive probes; asks first unless -y.
  switch MODE
            Transactionally switch to headed|headless: stop the browser and
            relaunch it on the SAME profile (every login persists). `headed`
            only for the holder of the live headed lease (else exit 2). Waits for
            registered CDP clients to drain and REFUSES while an unregistered
            client is attached ([-f|--force] switches anyway). Exit 75 (busy)
            while a guided login owns the browser ([-F|--force-maintenance]).
  clients   Show who is attached over CDP: the registered clients (tool, pid,
            purpose) plus any unregistered ones a switch would refuse.
  journal [-n N] [-e EVENT] [-j]
            Tail the append-only, redacted journal (origins only): who ran
            up/switch/down/login, every window raise, client (un)registrations
            — with pid, parent chain and argv.
  doctor    Full health check: the lifecycle record, client coordination, and a
            drivability probe (rAF/click/screenshot) on a disposable tab.
  register-exec [-t NAME] [-d] -- CMD ARGS…
            Run a long-lived CDP client (e.g. the Playwright MCP server) as a
            REGISTERED client: the registration lives exactly as long as CMD.
            Its --cdp-endpoint goes through a filtering relay (-d: direct).
  down [-f|--force] [-F|--force-maintenance]
            Quit the shared browser. Waits for registered CDP clients to drain
            and refuses while one stays attached (-f/--force stops anyway —
            they lose their connection); a stale lifecycle record with no
            browser behind it is cleared without waiting.
  open URL  Open URL in a NEW background tab over raw CDP; prints
            `target=<id>` — the id this caller owns (tp#786). Never navigates
            a tab it did not create (tp#863). [-N|--new] the same, explicitly;
            [-r|--reuse] (manual use) navigates a tab already on URL instead.
  eval JS   Run a JS expression in the active (or --url-matched) tab; print JSON.
            [-u|--url SUBSTR] several matches: the tab `open` created last,
            with a ⚠ line naming its target id — prefer `open` → `eval -T`.
            [-t|--timeout SECONDS] hard deadline (default 60), attach included.
            [-T|--target TID] evaluates in exactly that target over raw CDP
            (JSON-serialisable results only); exit 1 if it is gone.
  close     Close tabs you own: -i/--id TID… (ids `open -N` printed), or for
            manual cleanup URL… (exact match sans query/fragment, http(s)
            only). Takes the interaction lease, re-checks each tab right before
            closing it, never closes the last tab; -n dry run, -w lease wait,
            -d overall deadline.

Every Playwright attach gives up after $CLAUDE_BROWSER_CONNECT_TIMEOUT_S (default
30) and names the tab that blocked it (see `status -p` / `close-hung`).

Generic multi-site login (a SITE is one of the entries in the SITES registry —
currently ``cscs``, ``anthropic``/``claude``, ``openai``/``chatgpt``, ``slack``,
``notion``, ``m365``/``teams``, ``biopolwifi`` and ``switch``; add more by
registering a Site):
  login SITE        Ensure SITE is logged in in the shared browser. Automated for
                    sites with stored credentials (CSCS Keycloak). For claude.ai:
                    FULLY automatic when $ANTHROPIC_LOGIN_EMAIL is set and himalaya
                    is installed (triggers the magic-link email, reads it, opens
                    the link — no password, no code; only a NEW link, from a
                    sender in $ANTHROPIC_LOGIN_MAIL_SENDERS, for that email);
                    otherwise ASSISTED (you complete the email login in the
                    window). For chatgpt.com:
                    ASSISTED (Google SSO + 2FA once in the shared window; the
                    session persists). For Notion: ASSISTED (e-mail code or
                    SSO once in the shared window). For the Switch Cloud
                    Portal: clicks the edu-ID sign-in button (no password while
                    the edu-ID session is alive), otherwise ASSISTED. Records a
                    login event. An ASSISTED step runs ONLY inside a guided
                    login (agent-login.py -g SITE, which holds the headed
                    lease); anywhere else `login` exits 4 and prints
                    `needs Albert: agent-login.py -g SITE`. Outside a guided
                    login it is bounded by $CLAUDE_BROWSER_LOGIN_TIMEOUT_S
                    (default 480): exit 124 when it timed out and its tabs are
                    closed, 125 when that cleanup is unconfirmed.
  logged-in SITE    Exit 0 if SITE is logged in, 2 if not (no login attempted;
                    bounded to 120 s, exit 124/125 like `login`).
  login-log SITE    Show how often a *real* login was actually needed for SITE
                    (count, first/last, average interval) — read from the log.
  store-creds SITE  Store SITE credentials in the macOS keychain (password+TOTP
                    sites only, e.g. cscs). forget-creds SITE removes them.

Login broker (PLAN_login-broker.md): a root-installed broker logs into the sites
Albert whitelisted in Bitwarden `agent-logins` and hands over a session bundle
(cookies + named storage keys), never a password. `login SITE` resolves the
static registry first, then the broker's list ($LOGIN_BROKER_SOCKET overrides
the socket). Exit codes: 0 ok, 2 not logged in, 3 broker unavailable, 4 needs a
human.
  broker-sites      List the broker's sites (id, fill origins, status).
  logout SITE       Drop the broker profile for SITE + delete its cookies here.
                    Built-in notion/slack/openai/m365: shared browser only, session
                    cookies only, Safari untouched.
  import-safari SITE [-n]
                    Copy SITE's session cookies from Safari (sites in
                    SAFARI_SITES the broker lists = Albert's consent); bot-check
                    cookies stay behind (galaxus: Chromium's own are dropped
                    too); -n lists names/expiry only. `login SITE`
                    for such a site tries Safari first, then the broker
                    (kleinanzeigen only). $SAFARI_COOKIES overrides the file.
  login-cscs-assisted
                    Human-only pre-broker CSCS login (keychain / 1Password).
  assisted-login SITE [-u URL] [-a] [-f]
                    Human-only guided login (agent-login.py -g SITE): type the
                    site name on your terminal to start; log in through a
                    remote view of a headless tab (B), or in the shown window
                    (-a, or offered when B cannot do it). Pauses registered
                    long-lived clients for its duration; no terminal → exit 2.

CSCS aliases (kept for back-compat; cscs-api.py depends on them):
  token             Read the 40-hex Waldur DRF token from the portal tab and cache
                    it at ~/.cache/cscs-api/portal_token (what cscs-api.py uses).
  cscs-login        = login cscs   (logs in + caches the token).
  cscs-store-creds  = store-creds cscs   ·   cscs-forget-creds = forget-creds cscs

The chromium binary is Playwright's bundled "Chrome for Testing" (already on
disk), pinned to one revision (PINNED_CHROMIUM_REVISION, tp#2537). No system
browser is touched, so this never collides with your daily Brave.
"""

# Two pylint messages are properties of this tool's documented architecture, not
# defects (canonical lint command: `uv run pylint bin/browser.py`, AGENTS.md):
#   * too-many-lines — browser.py is deliberately ONE self-contained file so any
#     consumer repo (and any agent) can exec it straight off PATH with nothing to
#     install; splitting it into a package would break that contract.
#   * import-outside-toplevel — playwright/pyotp/requests (and Quartz, getpass,
#     binascii, datetime) are imported inside the functions that use them so
#     `-h`, `status` and `ensure_deps` itself run BEFORE those packages exist;
#     the self-bootstrapping venv in `ensure_deps` is impossible otherwise.
# Every other pylint exemption in this file is per-line, with its own reason.
# pylint: disable=too-many-lines,import-outside-toplevel

import argparse
import atexit
import base64
import contextlib
import copy
import ctypes
import dataclasses
import fcntl
import fnmatch
import functools
import glob
import hashlib
import importlib.util
import io
import json
import logging
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, NamedTuple, NoReturn

# The broker package (repo root) is the one home of the TOTP, Keycloak-submit
# and identity-provider helpers; browser.py reuses them instead of copies.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
# pylint: disable=wrong-import-position
import agent_login_state as _als  # noqa: E402
from broker import access_team as _access_team  # noqa: E402
from broker import identity as _identity  # noqa: E402
from broker import onboarding as _onboarding  # noqa: E402
from broker import phases as _phases  # noqa: E402
from broker import safari_cookies as _safari  # noqa: E402
from broker.bundle import IDP_HOSTS as BROKER_IDP_HOSTS  # noqa: E402
from broker.bundle import IDP_LABELS as BROKER_IDP_LABELS  # noqa: E402
from broker.origins import access_gated as _access_gated  # noqa: E402
from broker.origins import access_gated_via as _access_gated_via  # noqa: E402
from broker.page_state import await_sentinel as _broker_await_sentinel  # noqa: E402
from broker.page_state import page_blank as _broker_page_blank  # noqa: E402
from broker.page_state import sentinel_shown as _sentinel_shown  # noqa: E402
from broker.recipes import CSCS_EXPIRES_KEY as BROKER_CSCS_EXPIRES_KEY  # noqa: E402
from broker.recipes import CSCS_TOKEN_KEY as BROKER_CSCS_TOKEN_KEY  # noqa: E402
from broker.recipes import REFRESH_MIN_LEFT_S as BROKER_REFRESH_MIN_LEFT_S  # noqa: E402
from broker.recipes import NavTrail as _NavTrail  # noqa: E402
from broker.recipes import click_keycloak_submit as _click_keycloak_submit  # noqa: E402
from broker.recipes import cscs_token_proof as _broker_cscs_token_proof  # noqa: E402
from broker.recipes import fresh_totp as _broker_fresh_totp  # noqa: E402
from broker.recipes import has_server_proof as _broker_has_server_proof  # noqa: E402
from broker.recipes import interstitial_title as _broker_interstitial  # noqa: E402
from broker.recipes import off_fill_origins as _broker_off_fill_origins  # noqa: E402
from broker.recipes import parse_totp as _parse_totp  # noqa: E402
from broker.recipes import session_left_s as _broker_session_left_s  # noqa: E402
from broker.useragent import engine_user_agent as _engine_user_agent  # noqa: E402

# pylint: enable=wrong-import-position
# Named instances: a second shared browser with its OWN profile, port and
# coordination files (e.g. "private" for Albert's private claude.ai account — one
# profile holds one claude.ai session). Unset = the default shared browser.
# "admin" and "alt" are the WS5 role instances (tp#833): a broker item's
# `instance` puts it there, so ONE instance never holds two accounts of one
# site (admin accounts live only in "admin", started on demand).
INSTANCE_PORTS = {"": 9222, "private": 9223, **_identity.ROLE_INSTANCE_PORTS}
# `_INSTANCE_PIN`: set (before this module runs) only in the per-instance copy
# `sweep-access -A` loads in-process (`_instance_module`, tp#1963).
INSTANCE = (
    str(globals().get("_INSTANCE_PIN", os.environ.get("CLAUDE_BROWSER_INSTANCE", "")))
    .strip()
    .lower()
)
if INSTANCE not in INSTANCE_PORTS:
    sys.exit(
        f"❌ CLAUDE_BROWSER_INSTANCE={INSTANCE!r} is unknown "
        f"(known: {', '.join(k for k in INSTANCE_PORTS if k)})"
    )
DEFAULT_CDP_PORT = int(
    os.environ.get("CLAUDE_BROWSER_CDP_PORT", str(INSTANCE_PORTS[INSTANCE]))
)


def _instance_prefix(instance: str) -> str:
    """The shell prefix that selects `instance` ('' for the default one)."""
    return f"CLAUDE_BROWSER_INSTANCE={instance} " if instance else ""


def _env_seconds(raw: str | None, default: float = 30.0) -> float:
    """Parse a seconds env var: a finite number > 0, else `default` (also unset).

    agent_login_jobs.py keeps a copy (`env_seconds`) for the runner's budget;
    tests/test_login_timeout.py pins the two to the same answers.
    """
    try:
        value = float(raw) if raw is not None else default
    except ValueError:
        return default
    return value if 0 < value < float("inf") else default  # NaN fails both


# The old name of `_env_seconds` (CLAUDE_BROWSER_CONNECT_TIMEOUT_S, default 30).
_connect_timeout_s = _env_seconds


# How long a Playwright attach (`connect_over_cdp`) may take before browser.py
# gives up and names the tab that blocks it (tp#693). Playwright's own default
# is its 180 s launch timeout — long enough to look like a hang to every caller.
CONNECT_TIMEOUT_S = _env_seconds(os.environ.get("CLAUDE_BROWSER_CONNECT_TIMEOUT_S"))
# Hard deadline of one unattended `login` (tp#843), enforced by `LoginDeadline`:
# sync Playwright calls take no timeout, so one page that never settles would
# hang the login — and the interaction lease and gate it holds — without limit.
# The longest legitimate single wait is the broker request (BROKER_TIMEOUT_S,
# 285 s: the broker's own run deadline is 255 s, and a fresh CSCS login took
# 188 s); the free check before it and the injection + verify + token
# follow-up after it need the rest. Order (tests pin it): broker run deadline
# < BROKER_TIMEOUT_S < this < agent-login's runner (this + 90 s,
# agent_login_jobs.browser_timeout) and consumers' subprocess timeouts
# (cscs-api.py). Never applied to a guided login.
LOGIN_TIMEOUT_ENV = "CLAUDE_BROWSER_LOGIN_TIMEOUT_S"
LOGIN_TIMEOUT_DEFAULT_S = 480.0
LOGIN_TIMEOUT_S = _env_seconds(
    os.environ.get(LOGIN_TIMEOUT_ENV), LOGIN_TIMEOUT_DEFAULT_S
)
# `logged-in SITE`: two attaches and one background page at most.
LOGGED_IN_TIMEOUT_S = 120.0
# One background page (`_background_page_run`): raw create 30
# (OWNED_CREATE_BUDGET_S) + attach (CONNECT_TIMEOUT_S) + goto 15 + load 10 +
# its check ≈ 10 + raw close 5.
BG_PAGE_STEP_S = CONNECT_TIMEOUT_S + 85.0
# What a fired deadline (and a login's final cleanup) may spend closing the
# tabs the command owns, all of them together.
DEADLINE_CLEANUP_S = 15.0
# How often the deadline's watcher thread looks at the clock.
DEADLINE_POLL_S = 0.25
# Test-only override: the tests point every coordination file (registry, lease,
# lifecycle) at a temp dir so they never touch the live browser's state.
CACHE_DIR = (
    Path(os.environ["CLAUDE_BROWSER_CACHE_DIR"])
    if os.environ.get("CLAUDE_BROWSER_CACHE_DIR")
    else Path.home()
    / ".cache"
    / ("claude-browser" + (f"-{INSTANCE}" if INSTANCE else ""))
)
PROFILE_DIR = CACHE_DIR / "profile"
# Test-only: set by tests/conftest.py; `_launch_browser` refuses while it is 1.
TEST_NO_LAUNCH_ENV = "CLAUDE_BROWSER_TEST_NO_LAUNCH"
PID_FILE = CACHE_DIR / "browser.pid"
# Single source of truth for "what is the shared browser doing right now" — see
# the lifecycle section below. NO file means cleanly down.
LIFECYCLE_FILE = CACHE_DIR / ".browser-lifecycle.json"
# Serialises the zero-tab recovery in `_ensure_page_target` across consumers.
TAB_BOOTSTRAP_LOCK = CACHE_DIR / "tab-bootstrap.lock"
PORTAL_PROFILE_URL = "https://portal.cscs.ch/profile/"
PORTAL_API_ME = "https://portal.cscs.ch/api/users/me/"
CSCS_TOKEN_CACHE = Path.home() / ".cache" / "cscs-api" / "portal_token"
HEX40 = re.compile(r"\b[0-9a-f]{40}\b")

# Credential sources for `cscs-login`, tried in this order:
#   1. macOS login keychain — three generic-password items below. Read via the
#      Apple-signed `security` binary from an already-unlocked keychain, so NO
#      Touch ID / fingerprint is needed. Populate once with `cscs-store-creds`.
#   2. Fallback: the single 1Password item (username + password + live TOTP) via
#      the `op` CLI — Touch-ID-gated, vault never loaded into the browser.
# Override the 1Password reference/account with these env vars; defaults match
# Albert's setup.
CSCS_OP_ITEM = os.environ.get("CSCS_OP_ITEM", "CSCS")
CSCS_OP_ACCOUNT = os.environ.get("CSCS_OP_ACCOUNT", "my.1password.com")

# Keychain item "service" names (account = the current login user). The TOTP
# item stores the *seed* (a base32 secret or a full otpauth:// URI), from which
# we generate live 6-digit codes locally with pyotp — no 1Password round-trip.
KEYCHAIN_SVC_USER = os.environ.get("CSCS_KEYCHAIN_USER", "cscs-api: username")
KEYCHAIN_SVC_PASS = os.environ.get("CSCS_KEYCHAIN_PASS", "cscs-api: password")
KEYCHAIN_SVC_TOTP = os.environ.get("CSCS_KEYCHAIN_TOTP", "cscs-api: totp-seed")

# --- claude.ai (Anthropic Team admin) site ---------------------------------
# claude.ai uses passwordless EMAIL-CODE login, which can't be scripted from a
# stored secret the way CSCS Keycloak can — so this site does ASSISTED login: we
# open the page and you type the emailed code in the shared window; the session
# then persists in the profile. No token is extracted (anthropic-api.py drives
# the browser directly over CDP). Optional pre-fill of the email field if set.
CLAUDE_HOME_URL = "https://claude.ai/"
CLAUDE_LOGIN_URL = "https://claude.ai/login"
CLAUDE_BILLING_URL = "https://claude.ai/admin-settings/billing"
ANTHROPIC_LOGIN_EMAIL = os.environ.get("ANTHROPIC_LOGIN_EMAIL")  # optional convenience

# --- chatgpt.com (ChatGPT Business admin) site ------------------------------
# ChatGPT Business logs in via Google SSO + 2FA, which cannot be replayed from
# stored credentials — so this site does ASSISTED login: we open the admin page
# and you complete the SSO once in the shared window; the session then persists
# in the profile. No token is extracted (openai-team.py drives the browser
# directly over CDP). Logged-in sentinel = the 'Invite member' button on
# /admin/members (same signal openai-team.py relies on).
CHATGPT_ADMIN_URL = "https://chatgpt.com/admin/members"
# The Claude Console (platform.claude.com): its own login (e-mail code or Google SSO),
# separate from claude.ai's. The billing page is the stable post-login surface.
CONSOLE_ORIGIN = "https://platform.claude.com"
CONSOLE_LOGIN_URL = CONSOLE_ORIGIN + "/login"
CONSOLE_BILLING_URL = CONSOLE_ORIGIN + "/settings/billing"

# Slack (assisted login; extracts the session xoxc token + `d` cookie so admin
# calls like users.admin.setInactive work on the Pro plan — where the xoxp bot
# token is scope-blocked — exactly as the Manage-members admin UI does). No
# token is cached (xoxc rotates); `slack-session` prints it fresh on demand.
SLACK_APP_URL = "https://app.slack.com/client"
# Land the assisted login straight on the SDSC workspace's sign-in (skips the
# generic workspace picker). Override with $SLACK_WORKSPACE_URL if it ever moves.
SLACK_WORKSPACE_URL = os.environ.get(
    "SLACK_WORKSPACE_URL", "https://swiss-data-science.slack.com/"
)
# Pre-fill the sign-in email when set (best-effort; you still complete the
# code/SSO step). Albert's is albert.glensk@epfl.ch — export it to persist.
SLACK_LOGIN_EMAIL = os.environ.get("SLACK_LOGIN_EMAIL", "")
SLACK_SIGNIN_MARKERS = (
    "workspace-signin",
    "/signin",
    "/sign-in",
    "slack.com/get-started",
)

# --- Notion (app.notion.com) site --------------------------------------------
# Notion logs in by e-mail code or SSO, which cannot be replayed from a stored
# secret — so this site does ASSISTED login: you sign in once in the shared
# window; the session then persists in the profile. No token is extracted.
# notion.so redirects to app.notion.com, and so does its /login page — the host
# alone proves nothing. Logged-in sentinel = the workspace sidebar (or its
# workspace switcher), which neither /login nor the www.notion.com marketing
# page renders.
NOTION_APP_ORIGIN = "https://app.notion.com"
NOTION_APP_HOST = "app.notion.com"
NOTION_LOGIN_URL = NOTION_APP_ORIGIN + "/login"
NOTION_SIDEBAR_SELECTOR = ".notion-sidebar, .notion-sidebar-switcher"

# --- Biopol WiFi (Ruckus Cloudpath MDU portal) site -------------------------
# The SDSC Biopole WiFi units are managed through a Ruckus Cloudpath MDU
# property-management portal — a plain Vue SPA at cloudpath.edificom.cloud whose
# login is an ordinary email+password form (no SSO, no TOTP). We fill the form
# from the env vars BIOPOLWIFI_EMAIL / BIOPOLWIFI_PASSWORD — the same names
# sdsc/biopol-wifi/biopol-wifi.py (the pure-`requests` CLI for the SAME portal's
# REST API) reads — injected from the vault item `biopol-wifi` by
# `env-profile-run.py biopol-wifi -- browser.py login biopolwifi`. Nothing is read
# from the macOS keychain. No token is extracted here; this Site only keeps the
# GUI logged in for manual portal work. Logged-in sentinel =
# the property name "SDSC - Biopole" / a "Properties" breadcrumb (the login form
# page has neither; it shows input[placeholder="Email Address"]).
BIOPOLWIFI_PORTAL_URL = (
    "https://cloudpath.edificom.cloud/management-portal/"
    "MduPortalAccess-ba2441af-c90a-47bd-9f00-847a817da979"
    "?redirect=%2FMduPortalAccess-ba2441af-c90a-47bd-9f00-847a817da979%2Fproperties"
)
BIOPOLWIFI_ENV_EMAIL = "BIOPOLWIFI_EMAIL"
BIOPOLWIFI_ENV_PASSWORD = "BIOPOLWIFI_PASSWORD"  # noqa: S105 - env var NAME
BIOPOLWIFI_ENV_PROFILE = "biopol-wifi"  # mydotfiles env_profiles.json

# Per-site log of REAL (cold) logins — one JSON object per line. Appended only
# when `login <site>` actually had to sign in (never on a warm/already-logged-in
# run), so `login-log <site>` shows how often you truly re-authenticated.
LOGIN_LOG_DIR = CACHE_DIR / "login-log"
# Per broker site with `max_session_days`: when this client last injected a
# PROVEN fresh broker login, and its last renewal attempt (`<site>.json`).
SESSION_AGE_DIR = CACHE_DIR / "session-age"
# At most one renewal attempt per this long (the daily check runs every 24 h).
SESSION_RENEW_RETRY_S = 20 * 3600.0
# A recorded time a little in the future (rounding, a clock step) still counts.
CLOCK_SLACK_S = 60.0


# `eval`'s default hard deadline (seconds), attach included — see cmd_eval.
EVAL_TIMEOUT_S = 60.0
# `close`: default lease wait and overall deadline (seconds) — see cmd_close.
CLOSE_WAIT_S = 30.0
CLOSE_DEADLINE_S = 20.0


def _positive_seconds(raw: str) -> float:
    """argparse type: a finite number of seconds > 0."""
    try:
        value = float(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {raw!r}") from None
    if not 0 < value < float("inf"):
        raise argparse.ArgumentTypeError(f"must be > 0 seconds: {raw!r}")
    return value


def _add_open_eval_parsers(sub: Any) -> None:
    """The `open` and `eval` subparsers (kept out of `parse_args` for size)."""
    po = sub.add_parser(
        "open",
        help="Open URL in a NEW background tab; prints target=<id>.",
        description=(
            "Open URL in a NEW background tab (raw CDP Target.createTarget, no "
            "Playwright attach) and print `target=<id>` on its own line after "
            "the ✓ line. That id is the caller's tab: pass it to `eval -T` and "
            "`close -i`. Never navigates a tab it did not create — not even a "
            "blank one, which may be another client's fresh `open -N` tab "
            "(tp#863). The URL, fragment included, is passed to Chrome "
            "untouched. Exit 1 — the tab closed, no `target=` line — when "
            "the new tab did not leave its initial blank page within -w "
            "seconds (tp#1900). A redirect to another origin still "
            "succeeds, with one `⚠ open: redirected to <origin>` line on "
            "stderr; a Chrome error page (DNS, refused …) still succeeds."
        ),
    )
    po.add_argument("url", help="URL to open.")
    po.add_argument(
        "-w",
        "--wait",
        type=_positive_seconds,
        default=None,
        metavar="SECONDS",
        help=f"total deadline for the new tab to navigate, Page.navigate "
        f"included (default {OPEN_LOAD_BUDGET_S:g}, at most "
        f"{OPEN_WAIT_MAX_S:g}: larger values are clamped). On expiry the tab "
        "is closed: a ❌ line naming only the origin, exit 1. Not used with "
        "-r when an existing tab is reused.",
    )
    pog = po.add_mutually_exclusive_group()
    pog.add_argument(
        "-r",
        "--reuse",
        action="store_true",
        help=(
            "Navigate an existing tab already on this URL (compared without "
            "query/fragment) instead of opening a new tab; picks the oldest "
            "match, opens a new tab when there is none. For manual use only — "
            "tools open their own tab (tp#786/tp#845). Mutually exclusive "
            "with -N."
        ),
    )
    po.add_argument(
        "-k",
        "--keep",
        action="store_true",
        help="pin the new tab so `reap-idle` never closes it (tp#1109); a pin "
        "that cannot be recorded is exit 1 (the tab stays open).",
    )
    pog.add_argument(
        "-N",
        "--new",
        action="store_true",
        help=(
            "Always create a NEW background tab — the default; kept as an "
            "explicit flag for callers that pass it. Mutually exclusive with -r."
        ),
    )
    pe = sub.add_parser("eval", help="Eval a JS expression in a tab; print JSON.")
    pe.add_argument("js", help="JavaScript expression to evaluate.")
    peg = pe.add_mutually_exclusive_group()
    peg.add_argument(
        "-u",
        "--url",
        default=None,
        help="Substring to pick the target tab (default: the most recent content "
        "tab). Evaluates only — never navigates it. Exits 1 when no tab "
        "matches — never evaluates in another tab. Several matches: the tab "
        "`open` created last, with a ⚠ line on stderr naming its target id — "
        "prefer -T with the id `open` printed.",
    )
    peg.add_argument(
        "-T",
        "--target",
        default=None,
        metavar="TID",
        help="Evaluate in exactly the tab with this CDP target id (the id "
        "`open -N` printed), over raw CDP on that tab's own websocket — no "
        "Playwright attach, so another tab cannot slow it down. Exits 1 when "
        "the target is gone. Trade-off: the result is returned by value, so "
        "only JSON-serialisable values survive (undefined prints null), not "
        "Playwright's richer serialisation. Mutually exclusive with --url.",
    )
    pe.add_argument(
        "-t",
        "--timeout",
        type=_positive_seconds,
        default=EVAL_TIMEOUT_S,
        metavar="SECONDS",
        help=f"hard deadline for the whole eval, attach included (default "
        f"{EVAL_TIMEOUT_S:g}). On expiry: a ❌ line and exit 1. JS already "
        "running in the page is NOT stopped.",
    )
    pef = sub.add_parser(
        "eval-fresh",
        help="Open URL in a fresh background tab of its own, wait until it has "
        "loaded (readyState complete, ≤15 s), evaluate JS, print the JSON "
        "result, close the tab again. Exit 0 ok, 1 not ready / JS error, 2 a "
        "non-http(s) URL, 75 busy (a guided login owns the browser), 124/125 "
        "its deadline fired (tab closed / not confirmed).",
    )
    pef.add_argument("url", help="http(s) URL to load in the fresh tab.")
    pef.add_argument("js", help="JavaScript expression to evaluate there.")
    pef.add_argument(
        "-t",
        "--timeout",
        type=_positive_seconds,
        default=EVAL_TIMEOUT_S,
        metavar="SECONDS",
        help=f"one deadline for the whole command (default {EVAL_TIMEOUT_S:g}); "
        "on expiry the tab is closed and the exit is 124 (125: close not "
        "confirmed).",
    )


def _add_journal_parser(sub: Any) -> None:
    """The `journal` subcommand: tail/filter the append-only journal."""
    pjn = sub.add_parser(
        "journal",
        help="Show the append-only journal (origins only): who launched, switched "
        "or stopped the browser, logins, window raises, client (un)registrations.",
    )
    pjn.add_argument(
        "-n",
        "--lines",
        type=int,
        default=50,
        help="show the last N entries (default 50; 0 = all, incl. rotated files)",
    )
    pjn.add_argument(
        "-e",
        "--event",
        default=None,
        help="only this event: up, switch, down, login, login_step, owned_target, "
        "watchdog, bring_to_front, register, unregister, register_refused, "
        "revert_headed, headed_lease, guided_login, maintenance, client_pause, "
        "client_resume, watchdog_recover",
    )
    pjn.add_argument(
        "-j", "--json", action="store_true", help="print the raw JSON lines"
    )


def _add_force_maintenance(parser: argparse.ArgumentParser) -> None:
    """`-F/--force-maintenance` for `down` and `switch`."""
    parser.add_argument(
        "-F",
        "--force-maintenance",
        action="store_true",
        help="act even while a guided login (agent-login.py -g) owns the browser "
        "— it loses its browser (otherwise exit 75, busy).",
    )


def _add_down_parser(sub: Any) -> None:
    """The `down` subcommand."""
    pdn = sub.add_parser("down", help="Quit the shared browser.")
    pdn.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Stop even while registered CDP clients (e.g. the Playwright MCP "
        "server) are attached — they lose their connection.",
    )
    _add_force_maintenance(pdn)


def _add_guided_parsers(sub: Any) -> None:
    """`assisted-login` (the human entry) and the internal `maintenance-watchdog`."""
    pal = sub.add_parser(
        "assisted-login",
        help="Human-only guided login for SITE: confirm by typing the site name "
        "on your terminal, then log in through a remote view of a headless tab "
        "(B); as fallback in the shown window (A). No terminal (an agent) → exit 2.",
    )
    pal.add_argument("site", help="Site to log into (e.g. slack, notion, anibis).")
    pal.add_argument(
        "-u",
        "--url",
        default=None,
        help="where the login starts (default: the site's known login URL)",
    )
    pal.add_argument(
        "-a",
        "--fallback-window",
        action="store_true",
        help="skip the remote view: log in in the shown shared window (path A)",
    )
    pal.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="start even with UNREGISTERED CDP clients attached (they are not "
        "paused and keep running)",
    )
    pmw = sub.add_parser(
        "maintenance-watchdog",
        help="(internal) recovery watchdog a guided login starts for itself",
    )
    pmw.add_argument(
        "-n", "--nonce", required=True, help="the guided login's owner nonce (prefix)"
    )


def _add_import_safari_parser(sub: Any) -> None:
    """`import-safari SITE [-a] [-n] [-P] [-R PATH]` (its own helper: parse_args' size)."""
    pis = sub.add_parser(
        "import-safari",
        help="Copy SITE's session cookies from Safari into the shared browser "
        "(sites in broker/safari_cookies.SAFARI_SITES that the broker lists; "
        "bot-check cookies never travel; values are never printed).",
    )
    pis.add_argument(
        "site",
        help=f"Site to import ({', '.join([*_safari.SAFARI_SITES, *_safari.SAFARI_BUILTIN])}).",
    )
    pis.add_argument(
        "-a",
        "--agent-login",
        action="store_true",
        help="an agent just logged Safari in (agent-login.py -L): record the "
        "login event as safari-agent (default: safari-import, a copy)",
    )
    pis.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="only list the cookies that would be copied (names, never values)",
    )
    pis.add_argument(
        "-P",
        "--prove-only",
        action="store_true",
        help="prove Safari's session in a throwaway context; the shared browser "
        f"is not touched ({', '.join(_safari.SAFARI_BUILTIN)} only; exit 0 = "
        "match, 2 = logged_out / wrong_account / indeterminate)",
    )
    pis.add_argument(
        "-R",
        "--result-file",
        metavar="PATH",
        default=None,
        help="write where the import stopped (phase, code) as JSON to PATH "
        "(agent-login.py -t reads it)",
    )


def _add_reap_parser(sub: Any) -> None:
    """`reap-owned`: close the tabs crashed browser.py processes left (tp#845)."""
    pro = sub.add_parser(
        "reap-owned",
        help="Close the tabs that browser.py processes which died (crash, kill) "
        "left open — only those of PROVEN-dead owners in the owned-tab ledger "
        "(<cache>/owned), descendants (popups) first — and orphan marker tabs "
        "(about:blank#owned-…) no ledger names: a v2 marker whose owner pid is "
        "dead, a legacy marker seen ≥ 10 min. Live or unknown owners and "
        "`open -N` tabs are never touched. Exit 0 nothing left open (also: "
        "another reaper is running), 1 a tab could not be closed or a ledger "
        "is unreadable, 75 busy.",
    )
    pro.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="only print what would be closed (`would close:` per tab); close "
        "nothing, change no ledger.",
    )
    prp = sub.add_parser(
        "reap",
        help="Run every reaper on a running instance (never starts one), in "
        "order, each with its own budget: dead owners' tabs + orphan markers "
        "(as `reap-owned`) → extra blank tabs (about:blank / New Tab beyond "
        "one, idle ≥ 30 min) → idle http(s) tabs (as `reap-idle`) → Playwright "
        "MCP servers on this CDP port whose parent died (ppid 1). Overall "
        f"deadline {REAP_TOTAL_S:g}s. Exit 1 a step failed, 75 a step was "
        "skipped (busy, guided login, deadline), else 0.",
    )
    prp.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="pure read: print `would close:` / `would kill:` lines; take no "
        "lock or lease, write nothing, close and kill nothing.",
    )
    prp.add_argument(
        "-A",
        "--all-instances",
        action="store_true",
        help="run once per known instance whose CDP port answers (never starts one).",
    )
    prp.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="print only closes, kills and ❌ failures.",
    )
    prp.add_argument(
        "-I",
        "--idle-hours",
        type=_positive_seconds,
        default=None,
        metavar="HOURS",
        help="idle threshold of the idle-tab step (passed to `reap-idle -I`).",
    )
    prp.add_argument(
        "-o",
        "--orphans-only",
        action="store_true",
        help="only the dead owners' tabs and orphan markers (the cheap pass "
        "`up` runs): no blank trim, no idle tabs, no MCP kills.",
    )
    _add_tab_parsers(sub)  # the other reaper, its pins and the tab list


def _add_tab_parsers(sub: Any) -> None:
    """`tabs`, `keep` and `reap-idle` (tp#1109)."""
    pt = sub.add_parser(
        "tabs",
        help="List every page tab of every running instance: who opened it "
        "(agent session + cwd, `unknown` for tabs not opened by browser.py, "
        "e.g. Playwright MCP), age, load age, idle time, keep/attached/owned "
        "flags; origins only. Records first-seen/URL-change observations; "
        "closes nothing.",
    )
    pt.add_argument(
        "-1",
        "--this-instance",
        action="store_true",
        help="only this instance (default: every known instance whose CDP port "
        "answers; an instance env, --cdp-port or cache dir also pins it).",
    )
    pt.add_argument("-j", "--json", action="store_true", help="print JSON.")
    pt.add_argument(
        "-f",
        "--full-urls",
        action="store_true",
        help="raw URLs instead of origins (human use only — they can carry tokens).",
    )
    pt.add_argument(
        "-n",
        "--no-probe",
        action="store_true",
        help="skip the per-tab `performance.timeOrigin` probe (LOADED column).",
    )
    pk = sub.add_parser(
        "keep",
        help="Pin tabs (by target id) or whole origins so `reap-idle` never "
        "closes them; no argument lists the pins. Exit 0 ok, 1 state not "
        "written, 2 bad target/origin.",
    )
    pk.add_argument(
        "tids",
        nargs="*",
        metavar="TID",
        help="a full CDP target id (from `open -N` / `tabs -j`) or a unique "
        "prefix of at least 8 characters.",
    )
    pk.add_argument(
        "-o",
        "--origin",
        dest="origins",
        action="append",
        metavar="ORIGIN",
        help="pin every tab of this http(s) origin (scheme://host[:port]); repeatable.",
    )
    pk.add_argument(
        "-r",
        "--release",
        action="store_true",
        help="remove the given pins instead of adding them.",
    )
    pk.add_argument("-l", "--list", action="store_true", help="list the pins.")
    pr = sub.add_parser(
        "reap-idle",
        help="Close unpinned http(s) page tabs idle longer than the threshold "
        "(idle = since browser.py opened/used it, its URL or title changed or "
        "it was first seen). Exclusive mode (no CDP client attached): the "
        "threshold, attached tabs kept. Shared mode (clients attached): "
        f"${TAB_IDLE_SHARED_ENV} or {TAB_IDLE_SHARED_DEFAULT_H:g} h (at least "
        "the threshold), attached tabs closed too, a tab whose live `open` "
        f"caller still runs kept up to {TAB_LIVE_OPENER_MAX_H:g} h. Never a "
        "pinned or owned-ledger tab, never the last page. Exit 0 ok, 1 a "
        "failure, 75 busy (guided login, lsof missing or failed, gate held "
        "exclusively; tabs are still observed).",
    )
    pr.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="print `would close:` lines and the mode a real run would use now "
        "(a non-blocking gate probe, released at once); keep no lock, write "
        "nothing, close nothing.",
    )
    pr.add_argument(
        "-I",
        "--idle-hours",
        type=_positive_seconds,
        default=None,
        metavar="HOURS",
        help=f"idle threshold in hours (default ${TAB_IDLE_ENV} or "
        f"{TAB_IDLE_DEFAULT_H:g}; at least {TAB_IDLE_FLOOR_H:g}).",
    )
    pr.add_argument(
        "-m",
        "--max",
        type=int,
        default=REAP_IDLE_MAX_DEFAULT,
        metavar="N",
        help=f"close at most N tabs per instance and run (default {REAP_IDLE_MAX_DEFAULT}).",
    )
    pr.add_argument(
        "-A",
        "--all-instances",
        action="store_true",
        help="run once per known instance whose CDP port answers (never starts one).",
    )
    pr.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="print only closes, failures and the summary when something happened.",
    )
    _add_sweep_access_parser(sub)


def _add_sweep_access_parser(sub: Any) -> None:
    """`sweep-access` (tp#1468): the periodic Access team-cookie sweep."""
    ps = sub.add_parser(
        "sweep-access",
        help="Delete every Cloudflare Access TEAM-domain cookie (any host under "
        "cloudflareaccess.com) from a RUNNING shared browser's jar over raw "
        "CDP (never starts one, never attaches Playwright); records the pass "
        "in <cache>/access-sweep.json (labels only, never a value) for "
        "`doctor`. Run every 60 s by the com.albert.browser-access-sweep "
        "LaunchAgent. Exit 0 ok/down, 1 a failure, 75 busy (a guided login "
        "owns the browser, or it is being switched). "
        "Examples: `browser.py sweep-access`, `browser.py sweep-access -A -q`, "
        "`browser.py sweep-access -n`.",
    )
    ps.add_argument(
        "-A",
        "--all-instances",
        action="store_true",
        help="every known instance whose CDP port answers, concurrently "
        "(never starts one; an instance env, port or cache dir pins ONE).",
    )
    ps.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="print only drops and failures.",
    )
    ps.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="only list the team cookies (domain + name): delete nothing, "
        "journal nothing, write no state file.",
    )
    ps.add_argument(
        "-S",
        "--scheduled",
        action="store_true",
        help="scheduled run (the LaunchAgent): busy (75) exits 0.",
    )


def _add_login_parsers(sub: Any) -> None:
    """`login SITE [-e EMAIL]` and `logged-in SITE`."""
    pl = sub.add_parser(
        "login", help="Ensure SITE is logged in (automated or assisted)."
    )
    pl.add_argument(
        "site",
        help="Site to log into (e.g. cscs, anthropic/claude, openai/chatgpt, "
        "slack, notion, m365/teams, biopolwifi, switch).",
    )
    pl.add_argument(
        "-e",
        "--expect-account",
        metavar="EMAIL",
        default=None,
        help="anthropic only (else exit 2): the guided, assisted login of THIS "
        "claude.ai account — needs the headed lease of a guided login (else "
        "exit 4); waits up to 15 min until /api/account says EMAIL (exit 0), "
        "exit 2 when another account logged in.",
    )
    pl.add_argument(
        "-R",
        "--result-file",
        metavar="PATH",
        default=None,
        help="write where the login stopped (phase, code, redacted detail, "
        "screenshot, limiter state) as JSON to PATH (agent-login.py reads it)",
    )
    pl.add_argument(
        "-s",
        "--scheduled",
        action="store_true",
        help="scheduled run (agent-login.py -c): no broker login unless the site "
        "is promoted and not quarantined; the broker never retries a failure",
    )
    pl.add_argument(
        "-x",
        "--try-sentinel",
        metavar="CSS",
        default=None,
        help="broker item WITHOUT agent_logged_in_selector: ONE login that "
        "verifies CSS as its sentinel (absent before, present after); never "
        "with -s — it is a real login attempt",
    )
    pl.add_argument(
        "-F",
        "--refresh-only",
        action="store_true",
        help="broker item with a session refresher (e.g. NPM): when the site is "
        "logged in and its token has < 12 h left, have the broker re-export it "
        "renewed; NEVER logs in or submits a password (works for pending and "
        "quarantined sites). Exit 0 = still logged in, 2 = not logged in",
    )
    pl.add_argument(
        "-G",
        "--diag",
        action="store_true",
        help="broker sites: value-free cookie diagnostics — the broker lists "
        "every cookie on, under or above the item's scope hosts (name, domain, "
        "path, flags; kept or why dropped; never a value), how it got the "
        "session (via) and the open pages' storage key names; the client adds "
        "what it injected per host and what the browser did not keep. Printed "
        "and written to the -R result file (bundle_diag, inject_diag)",
    )
    pl.add_argument(
        "-M",
        "--mail-code",
        action="store_true",
        help="notion only (else exit 2): the unattended e-mail-code login in a "
        "background tab of the headless shared browser — e-mail, 'Continue', the "
        "code from the mailbox (himalaya), 'Continue with login code'. Only from "
        "a definite logged-out; one code mail per 15 min; stops with exit 4 on a "
        "CAPTCHA; a failure after the code submit quarantines notion. Never with -s",
    )
    pli = sub.add_parser(
        "logged-in", help="Exit 0 if SITE is logged in, 2 if not (no login)."
    )
    pli.add_argument("site", help="Site to check.")
    pli.add_argument(
        "-R",
        "--result-file",
        metavar="PATH",
        default=None,
        help="write the check's phase record as JSON to PATH",
    )
    pli.add_argument(
        "-x",
        "--try-sentinel",
        metavar="CSS",
        default=None,
        help="is CSS an authenticated sentinel? present on the check page here "
        "AND absent in a fresh logged-out broker profile (free, no login)",
    )


def _add_close_parser(sub: Any) -> argparse.ArgumentParser:
    """The `close` subparser; returned so `parse_args` can reject bad mixes."""
    pcl: argparse.ArgumentParser = sub.add_parser(
        "close",
        help="Close tabs you own: by CDP target id (-i, the ids `open -N` "
        "printed), or — manual cleanup only — by exact URL. Takes the "
        "interaction lease (not for ids the caller itself opened), re-checks "
        "each tab right before closing it, and "
        "never closes the last tab (opens a blank keep-alive first). Exit 0 "
        "when every requested tab is closed or already gone (also: no match, "
        "browser down); 1 on a refused URL, lease timeout, unreadable tab list, "
        "deadline hit, failed close or failed keep-alive.",
    )
    pcl.add_argument(
        "urls",
        nargs="*",
        metavar="URL",
        help="close every tab whose URL equals one of these, compared without "
        "query, fragment and trailing slash. http(s) URLs only. For cleaning up "
        "leftover tabs by hand; tools close by -i.",
    )
    pcl.add_argument(
        "-i",
        "--id",
        nargs="+",
        dest="ids",
        default=None,
        metavar="TID",
        help="close the tabs with these CDP target ids (from `open -N`). A "
        "missing id counts as already gone.",
    )
    pcl.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="only print `would close:` per matching tab; close nothing.",
    )
    pcl.add_argument(
        "-w",
        "--wait",
        type=_positive_seconds,
        default=CLOSE_WAIT_S,
        metavar="SECONDS",
        help=f"how long to wait for the interaction lease (default "
        f"{CLOSE_WAIT_S:g}, capped by what is left of -d). On timeout: exit 1, "
        "nothing closed.",
    )
    pcl.add_argument(
        "-d",
        "--deadline",
        type=_positive_seconds,
        default=CLOSE_DEADLINE_S,
        metavar="SECONDS",
        help=f"one overall deadline for the whole command (default "
        f"{CLOSE_DEADLINE_S:g}): the lease wait, every re-list and every close "
        "get only what is left. Tabs not reached in time: ❌, exit 1.",
    )
    return pcl


def _add_status_parser(sub: Any) -> None:
    """`status` and its flags (`-f`, `-p`, `-a`)."""
    pst = sub.add_parser(
        "status",
        help="Show CDP health, version, open tabs (origins only), and the lifecycle "
        "record.",
    )
    pst.add_argument(
        "-f",
        "--full-urls",
        action="store_true",
        help="print each tab's full URL — path, query and fragment. UNSAFE from an "
        "agent session: in-flight auth tabs carry codes/tokens and status output "
        "lands in logs and LLM transcripts. Default: origin only.",
    )
    pst.add_argument(
        "-p",
        "--probe",
        action="store_true",
        help="also probe every tab over raw CDP (read-only Runtime.evaluate('1'), "
        f"{PROBE_BUDGET_S:g}s budget) and mark the ones that answer nothing: "
        "'⚠ unresponsive' (such a tab blocks every Playwright attach — see "
        "close-hung) or '? indeterminate'. Exit 1 when the tab list is unreadable.",
    )
    pst.add_argument(
        "-a",
        "--availability",
        action="store_true",
        help='print ONE JSON object {"state": "up|down|unresponsive", "mode": '
        '"headless|headed|null"} and exit 0 up / 1 down / 76 unresponsive (CDP '
        f"listens but did not answer within {CDP_LIVENESS_BUDGET_S:g}s). No tab "
        "listing, no client registration, no lifecycle action. For scripts.",
    )


def parse_args() -> argparse.Namespace:
    """Parse args before any heavy import so ``-h`` is instant."""
    p = argparse.ArgumentParser(
        prog="browser.py",
        description=(
            "Launch and drive a single shared, logged-in Chromium that both "
            "Playwright MCP and this script attach to over CDP."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  ./browser.py up                 # start it, then log into sites once\n"
            "  ./browser.py switch headless    # revert a headed browser (stop + relaunch)\n"
            "  ./browser.py status             # CDP health + tabs (origins only) + lifecycle\n"
            "  ./browser.py clients            # who is attached over CDP\n"
            "  ./browser.py journal -n 20 -e up  # who launched the browser, lately\n"
            "  ./browser.py doctor             # full health check (disposable tab)\n"
            "  ./browser.py open https://portal.cscs.ch/profile/\n"
            "  ./browser.py eval -t 20 'document.title'\n"
            "  ./browser.py open -N https://example.org/   # own tab → target=<id>\n"
            "  ./browser.py eval -T <id> 'location.host'   # eval in exactly that tab\n"
            "  ./browser.py eval-fresh -t 30 https://claude.ai/ 'location.host'  # own tab\n"
            "  ./browser.py reap-owned -n      # tabs crashed browser.py runs left (dry run)\n"
            "  ./browser.py close -i <id>      # close the tab you opened\n"
            "  ./browser.py tabs               # every tab: opener session, age, idle\n"
            "  ./browser.py keep <id>          # pin a tab the idle reaper must keep\n"
            "  ./browser.py keep -o https://app.example.com  # pin a whole origin\n"
            "  ./browser.py reap-idle -A -n    # idle tabs it would close (dry run)\n"
            "  ./browser.py close -n https://app.example.com/login  # dry run, by URL\n"
            "  ./browser.py status -p          # + mark tabs that answer no CDP\n"
            "  ./browser.py close-hung         # close such tabs (asks first)\n"
            "  ./browser.py token              # cache the CSCS portal token\n"
            "  ./browser.py cscs-store-creds   # one-time: cache CSCS creds in keychain\n"
            "  ./browser.py cscs-login         # auto-login to CSCS (keychain, no Touch ID)\n"
            "  env-profile-run.py biopol-wifi -- ./browser.py login biopolwifi"
            "  # Cloudpath WiFi portal\n"
            "  ./browser.py broker-sites       # sites the login broker may log into\n"
            "  ./browser.py login ricardo      # broker site: session bundle, no password\n"
            "  ./browser.py logout ricardo     # drop that session again\n"
            "  ./browser.py login gitlab-sdsc  # a group alias: its default account\n"
            "  CLAUDE_BROWSER_INSTANCE=admin ./browser.py up  # the admin browser "
            "(CDP 9224;\n"
            "                                  # login/logged-in of an admin item "
            "run there)\n"
            "  ./browser.py import-safari -n anibis  # Safari cookies (names only)\n"
            "  ./browser.py import-safari anibis     # reuse your Safari session\n"
            "  ./browser.py down               # quit the shared browser\n"
        ),
    )
    p.add_argument(
        "--cdp-port",
        type=int,
        default=None,
        help=f"CDP remote-debugging port (default {DEFAULT_CDP_PORT}; "
        "env CLAUDE_BROWSER_CDP_PORT). Given explicitly, it pins the run to "
        "that browser (a broker item of another instance is refused).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    pup = sub.add_parser(
        "up",
        help="Launch the shared browser, always HEADLESS (idempotent); a headed "
        "browser without a live guided-login lease is switched back to headless.",
    )
    pup.add_argument(
        "-H",
        "--headless",
        action="store_true",
        help="No-op, kept for compatibility: `up` is always headless. "
        "($CLAUDE_BROWSER_HEADLESS is ignored too.)",
    )
    _add_status_parser(sub)
    pch = sub.add_parser(
        "close-hung",
        help="Close tabs whose renderer answers no CDP command (they block every "
        "Playwright attach). Closes only tabs that failed three consecutive CDP "
        "probes; a responsive tab is never a candidate. Asks first.",
    )
    pch.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="close without asking (default: list the candidates and ask; no TTY "
        "without -y closes nothing and exits 1).",
    )
    pcl = _add_close_parser(sub)
    psw = sub.add_parser(
        "switch",
        help="Transactional mode switch: stop the browser and relaunch it in MODE "
        "on the SAME profile (every login persists). `headed` only for the holder "
        "of the live guided-login lease (agent-login.py -g SITE); else exit 2.",
    )
    psw.add_argument(
        "mode",
        choices=("headed", "headless"),
        help="Target mode to switch the shared browser to.",
    )
    psw.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Switch even with unknown (unregistered) or unverifiable CDP "
        "clients attached — they lose their connection.",
    )
    _add_force_maintenance(psw)
    sub.add_parser(
        "clients",
        help="Show the registered CDP clients plus any unregistered ones (a "
        "switch refuses while those are attached).",
    )
    _add_journal_parser(sub)
    sub.add_parser(
        "doctor",
        help="Full health check of the shared browser: lifecycle record, "
        "coordination, and a drivability probe on a disposable page — never "
        "touches real tabs.",
    )
    prb = sub.add_parser(
        "cookie-rollback",
        help="Restore a pre-migration profile backup (tp#2537: the backup an "
        "attended launch on a newer Chrome major takes before it migrates the "
        "cookies) and check the restored cookie rows equal the recorded ones. "
        "The browser must be down; replaced files are kept, nothing is "
        "deleted. Examples: `browser.py cookie-rollback -l`, `browser.py "
        "cookie-rollback -b <backup dir>`.",
    )
    prb.add_argument(
        "-b",
        "--backup",
        help="Backup folder to restore (default: this instance's newest, "
        "<cache>/profile-backups/).",
    )
    prb.add_argument(
        "-l",
        "--list",
        action="store_true",
        help="List this instance's backups with their recorded row counts; "
        "change nothing.",
    )
    pre = sub.add_parser(
        "register-exec",
        help="Run CMD as a REGISTERED CDP client: hold a registry registration "
        "for exactly as long as CMD runs (for long-lived clients like the "
        "Playwright MCP server). Usage: register-exec [-t NAME] [-d] -- CMD ARGS…",
    )
    pre.add_argument(
        "-t",
        "--tool",
        default="wrapped",
        help="Tool name recorded in the registration (default: wrapped).",
    )
    pre.add_argument(
        "-d",
        "--direct",
        action="store_true",
        help="Pass CMD's --cdp-endpoint through unchanged. Default: an endpoint "
        "naming this instance is pointed at a 127.0.0.1 relay that hides "
        "targets without a browser context (zombie service workers kill "
        "Playwright's attach).",
    )
    pre.add_argument(
        "cmd_",  # NOT "cmd" — that would clobber the subparsers' dest="cmd"
        metavar="cmd",
        nargs=argparse.REMAINDER,
        help="Command to run (prefix with -- to stop flag parsing).",
    )
    _add_down_parser(sub)
    _add_open_eval_parsers(sub)
    sub.add_parser("token", help="Cache the CSCS portal token from the portal tab.")
    sub.add_parser(
        "slack-session",
        help="Print the logged-in Slack session creds as JSON {token,cookie,"
        "team_domain} for slack_api.py (bearer creds → stdout only, never cached).",
    )
    sub.add_parser(
        "cscs-login",
        help="Log into CSCS in the shared browser, then cache the token. Uses "
        "macOS-keychain creds when set up (no fingerprint), else the single "
        "1Password item (op, Touch-ID-gated).",
    )
    sub.add_parser(
        "cscs-store-creds",
        help="One-time setup: store CSCS username/password/TOTP-seed in the macOS "
        "keychain (from 1Password, one last Touch ID) for fingerprint-free login.",
    )
    sub.add_parser(
        "cscs-forget-creds",
        help="Delete the CSCS credentials stored in the macOS keychain.",
    )

    _add_login_parsers(sub)
    pll = sub.add_parser(
        "login-log",
        help="How often a real login was needed. No SITE = live aggregate across "
        "every tool; with a SITE = just that one.",
    )
    pll.add_argument(
        "site", nargs="?", default=None, help="Site to show (omit for all sites)."
    )
    psc = sub.add_parser(
        "store-creds",
        help="Store SITE credentials in the macOS keychain (password+TOTP sites).",
    )
    psc.add_argument("site", help="Site whose credentials to store.")
    pfc = sub.add_parser(
        "forget-creds", help="Delete SITE credentials from the macOS keychain."
    )
    pfc.add_argument("site", help="Site whose credentials to forget.")

    # --- login broker (Bitwarden agent-logins; PLAN_login-broker.md) ---
    sub.add_parser(
        "broker-sites",
        help="List the login broker's sites: id, fill origins, status (exit 3 "
        "when no broker answers).",
    )
    plo = sub.add_parser(
        "logout",
        help="Remove the broker's own profile for SITE and delete SITE's "
        "allowlisted cookies from the shared browser. A built-in site "
        f"({', '.join(_safari.SAFARI_BUILTIN)}): shared browser only, session "
        "cookies only, Safari untouched.",
        description="Broker site: remove the broker's own profile for SITE and "
        "delete SITE's allowlisted cookies from the shared browser. Built-in "
        f"site ({', '.join(_safari.SAFARI_BUILTIN)}; notion: token_v2, "
        "notion_user_id): shared browser only, session cookies only, Safari "
        "untouched; the broker is never asked; device cookies stay.",
    )
    plo.add_argument(
        "site",
        help="Broker site, or a built-in site "
        f"({', '.join(_safari.SAFARI_BUILTIN)}), to log out.",
    )
    _add_import_safari_parser(sub)
    _add_guided_parsers(sub)
    _add_reap_parser(sub)
    sub.add_parser(
        "login-cscs-assisted",
        help="Human-only: the pre-broker CSCS login (keychain / 1Password), "
        "refused without a terminal.",
    )
    args = _resolve_cdp_port(p.parse_args())
    if args.cmd == "close":
        _check_close_args(pcl, args)
    return args


def _resolve_cdp_port(args: argparse.Namespace) -> argparse.Namespace:
    """`--cdp-port` given → `cdp_port_given` (it pins the run to that
    browser: WS5 routing never re-runs it elsewhere); absent → the
    instance's default port."""
    args.cdp_port_given = args.cdp_port is not None
    if args.cdp_port is None:
        args.cdp_port = DEFAULT_CDP_PORT
    return args


def _check_close_args(pcl: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """`close` needs URLs XOR ids; exits 2 (argparse) otherwise."""
    if bool(args.urls) == bool(args.ids):
        pcl.error("give either URL… or -i/--id TID…, not both and not neither")
    if any("/" in tid for tid in args.ids or []):
        # `-i` is nargs="+": a URL after the ids would be read as an id.
        pcl.error("-i/--id takes CDP target ids, not URLs")


def ensure_deps():  # literal "def ensure_deps():" required by pre-commit hook
    """Auto-create an isolated venv (NOT cscs-api's) and re-exec into it.

    Browser deps (playwright) are heavy, so they live in a dedicated venv under
    ~/.cache to avoid bloating the cscs-api client's .venv.
    """
    try:
        import playwright  # noqa: F401  # pylint: disable=unused-import
        import pyotp  # noqa: F401  # pylint: disable=unused-import
        import requests  # noqa: F401  # pylint: disable=unused-import
        import websockets  # noqa: F401  # pylint: disable=unused-import

        return
    except ImportError:
        pass

    venv_dir = Path.home() / ".cache" / "claude-browser" / "venv"
    venv_python = venv_dir / "bin" / "python3"
    deps = ["playwright", "requests", "pyotp", "websockets>=15"]
    sys.argv[0] = os.path.abspath(sys.argv[0])

    def _pip_install() -> None:
        """Install deps into the venv via uv, falling back to venv pip."""
        try:
            subprocess.run(
                ["uv", "pip", "install", "--python", str(venv_python), *deps],
                check=True,
            )
        except (FileNotFoundError, subprocess.CalledProcessError):
            subprocess.run(
                [str(venv_python), "-m", "pip", "install", *deps], check=True
            )

    if venv_dir.exists():
        if Path(sys.executable) != venv_python:
            os.execv(str(venv_python), [str(venv_python), *sys.argv])
        # Inside the venv but a dep is missing (e.g. pyotp added after creation).
        # Self-heal by installing the missing deps rather than erroring out.
        print("Installing missing browser deps (pyotp, websockets)…", file=sys.stderr)
        _pip_install()
        os.execv(str(venv_python), [str(venv_python), *sys.argv])

    print(
        "First run: creating browser venv (playwright, requests, pyotp, websockets)...",
        file=sys.stderr,
    )
    try:
        subprocess.run(["uv", "venv", str(venv_dir)], check=True)
        _pip_install()
    except (FileNotFoundError, subprocess.CalledProcessError):
        subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
        _pip_install()
    os.execv(str(venv_python), [str(venv_python), *sys.argv])


#: Raw-CDP-only subcommands (tp#1963): they never import Playwright — only
#: `websockets` (`_cdp_ws_call`) — so `ensure_deps`' Playwright import probe
#: is skipped while websockets imports.
_RAW_CDP_CMDS = frozenset({"sweep-access"})


def _ensure_cmd_deps(cmd: str | None) -> None:
    """`ensure_deps`, except for a raw-CDP command whose `websockets` imports
    already (the every-minute `sweep-access` pays no Playwright import)."""
    if cmd in _RAW_CDP_CMDS:
        try:
            import websockets  # noqa: F401  # pylint: disable=unused-import

            return
        except ImportError:
            pass
    ensure_deps()


# Chromium pin (tp#2537, Albert 2026-11-21, decision A). Playwright's
# chromium-1254 (Chrome 158) cannot get its macOS Keychain cookie-encryption key,
# so a profile launched on it writes NO cookies to disk: every login lives only
# in memory and is gone on the next restart. Every instance (default, private,
# admin, alt) therefore launches exactly this revision — never "the newest one
# on disk", so a `playwright install` from any other repo can no longer switch
# the shared browser underneath its logins. Moving the pin is a deliberate edit
# here after the new build kept cookies across a restart (tp#2537 B2: a one-time
# Keychain "Always Allow" for the new build; never `--use-mock-keychain`).
PINNED_CHROMIUM_REVISION = 1248
# A disposable instance (CLAUDE_BROWSER_CACHE_DIR set) may try another revision —
# how B2 tests a new build; the live instances ignore it.
CHROMIUM_REVISION_ENV = "CLAUDE_BROWSER_CHROMIUM_REVISION"
# A durable stand-in "Playwright package" whose browsers.json names only the
# pinned chromium. Playwright's install-time GC deletes every browser dir that
# no `.links` entry references; this entry keeps the pinned build alive after
# the last real package that shipped it (a uv cache entry) is gone.
CHROMIUM_PIN_ROOT = (
    Path.home() / ".local" / "share" / "claude-browser" / "playwright-pin"
)


def _chromium_revision() -> int:
    """The Chromium revision this instance launches: the pin, or a test override."""
    raw = os.environ.get(CHROMIUM_REVISION_ENV, "").strip()
    if not raw or not _test_mode():
        return PINNED_CHROMIUM_REVISION
    if not raw.isdigit():
        sys.exit(f"❌ {CHROMIUM_REVISION_ENV}={raw!r} is not a revision number")
    return int(raw)


def _ensure_chromium_pin_link(revision: int) -> None:
    """Register `revision` with Playwright's browser GC so no install deletes it.

    Writes ``CHROMIUM_PIN_ROOT/chromium-<rev>/browsers.json`` (only that
    chromium) and the ``.links/<sha1(dir)>`` file Playwright reads on every
    ``playwright install``. Idempotent; a failure only warns — the pin itself is
    enforced by `_chromium_binary`, this only keeps the build on disk.
    """
    pin_dir = CHROMIUM_PIN_ROOT / f"chromium-{revision}"
    manifest = pin_dir / "browsers.json"
    link = (
        _playwright_cache_root()
        / ".links"
        / hashlib.sha1(str(pin_dir).encode(), usedforsecurity=False).hexdigest()
    )
    body = (
        json.dumps(
            {
                "comment": (
                    "browser-login (bin/browser.py) pins this Chromium build for "
                    "its shared browser instances (tp#2537); this entry keeps "
                    "Playwright's install-time GC from deleting it."
                ),
                "browsers": [
                    {
                        "name": "chromium",
                        "revision": str(revision),
                        "installByDefault": False,
                    }
                ],
            },
            indent=2,
        )
        + "\n"
    )
    try:
        pin_dir.mkdir(parents=True, exist_ok=True)
        if not manifest.is_file() or manifest.read_text(encoding="utf-8") != body:
            tmp = _unique_tmp(manifest)
            tmp.write_text(body, encoding="utf-8")
            os.replace(tmp, manifest)
        if not link.is_file() or link.read_text(encoding="utf-8") != str(pin_dir):
            link.parent.mkdir(parents=True, exist_ok=True)
            # Staged in pin_dir, not .links/: Playwright's GC would read (and
            # unlink) a half-written file there.
            tmp = _unique_tmp(pin_dir / link.name)
            tmp.write_text(str(pin_dir), encoding="utf-8")
            os.replace(tmp, link)
    except OSError as exc:
        print(
            f"⚠ chromium pin: could not register chromium-{revision} with "
            f"Playwright's GC ({exc}); a `playwright install` may delete it",
            file=sys.stderr,
        )


def _chromium_binary() -> str:
    """Playwright's bundled Chromium executable of the PINNED revision.

    Never falls back to another revision: a missing pinned build is a hard
    error naming how to restore it (tp#2537).
    """
    revision = _chromium_revision()
    build = _playwright_cache_root() / f"chromium-{revision}"
    found = sorted(
        path
        for arch in ("chrome-mac-arm64", "chrome-mac")
        for path in glob.glob(str(build / arch / "*.app" / "Contents" / "MacOS" / "*"))
        if os.access(path, os.X_OK) and os.path.isfile(path)
    )
    if not found:
        sys.exit(
            f"❌ The pinned Playwright Chromium {revision} is missing ({build}).\n"
            "   browser.py launches only this build (newer ones lose every "
            "cookie on restart, tp#2537). Restore it: "
            "`uv run --with playwright==1.64.1 playwright install chromium`"
        )
    _ensure_chromium_pin_link(revision)
    return found[0]


# Keychain grant check (tp#2537 B2, hardened in B2c). Chromium encrypts its
# cookies with a key from the login Keychain item "Chromium Safe Storage"; a
# build that macOS does not let read that key writes NO cookies to disk (every
# login dies on the next restart). Each Playwright build is a new `.app` path
# with a new CDHash (ad-hoc signed), so every pin move needs one attended
# "Always Allow" (docs/chromium-build-bump.md). The check is read-only
# (`security dump-keychain -a`: ACLs and attribute names, never a secret; the
# password itself is never read) and slow (~1 min). A build counts as granted
# only when the item's decrypt ACL lists its `.app` with a verified entry AND
# the item's `partition_id` list holds `cdhash:<the binary's CDHash>`
# (`codesign -dvvv`). An ACL entry's ` (status N)` is kept: any status other
# than OK makes the entry unproven ("unknown"), except
# KEYCHAIN_ACL_STATUS_UNSEALED whose stored requirement is exactly the
# binary's CDHash (see that constant). States: granted / missing (the `.app`
# is not on the list) / unknown (listed but unproven, or no CDHash) / absent
# (no item yet: the build creates it) / error (the query itself failed).
# granted is cached for good per revision + `.app` + CDHash, missing for
# KEYCHAIN_ACL_MISS_TTL_S. missing and unknown refuse an unattended launch
# (AGENT_LOGIN_SCHEDULED) and warn an attended one; absent and error only warn.
KEYCHAIN_SAFE_STORAGE_SERVICE = "Chromium Safe Storage"
KEYCHAIN_ACL_CACHE = CHROMIUM_PIN_ROOT / "keychain-acl.json"
KEYCHAIN_ACL_MISS_TTL_S = 600.0
# CSSMERR_CSP_VERIFY_FAILED (0x8001094A; `security error -2147415734`).
# `security` re-validates each ACL application statically against its stored
# designated requirement; the Playwright Chromium bundles are linker-signed
# ad hoc with no sealed resources, so that full-bundle validation fails ("code
# has no resources but signature indicates they must be present") on every
# listed build, granted ones included (seen 2026-11-22 on 1223/1243/1248/1254;
# 1254 provably read the key). The stored requirement is `cdhash H"<hex>"`, so
# an entry with this status still proves the grant when that hex equals the
# binary's CDHash. Every other non-OK status (e.g. -67068, errSecCSStaticCode
# NotFound: the build is gone) leaves the entry unproven.
KEYCHAIN_ACL_STATUS_UNSEALED = -2147415734
CHROMIUM_BUMP_RUNBOOK = Path(__file__).resolve().parent.parent / (
    "docs/chromium-build-bump.md"
)


@dataclass(frozen=True)
class KeychainAclApp:
    """One application of a decrypt ACL entry: its path (``*`` for
    ``<null>``, any app), its status (0 = ``(OK)``, None = none shown) and the
    hex of its ``requirement: cdhash H"…"`` line (lower case), if any."""

    path: str
    status: int | None
    requirement_cdhash: str | None = None


@dataclass(frozen=True)
class KeychainAclItem:
    """One Keychain item's decrypt applications and its ``partition_id`` list
    (None when the item has no ``partition_id`` entry)."""

    apps: tuple[KeychainAclApp, ...]
    partitions: tuple[str, ...] | None


_ACL_APP_RE = re.compile(r"\d+: (/.*?)(?: \((OK|status (-?\d+))\))?")
_ACL_REQ_CDHASH_RE = re.compile(r'requirement: cdhash H"([0-9A-Fa-f]+)"')


def _chromium_app_path(binary: str) -> str:
    """The ``.app`` bundle of a Chromium executable (``….app/Contents/MacOS/x``);
    the executable itself when it lives in no bundle."""
    path = Path(binary)
    app = next((p for p in path.parents if p.suffix == ".app"), None)
    return str(app or path)


def _chromium_cdhash(app: str) -> str | None:
    """The CDHash (lower-case hex) ``codesign -dvvv`` reports for `app`, or None."""
    try:
        res = subprocess.run(
            ["codesign", "-dvvv", app],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = (res.stdout + res.stderr).decode("utf-8", errors="replace")
    m = re.search(r"(?m)^CDHash=([0-9A-Fa-f]+)\s*$", text)
    return m.group(1).lower() if res.returncode == 0 and m else None


def _keychain_acl_apps(dump: str, service: str) -> list[KeychainAclItem] | None:
    """The decrypt ACL applications and partition list of every `service` item.

    `dump` is ``security dump-keychain -a`` output. One `KeychainAclItem` per
    matching item: the applications of its ACL entries whose authorizations
    include ``decrypt`` (with their status codes and cdhash requirements;
    ``*`` when the applications are ``<null>``), and the ``cdhash:``/``teamid:``
    terms of its ``partition_id`` entry. None when no item has that service.
    """
    items: list[KeychainAclItem] = []
    for block in re.split(r'(?m)^keychain: "', dump)[1:]:
        if f'"svce"<blob>="{service}"' not in block:
            continue
        apps: list[KeychainAclApp] = []
        partitions: list[str] | None = None
        kind = ""
        for line in block.splitlines():
            text = line.strip()
            if text.startswith("entry "):
                kind = ""
            elif text.startswith("authorizations"):
                auths = text.split(":", 1)[-1].split()
                kind = (
                    "decrypt"
                    if "decrypt" in auths
                    else "partition"
                    if "partition_id" in auths
                    else ""
                )
            elif kind == "partition" and text.startswith("description:"):
                terms = text.split(":", 1)[1].split(",")
                partitions = [*(partitions or []), *(t.strip() for t in terms)]
            elif kind == "decrypt" and text == "applications: <null>":
                apps.append(KeychainAclApp("*", 0))
            elif kind == "decrypt" and (m := _ACL_APP_RE.fullmatch(text)):
                code = 0 if m.group(2) == "OK" else m.group(3)
                apps.append(
                    KeychainAclApp(m.group(1), None if code is None else int(code))
                )
            elif (
                kind == "decrypt" and apps and (m := _ACL_REQ_CDHASH_RE.fullmatch(text))
            ):
                apps[-1] = dataclasses.replace(
                    apps[-1], requirement_cdhash=m.group(1).lower()
                )
        items.append(
            KeychainAclItem(
                tuple(apps), None if partitions is None else tuple(partitions)
            )
        )
    return items or None


def _keychain_acl_entry_ok(entry: KeychainAclApp, cdhash: str) -> bool:
    """True when this ACL application entry is verified for the binary."""
    if entry.path == "*" or entry.status == 0:
        return True
    return (
        entry.status == KEYCHAIN_ACL_STATUS_UNSEALED
        and entry.requirement_cdhash == cdhash
    )


def _keychain_acl_verdict(
    items: Sequence[KeychainAclItem], app: str, cdhash: str | None
) -> str:
    """``granted`` / ``unknown`` / ``missing`` for `app` (binary CDHash
    `cdhash`) over the parsed items; the best item wins (pure)."""
    states = []
    for item in items:
        entries = [a for a in item.apps if a.path in ("*", app)]
        if not entries:
            states.append("missing")
        elif (
            cdhash is not None
            and any(_keychain_acl_entry_ok(a, cdhash) for a in entries)
            and f"cdhash:{cdhash}" in {p.lower() for p in item.partitions or ()}
        ):
            states.append("granted")
        else:
            states.append("unknown")
    return next((s for s in ("granted", "unknown") if s in states), "missing")


def _keychain_acl_query(app: str, cdhash: str | None) -> str:
    """``granted`` / ``missing`` / ``unknown`` / ``absent`` (no item yet) /
    ``error`` (the dump failed) for `app` whose binary has `cdhash`.

    Read-only, through `_security_run`; nothing of the dump is printed.
    """
    try:
        res = _security_run(["security", "dump-keychain", "-a"])
    except Exception:  # pylint: disable=broad-exception-caught  # never blocks a launch
        return "error"
    if res.state != "done" or res.rc != 0:
        return "error"
    items = _keychain_acl_apps(
        res.stdout.decode("utf-8", errors="replace"), KEYCHAIN_SAFE_STORAGE_SERVICE
    )
    if items is None:
        return "absent"
    return _keychain_acl_verdict(items, app, cdhash)


def _keychain_grant_state(
    revision: int, app: str, cdhash: str | None, now: float | None = None
) -> str:
    """`_keychain_acl_query` for `app`, cached per revision (see the block above)."""
    now = time.time() if now is None else now
    key = str(revision)
    cache = _read_json_dict(KEYCHAIN_ACL_CACHE) or {}
    hit = cache.get(key)
    if (
        cdhash is not None
        and isinstance(hit, dict)
        and hit.get("app") == app
        and hit.get("cdhash") == cdhash
    ):
        state, at = hit.get("state"), hit.get("at")
        if state == "granted":
            return "granted"
        if (
            state == "missing"
            and isinstance(at, (int, float))
            and 0 <= now - at < KEYCHAIN_ACL_MISS_TTL_S
        ):
            return "missing"
    state = _keychain_acl_query(app, cdhash)
    if cdhash is not None and state in ("granted", "missing"):
        cache[key] = {"app": app, "cdhash": cdhash, "state": state, "at": now}
        try:
            _json_write_atomic(KEYCHAIN_ACL_CACHE, cache)
        except OSError:
            pass  # a cache miss only costs the next launch another query
    return state


def _keychain_grant_gate(binary: str) -> str | None:
    """Pre-launch check: the refusal message, or None to go on (maybe warned).

    ``missing`` or ``unknown`` + ``AGENT_LOGIN_SCHEDULED`` → refuse; attended
    → a ⚠ on stderr and launch. ``absent`` (the build creates the item) and
    ``error`` (the query failed) never refuse.
    """
    revision = _chromium_revision()
    app = _chromium_app_path(binary)
    cdhash = _chromium_cdhash(app)
    state = _keychain_grant_state(revision, app, cdhash)
    if state == "granted":
        return None
    if state == "error":
        print(
            f"⚠ keychain grant for Chromium {revision}: not checked (the "
            f"read-only `security dump-keychain -a` failed); runbook: "
            f"{CHROMIUM_BUMP_RUNBOOK}",
            file=sys.stderr,
        )
        return None
    if state == "missing":
        msg = (
            f"Chromium {revision} ({app}) is not on the "
            f"{KEYCHAIN_SAFE_STORAGE_SERVICE!r} Keychain ACL — it would keep no "
            f"cookies across a restart. grant needed: {CHROMIUM_BUMP_RUNBOOK}"
        )
    elif state == "unknown":
        msg = (
            f"Chromium {revision} ({app}): the {KEYCHAIN_SAFE_STORAGE_SERVICE!r} "
            "Keychain grant is unknown — its ACL entry is not verified (status not "
            "OK and no matching cdhash requirement), or the binary's CDHash "
            f"({cdhash or 'unreadable'}) is not on the item's partition_id list. "
            f"grant needed: {CHROMIUM_BUMP_RUNBOOK}"
        )
    else:
        return None
    if os.environ.get(SCHEDULED_ENV):
        return msg
    print(f"⚠ {msg}", file=sys.stderr)
    return None


def _cdp_get(port: int, path: str, timeout: float = 2.0) -> object | None:
    """GET a CDP JSON endpoint; return parsed JSON or None if unreachable.

    Uses ``127.0.0.1`` (not ``localhost``): on macOS ``localhost`` resolves to
    IPv6 ``::1`` first, but Chrome's remote-debugging port listens only on IPv4
    ``127.0.0.1`` — connecting via the name stalls or ECONNREFUSEs on ``::1``.
    """
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}{path}", timeout=timeout
        ) as r:
            parsed: object = json.loads(r.read().decode())
            return parsed
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _cdp_new_tab(port: int, url: str = "about:blank", timeout: float = 5.0) -> bool:
    """Create a tab over the CDP HTTP endpoint; True if Chrome created one.

    ``PUT /json/new`` is the ONLY way to get a page into a browser that has
    none — every Playwright API needs a browser context, and a Chromium with
    zero page targets exposes none (see `_ensure_page_target`). PUT, not GET:
    Chrome rejects the GET form of /json/new since 111.
    """
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?{url}", method="PUT"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return 200 <= int(r.status) < 300
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _page_targets(port: int) -> list[dict]:
    """The browser's page targets (tabs) as reported by ``/json/list``."""
    targets = _cdp_get(port, "/json/list")
    if not isinstance(targets, list):
        return []
    return [t for t in targets if isinstance(t, dict) and t.get("type") == "page"]


def _ensure_page_target(port: int, timeout: float = 5.0) -> None:
    """Guarantee the browser has >=1 tab before Playwright attaches to it.

    A Chromium whose last tab was closed keeps running with zero page targets,
    and ``connect_over_cdp`` then fails for EVERY consumer with "Protocol error
    (Browser.setDownloadBehavior): Browser context management is not supported"
    — Playwright finds no browser context to adopt. One blank tab restores it
    (tp#317). It is not litter: `cmd_open` prefers reusing a blank tab
    (`_is_blank`) over creating another one. Best effort — if the tab
    cannot be created we fall through and let `connect_over_cdp` raise the real
    error rather than masking it with one of our own.

    The check-and-create runs under an exclusive flock (TAB_BOOTSTRAP_LOCK):
    two consumers attaching at the same moment otherwise BOTH see zero tabs and
    each raise a blank foreground tab (tp#338). The second one re-checks under
    the lock and finds the first one's tab. The wait is bounded like the rest —
    a holder that never returns must not wedge every consumer behind it.
    """
    if _page_targets(port):
        return
    TAB_BOOTSTRAP_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(TAB_BOOTSTRAP_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if not _flock_wait(fd, fcntl.LOCK_EX, timeout):
            return  # somebody else is mid-creation; let connect_over_cdp judge
        if _page_targets(port):
            return  # the other consumer's tab landed while we waited
        if not _cdp_new_tab(port):
            return
        deadline = time.time() + timeout
        while not _page_targets(port) and time.time() < deadline:
            time.sleep(0.1)
    finally:
        os.close(fd)  # releases the flock


# CDP liveness (tp#3206). Only a REFUSED connection proves the browser is
# down; a timeout, reset or unreadable answer is a busy/overloaded (or wedged)
# Chromium, retried with growing per-try timeouts inside one budget and then
# called "unresponsive". Destructive or launching paths act only on "down".
Liveness = Literal["up", "down", "unresponsive"]
CDP_LIVENESS_TRIES_S = (2.0, 4.0, 8.0)
CDP_LIVENESS_BUDGET_S = 15.0


def _conn_refused(exc: BaseException) -> bool:
    """True when `exc` is a refused connection, bare or as a `URLError` reason."""
    return isinstance(exc, ConnectionRefusedError) or isinstance(
        getattr(exc, "reason", None), ConnectionRefusedError
    )


def _cdp_probe_once(port: int, timeout: float) -> Liveness:
    """ONE ``/json/version`` GET classified: a JSON object = ``up``, refused =
    ``down``, anything else (timeout, reset, HTTP error, unparsable) =
    ``unresponsive``."""
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/json/version", timeout=timeout
        ) as r:
            ver: object = json.loads(r.read().decode())
    except (OSError, ValueError) as exc:  # URLError is an OSError
        return "down" if _conn_refused(exc) else "unresponsive"
    return "up" if isinstance(ver, dict) else "unresponsive"


def _cdp_liveness(port: int, budget_s: float = CDP_LIVENESS_BUDGET_S) -> Liveness:
    """``up`` / ``down`` / ``unresponsive`` for the CDP endpoint on `port`.

    Tries ``/json/version`` with per-try timeouts 2, 4, 8 s, each cut to what
    is left of `budget_s` (default 15 s); the first ``up`` or ``down`` wins,
    a budget spent on non-answers is ``unresponsive``. Module-level on purpose:
    tests stub it like `_is_up`.
    """
    deadline = time.monotonic() + budget_s
    for per_try in CDP_LIVENESS_TRIES_S:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        verdict = _cdp_probe_once(port, min(per_try, left))
        if verdict != "unresponsive":
            return verdict
    return "unresponsive"


def _is_up(port: int) -> bool:
    """The quick bool probe (one 2 s try): the single stubbable seam of every
    `_is_up` caller. False also on a busy browser — a destructive or
    launching path asks `_cdp_liveness` for a confirmed ``down``."""
    return _cdp_liveness(port, budget_s=2.0) == "up"


def _unresponsive_line(port: int, budget_s: float = CDP_LIVENESS_BUDGET_S) -> str:
    """The one-line report of an ``unresponsive`` verdict (never restarts)."""
    return (
        f"? Shared browser is UNRESPONSIVE (CDP on port {port} did not answer "
        f"within {budget_s:g}s) — not restarted"
    )


def _require_up(port: int) -> Liveness:
    """The gate of a path that needs a live browser: ``up``, else exit — 1 on
    a confirmed ``down`` (today's message), `UNRESPONSIVE_RC` (76) on
    ``unresponsive``. Never starts or restarts anything.

    The quick `_is_up` seam answers first (so its test stubs stay effective);
    only a failed quick probe pays for the full `_cdp_liveness` verdict. A stop
    is recorded in the command's result record first (`_result_browser_stop`,
    tp#3206 B2)."""
    if _is_up(port):
        return "up"
    verdict = _cdp_liveness(port)
    if verdict != "up":
        _result_browser_stop(verdict)
    if verdict == "down":
        sys.exit(
            f"Shared browser is down. Run: {_instance_prefix(INSTANCE)}browser.py up"
        )
    if verdict == "unresponsive":
        print(
            f"Shared browser did not answer CDP within {CDP_LIVENESS_BUDGET_S:g}s "
            "(busy or overloaded, not down) — not restarted; retry later",
            file=sys.stderr,
        )
        sys.exit(UNRESPONSIVE_RC)
    return verdict


# ---------------------------------------------------------------------------
# Raw CDP over one websocket — the path that still works when Playwright hangs
# ---------------------------------------------------------------------------
# Playwright's `connect_over_cdp` attaches to EVERY page target and waits until
# each one answers its initialisation commands, so a single tab whose renderer
# stopped answering CDP blocks every attach (tp#693). These helpers talk to ONE
# target (or the browser endpoint) directly, under a hard monotonic deadline,
# so they can diagnose, and close, such a tab. They are registration-free on
# purpose: `down`/`switch` call `_cdp_browser_close` while holding the client
# gate exclusively (see the deadlock rule in the client-coordination section);
# the COMMANDS built on them (`status -p`, `close-hung`, `doctor`) register.

# Per-connection caps inside a call's budget: the TCP connect + websocket
# handshake, and the closing handshake. Both are ALSO capped by what is left of
# the budget — events or a slow close can never extend a call.
CDP_WS_OPEN_TIMEOUT_S = 1.0
CDP_WS_CLOSE_TIMEOUT_S = 1.0
# `_probe_targets`: the shared budget of one probe round, and the thread cap.
PROBE_BUDGET_S = 6.0
PROBE_MAX_TARGETS = 32


@dataclass
class CdpResult:
    """Outcome of one `_cdp_ws_call`.

    ``status`` is ``ok`` (a reply with our id arrived — including a CDP error
    reply, which still proves the target answers), ``timeout`` (no reply within
    the budget) or ``transport-error``. ``opened`` says whether the websocket
    handshake completed, ``sent`` whether the command went out: a connection
    dropped AFTER sending is how a target that closes itself (``Browser.close``)
    answers.
    """

    status: str
    opened: bool = False
    sent: bool = False
    result: dict | None = None
    error: str = ""


def _cdp_ws_call(
    ws_url: str, method: str, params: dict | None = None, budget_s: float = 5.0
) -> CdpResult:
    """Send ONE CDP command over its own websocket; wait for the reply by id.

    One monotonic deadline covers the whole call — connect, handshake, reply
    and close. Events (messages without our id) are ignored and never extend
    it. Never raises: every failure is a tagged `CdpResult`.
    """
    deadline = time.monotonic() + budget_s

    def left() -> float:
        return max(0.0, deadline - time.monotonic())

    try:
        from websockets.sync.client import connect as ws_connect
    except ImportError as exc:
        return CdpResult("transport-error", error=f"websockets unavailable: {exc}")
    out = CdpResult("timeout")
    try:
        with ws_connect(
            ws_url,
            open_timeout=max(0.01, min(CDP_WS_OPEN_TIMEOUT_S, left())),
            close_timeout=max(0.01, min(CDP_WS_CLOSE_TIMEOUT_S, left())),
            proxy=None,  # 127.0.0.1 only — never route through $ALL_PROXY
            compression=None,
            max_size=None,  # a CDP reply (a frame tree, a screenshot) can be big
            ping_interval=None,
            user_agent_header=None,
            # No Origin header: without --remote-allow-origins Chrome answers
            # 403 to any WebSocket that sends one (tp#836).
            origin=None,
        ) as ws:
            out.opened = True
            _cdp_ws_exchange(ws, method, params, left, out)
            # The closing handshake gets only what is left of the budget.
            ws.close_timeout = max(0.01, min(CDP_WS_CLOSE_TIMEOUT_S, left()))
    except Exception as exc:  # pylint: disable=broad-exception-caught
        if out.opened:
            return out  # only the close failed; the exchange's result is final
        # TimeoutError = the handshake stalled; everything else (refused,
        # websockets' InvalidHandshake family — e.g. a 404 for a vanished
        # target) is a transport error.
        if isinstance(exc, TimeoutError):
            return CdpResult("timeout", error="websocket handshake timed out")
        return CdpResult("transport-error", error=_exc_line(exc))
    return out


def _cdp_ws_exchange(
    ws: Any,
    method: str,
    params: dict | None,
    left: Callable[[], float],
    out: CdpResult,
) -> None:
    """Send one command on the open `ws`; fill `out` from the reply with our id."""
    msg_id = 1
    try:
        ws.send(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
        out.sent = True
        while True:
            remaining = left()
            if remaining <= 0:
                out.status, out.error = "timeout", f"no reply to {method}"
                return
            try:
                raw = ws.recv(timeout=remaining)
            except TimeoutError:
                out.status, out.error = "timeout", f"no reply to {method}"
                return
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if isinstance(msg, dict) and msg.get("id") == msg_id:
                out.status = "ok"
                res = msg.get("result")
                out.result = res if isinstance(res, dict) else {}
                if "error" in msg:
                    out.error = str(msg.get("error"))[:200]
                return
    except Exception as exc:  # pylint: disable=broad-exception-caught
        # ConnectionClosed after `sent` is how Browser.close "answers".
        out.status, out.error = "transport-error", _exc_line(exc)


def _browser_ws_url(port: int, timeout: float = 2.0) -> str | None:
    """The browser-level ``webSocketDebuggerUrl`` from ``/json/version``."""
    ver = _cdp_get(port, "/json/version", timeout=timeout)
    url = ver.get("webSocketDebuggerUrl") if isinstance(ver, dict) else None
    return url if isinstance(url, str) and url else None


def _cdp_close_target(
    port: int, target_id: str, budget_s: float = 5.0, ws_url: str | None = None
) -> bool:
    """Close ONE target by id over the browser-level websocket; True on success.

    ``ws_url`` is the browser websocket when the caller already resolved it
    (`close` resolves it once, under its own deadline); None reads it here.
    """
    if ws_url is None:
        ws_url = _browser_ws_url(port)
    if ws_url is None:
        return False
    res = _cdp_ws_call(ws_url, "Target.closeTarget", {"targetId": target_id}, budget_s)
    return (
        res.status == "ok"
        and not res.error
        and bool((res.result or {}).get("success", True))
    )


def _cdp_create_background_target(
    ws_url: str, url: str, budget_s: float = 5.0
) -> str | None:
    """Create a tab over the browser websocket WITHOUT focusing it; its target id.

    ``Target.createTarget`` with ``background: true`` — the raw counterpart of
    `_open_background_tab`, so no Playwright attach (which waits for every
    page target, tp#693/tp#786) is involved. None on any failure.

    Headless: also ``newWindow: true``. A background tab in the shared window
    is ``visibilityState: hidden`` (no animation frames — SPAs such as Notion
    may never render their sentinel, and a throwaway CfT 153 froze such tabs
    outright), and a foreground tab would hide the tab that was active (the
    guided-login viewer's screencast). Its own invisible window keeps both
    visible. Headed (a mode-A guided login): no new window — it would appear.
    """
    params: dict[str, Any] = {"url": url, "background": True}
    port = urllib.parse.urlsplit(ws_url).port
    if port is not None and _browser_mode(port) == "headless":
        params["newWindow"] = True
    res = _cdp_ws_call(ws_url, "Target.createTarget", params, budget_s)
    if res.status != "ok" or res.error:
        return None
    tid = (res.result or {}).get("targetId")
    return tid if isinstance(tid, str) and tid else None


def _target_label(url: object, title: object, tid: object) -> str:
    """Origin-only, fail-closed human name of a target: ``title → origin [id8]``.

    Title through `_tab_title`, URL through `_tab_hint` — never a raw URL. A
    non-printable id (ids can come from the command line) renders as ``?``.
    """
    url_s = url if isinstance(url, str) else ""
    return f"{_tab_title(title, url_s)}  →  {_tab_hint(url_s)}  {_id8(tid)}"


def _id8(tid: object) -> str:
    """``[id <first 8 chars>]``; a non-printable id renders as ``[id ?]``."""
    tid_s = str(tid or "")[:8]
    return f"[id {tid_s if tid_s.isprintable() else '?'}]"


@dataclass
class TargetProbe:
    """One page target and how it answered `_probe_targets`' ``Runtime.evaluate``.

    ``outcome``: ``responsive`` | ``unresponsive`` (websocket open, no reply
    within the budget — the renderer is wedged) | ``gone`` (the target
    vanished while we probed) | ``indeterminate`` (any other failure: we
    cannot tell, so nothing may act on it).
    """

    target_id: str
    url: str
    title: str
    outcome: str
    detail: str = ""

    def label(self) -> str:
        """Origin-only, fail-closed human name: ``title → origin [id8]``."""
        return _target_label(self.url, self.title, self.target_id)


@dataclass
class ProbeReport:
    """Result of one `_probe_targets` round.

    ``indeterminate`` (a reason string) means the target list itself could not
    be read — then ``targets`` is empty and NOTHING may be concluded.
    """

    targets: list[TargetProbe]
    indeterminate: str | None = None

    def with_outcome(self, outcome: str) -> list[TargetProbe]:
        """The probed targets whose outcome is `outcome`."""
        return [t for t in self.targets if t.outcome == outcome]


def _probe_one(ws_url: str, budget_s: float, slot: list[CdpResult]) -> None:
    """Thread body: one read-only ``Runtime.evaluate("1")`` into ``slot``."""
    slot.append(_cdp_ws_call(ws_url, "Runtime.evaluate", {"expression": "1"}, budget_s))


def _probe_targets(
    port: int, budget_s: float | None = None, only_ids: Sequence[str] | None = None
) -> ProbeReport:
    """Ask every page target (or just `only_ids`) to evaluate ``1``; classify each.

    Read-only: the ONLY command sent is ``Runtime.evaluate("1")``, over each
    target's own ``webSocketDebuggerUrl`` — Playwright is never involved, so a
    wedged tab cannot block the probe the way it blocks `connect_over_cdp`.
    Targets are probed concurrently (one thread each, at most
    PROBE_MAX_TARGETS; the rest count as indeterminate) under ONE shared
    monotonic budget (`budget_s`, default PROBE_BUDGET_S). Uses its own
    ``/json/list`` read, not `_page_targets`, because that one maps a failure
    to "no tabs".
    """
    budget_s = PROBE_BUDGET_S if budget_s is None else budget_s
    deadline = time.monotonic() + budget_s
    listing = _cdp_get(port, "/json/list", timeout=min(2.0, budget_s))
    if not isinstance(listing, list):
        return ProbeReport([], indeterminate="could not read /json/list")
    pages = [t for t in listing if isinstance(t, dict) and t.get("type") == "page"]
    if only_ids is not None:
        wanted = set(only_ids)
        pages = [t for t in pages if t.get("id") in wanted]
    report = ProbeReport([])
    jobs: list[tuple[TargetProbe, threading.Thread, list[CdpResult]]] = []
    for i, t in enumerate(pages):
        url, title = t.get("url"), t.get("title")
        probe = TargetProbe(
            target_id=str(t.get("id") or ""),
            url=url if isinstance(url, str) else "",
            title=title if isinstance(title, str) else "",
            outcome="indeterminate",
        )
        report.targets.append(probe)
        ws_url = t.get("webSocketDebuggerUrl")
        if i >= PROBE_MAX_TARGETS:
            probe.detail = f"not probed (more than {PROBE_MAX_TARGETS} tabs)"
            continue
        if not isinstance(ws_url, str) or not ws_url:
            # Chrome omits the URL while another client holds an exclusive
            # session (legacy single-client mode) — we cannot tell.
            probe.detail = "no webSocketDebuggerUrl"
            continue
        slot: list[CdpResult] = []
        th = threading.Thread(
            target=_probe_one,
            args=(ws_url, max(0.0, deadline - time.monotonic()), slot),
            name=f"cdp-probe-{probe.target_id[:8]}",
            daemon=True,
        )
        th.start()
        jobs.append((probe, th, slot))
    for probe, th, slot in jobs:
        # The call bounds itself; the small slack only covers thread scheduling.
        th.join(timeout=max(0.0, deadline - time.monotonic()) + 0.5)
        _classify_probe(probe, slot[0] if slot else None)
    _mark_gone(port, [p for p, _th, _slot in jobs if p.outcome == "indeterminate"])
    return report


def _classify_probe(probe: TargetProbe, res: CdpResult | None) -> None:
    """Set `probe`'s outcome from its call result (None = the thread hung)."""
    if res is None:
        probe.detail = "probe thread did not finish"
    elif res.status == "ok":
        probe.outcome = "responsive"
    elif res.status == "timeout" and res.opened:
        probe.outcome, probe.detail = "unresponsive", res.error
    else:
        probe.detail = res.error or res.status


def _mark_gone(port: int, failed: list[TargetProbe]) -> None:
    """Re-list the targets once; a failed probe whose target vanished is ``gone``.

    A socket refused or closed under us usually means the tab closed
    meanwhile; only a fresh listing can tell "gone" from "cannot tell".
    """
    if not failed:
        return
    again = _cdp_get(port, "/json/list", timeout=1.0)
    if not isinstance(again, list):
        return
    alive = {t.get("id") for t in again if isinstance(t, dict)}
    for p in failed:
        if p.target_id not in alive:
            p.outcome = "gone"


def _headless_user_agent(binary: str) -> str | None:
    """A plain desktop-Chrome User-Agent for the headless browser, or None.

    ``--headless=new`` announces itself as ``HeadlessChrome/<v>`` and Cloudflare
    answers that with its "Just a moment…" page (claude.ai, 2026-10-06; the same
    page with the normal UA loads). The version comes from the app's Info.plist
    so the UA matches the real engine; unknown version → no override.
    """
    user_agent: str | None = _engine_user_agent(binary)
    return user_agent


def _browser_mode(port: int) -> str | None:
    """Mode of the RUNNING browser: ``"headless"``, ``"headed"``, or None if down.

    ``/json/version`` names the flavour, but WHERE moved between Chrome versions:
    older builds prefix the ``Browser`` field (``HeadlessChrome/<version>``), while
    Chrome for Testing 151 reports a plain ``Browser`` and only the ``User-Agent``
    says ``HeadlessChrome`` (verified 2026-08-20). Check both. The mode is read off
    the live browser instead of remembered from launch — correct even for a
    browser this process didn't start. A headless browser launched with a plain
    User-Agent (`_headless_user_agent`) shows neither marker, so the root
    process's own ``--headless`` flag counts too.
    """
    ver = _cdp_get(port, "/json/version")
    if not isinstance(ver, dict):
        return None
    headless = str(ver.get("Browser", "")).startswith("Headless") or (
        "HeadlessChrome" in str(ver.get("User-Agent", ""))
    )
    if not headless:
        headless = any(
            "--headless" in (_proc_command(pid) or "") for pid in _find_root_pids(port)
        )
    return "headless" if headless else "headed"


def _guided_login_allowed(port: int, site: str, label: str, hint: str = "") -> bool:
    """True when a login may hand the window to a human; else say so and False.

    An ASSISTED step (type an emailed code, finish SSO+2FA) needs Albert at a
    visible window. That exists only inside a guided login: this process tree
    holds the live headed lease (`_headed_lease_held`) and the browser runs
    headed. Everybody else gets ``needs Albert: agent-login.py -g <site>`` and
    the caller exits NEEDS_ALBERT_RC — `browser.py login` never opens a human
    flow on its own (tp#836). No TTY or environment heuristics. A non-empty
    `hint` (e.g. the broker's cooldown) follows that line in parentheses.
    """
    if _headed_lease_held() and _browser_mode(port) == "headed":
        return True
    print(
        f"❌ {label} needs a login only you can finish.\n"
        f"needs Albert: agent-login.py -g {site}" + (f" ({hint})" if hint else ""),
        file=sys.stderr,
    )
    return False


def _clear_session_restore() -> int:
    """Delete Chrome's session-restore state so a cold launch opens ONE clean tab.

    Chrome reopens the previous window's tabs from a handful of files under the
    profile's ``Default/`` dir — the timestamped ``Sessions/`` records plus the
    ``Current/Last Session`` and ``Current/Last Tabs`` blobs (which one it uses
    depends on Chrome version and clean-vs-crash exit). Removing all of them
    leaves nothing to restore, so the browser starts fresh. Logins are NOT here
    (they live in ``Cookies`` / ``Local Storage`` / ``Login Data``), so they
    persist. Opt out with ``CLAUDE_BROWSER_KEEP_TABS=1``. Fully guarded — a
    failure here must never block ``up``. Returns the number of items removed.
    """
    if os.environ.get("CLAUDE_BROWSER_KEEP_TABS") == "1":
        return 0
    default_dir = PROFILE_DIR / "Default"
    removed = 0
    try:
        sessions = default_dir / "Sessions"
        if sessions.is_dir():
            shutil.rmtree(sessions, ignore_errors=True)
            removed += 1
        for name in ("Current Session", "Current Tabs", "Last Session", "Last Tabs"):
            f = default_dir / name
            if f.exists():
                f.unlink(missing_ok=True)
                removed += 1
    except OSError:
        pass
    return removed


def _app_bundle(binary: str) -> Path | None:
    """The ``.app`` bundle enclosing a macOS executable, or None if not bundled.

    e.g. ``…/Chromium.app/Contents/MacOS/Chromium`` → ``…/Chromium.app``.
    """
    for parent in Path(binary).parents:
        if parent.suffix == ".app":
            return parent
    return None


# ---------------------------------------------------------------------------
# Launch context — macOS Local Network privacy (tp#703, tp#1663)
# ---------------------------------------------------------------------------
# macOS judges a process's Local Network access by its RESPONSIBLE process: a
# browser spawned from an iTerm2 shell is covered by iTerm2's grant and reaches
# the LAN; one cold-started by a LaunchAgent job (agent-login -c/-R, 2026-11-02)
# is its own responsible process, has no grant, and every LAN host except the
# gateway fails with ERR_ADDRESS_UNREACHABLE. So a launchd context never
# cold-starts the shared browser (`up` exits BUSY_RC and leaves the start to the
# next interactive caller), and a terminal `up` relaunches a browser that a
# launchd job started. Exception (tp#3307, Albert 2026-12-12): the instances in
# `LAUNCHD_START_INSTANCES` (only `private`) visit public hosts only
# (claude.ai, platform.claude.com), so a launchd context may cold-start them,
# a terminal `up` reuses such a launchd-rooted browser instead of relaunching
# it (it would cut off a scheduled read), and doctor's launch-context row
# reads ok. `switch` keeps refusing a launchd context for every instance; the
# default browser, `admin` and `alt` (LAN and dom42 hosts) keep the refusal.
# The responsible PID comes from libSystem's
# `responsibility_get_pid_responsible_for_pid` — never `launchctl procinfo`,
# which needs root and prints the process environment (tokens) besides.

SCHEDULED_ENV = "AGENT_LOGIN_SCHEDULED"
# Instances a launchd context may cold-start (tp#3307): public hosts only, so
# the missing Local Network grant costs nothing. Never add a LAN instance.
LAUNCHD_START_INSTANCES = frozenset({"private"})


def _launchd_start_allowed() -> bool:
    """True when THIS instance may be cold-started from a launchd context."""
    return INSTANCE in LAUNCHD_START_INSTANCES


def _responsible_pid(pid: int) -> int | None:
    """macOS's responsible PID for `pid`; None off macOS or when unknown."""
    if sys.platform != "darwin":
        return None
    try:
        fn = ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid
        fn.restype = ctypes.c_int
        fn.argtypes = [ctypes.c_int]
        resp = int(fn(pid))
    except (OSError, AttributeError, ValueError, TypeError):
        return None
    return resp if resp > 0 else None


def _proc_exe(pid: int) -> str | None:
    """The executable path of PID (``ps -o comm=``), or None if it's gone."""
    return _ps_field(pid, "comm=")


def _has_ctty() -> bool:
    """True when this process has a controlling terminal (ssh, tmux, a tty)."""
    try:
        fd = os.open("/dev/tty", os.O_RDONLY | os.O_NOCTTY)
    except OSError:
        return False
    os.close(fd)
    return True


def _launch_context() -> str | None:
    """Why THIS process is a launchd context that must not start the browser.

    None = interactive, a launch is fine. Signals, first match wins:
    ``AGENT_LOGIN_SCHEDULED`` set (every browser-login LaunchAgent sets it) →
    launchd; off macOS or responsible PID unknown → interactive (nothing to
    judge by); responsible process inside an ``.app`` (iTerm2, Terminal, an
    IDE) → interactive, its Local Network grant covers the browser; a
    controlling tty (ssh, tmux) → interactive; else → launchd (a job's own
    process is its responsible process, no app, no tty).
    """
    if os.environ.get(SCHEDULED_ENV):
        return f"{SCHEDULED_ENV} is set: a scheduled LaunchAgent job"
    resp = _responsible_pid(os.getpid())
    if resp is None:
        return None
    exe = _proc_exe(resp)
    if exe and _app_bundle(exe) is not None:
        return None
    if _has_ctty():
        return None
    name = os.path.basename(exe) if exe else "?"
    return (
        f"no terminal: the responsible process is {name} (pid {resp}), "
        "not an app — a launchd job"
    )


def _browser_launchd_rooted(port: int) -> str | None:
    """Why the RUNNING root browser lacks a terminal's Local Network grant.

    None = fine or unknown (not exactly one root, responsible PID unknown, or
    its responsible process gone). A browser that is its own responsible
    process, or whose responsible process is no app, was started by a launchd
    job (tp#1663).
    """
    pids = _find_root_pids(port)
    if len(pids) != 1:
        return None
    resp = _responsible_pid(pids[0])
    if resp is None:
        return None
    if resp == pids[0]:
        return f"pid {resp} is its own responsible process (started by launchd)"
    exe = _proc_exe(resp)
    if exe is None or _app_bundle(exe) is not None:
        return None
    return (
        f"its responsible process {os.path.basename(exe)} (pid {resp}) is no app "
        "(started by launchd)"
    )


def _launchd_refusal(reason: str, what: str = "up") -> int:
    """`up`/`switch`'s exit in a launchd context: one ⏸ line, BUSY_RC (skip,
    re-check — never a failure)."""
    doing = "starting" if what == "up" else "relaunching (switch)"
    print(
        f"⏸ not {doing} the shared browser from a launchd context ({reason}): "
        "macOS Local Network privacy would deny it every LAN host (tp#1663). "
        f"The next interactive caller does it: {_instance_prefix(INSTANCE)}"
        f"browser.py {what}",
        file=sys.stderr,
    )
    _journal("launchd_refused", cmd=what)
    return BUSY_RC


def _launch_browser(
    binary: str, flags: list[str], headless: bool = False
) -> int | None:
    """Start the browser detached and WITHOUT stealing window focus.

    The default on every platform is a plain detached ``Popen`` of the binary,
    which yields the real PID. On macOS it must NOT go through ``open -a``
    (tp#703, 2026-09-29): LaunchServices makes the app its own "responsible
    process", and macOS Local Network privacy then judges the browser by its
    own entry, which denied every LAN address (``ERR_ADDRESS_UNREACHABLE`` on
    192.168.178.x and *.dom42.space) even with the toggle ON. Spawned directly,
    the browser inherits the responsible process of the process that launched
    it — and with it that one's Local Network grant. That covers the LAN only
    when the launcher runs under a terminal app (iTerm2): a LaunchAgent job is
    its own responsible process with no grant, so a browser it cold-starts
    gets no LAN either (tp#1663) — which is why `up` refuses a launchd context
    (`_launch_context`) and a terminal `up` relaunches such a browser
    (`_browser_launchd_rooted`). Measured on 2026-09-29: the direct launch
    opens its window behind the frontmost app and does not take focus, exactly
    like ``open -g -n``. ``CLAUDE_BROWSER_OPEN_LAUNCH=1`` restores the old
    ``open -g -n`` launch (no PID; the caller resolves it after CDP is up via
    ``_record_running`` → ``_find_root_pids``). Returns the PID if known
    immediately, else None. ``CLAUDE_BROWSER_FOREGROUND=1`` forces the direct
    launch even when ``CLAUDE_BROWSER_OPEN_LAUNCH=1`` is set.
    """
    if os.environ.get(TEST_NO_LAUNCH_ENV) == "1":
        # tests/conftest.py sets this for every test that does not opt in
        # (marker `launches_chrome`): a test must never leave a real Chrome.
        sys.exit(
            "❌ test guard: this test tried to launch a real Chrome "
            f"({TEST_NO_LAUNCH_ENV}=1); mark it `launches_chrome` if it must."
        )
    foreground = os.environ.get("CLAUDE_BROWSER_FOREGROUND") == "1"
    open_launch = os.environ.get("CLAUDE_BROWSER_OPEN_LAUNCH") == "1"
    if sys.platform == "darwin" and open_launch and not foreground and not headless:
        app = _app_bundle(binary)
        if app is not None:
            subprocess.run(
                ["open", "-g", "-n", "-a", str(app), "--args", *flags],
                check=False,
            )
            return None
    proc = subprocess.Popen(  # pylint: disable=consider-using-with
        [binary, *flags],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return proc.pid


# ---------------------------------------------------------------------------
# Lifecycle record — at most ONE validated root browser, transactional switches
# ---------------------------------------------------------------------------
# The record (LIFECYCLE_FILE) answers "what is the shared browser doing right
# now" for every client: {state, mode, pid, process_start_time, nonce, port,
# iso}. NO file = cleanly down. A transitional state (starting/stopping/
# switching) is the ONLY situation in which zero browser processes are
# legitimate; in state `running` the record must agree with the live browser.
# Nothing here trusts PID_FILE — a PID alone is forgeable by PID reuse, so the
# (pid, ps start time, command line, executable path) tuple in the record is
# what authorises a signal (see _validated_root_pid).

TRANSITIONAL_STATES = ("starting", "stopping", "switching")
# A transition that has not finished within this long is a dead transition
# (something crashed mid-flight) — reported, and overwritable by a new launch.
TRANSITION_STALE_S = 120.0


def _lifecycle_read() -> dict | None:
    """The current lifecycle record, or None when absent or unreadable.

    A missing file is the normal "cleanly down" state. A corrupt/truncated file
    also reads as None rather than raising: the caller's job is to reconcile
    with the live processes anyway, and `_lifecycle_problems` reports whatever
    disagreement that causes.
    """
    try:
        data = json.loads(LIFECYCLE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _lifecycle_write(  # pylint: disable=too-many-arguments
    state: str,
    mode: str,
    *,
    pid: int | None = None,
    process_start_time: str | None = None,
    nonce: str | None = None,
    port: int,
) -> dict:
    """Atomically write the lifecycle record; return the record written.

    Written to a sibling ``.tmp`` and ``os.replace``d, so a concurrent reader
    sees either the old or the new record but never a half-written one, and
    chmod'ed 0600 (it names our profile's processes). A fresh ``nonce`` is
    minted per transition unless the caller deliberately carries one over.
    """
    rec = {
        "state": state,
        "mode": mode,
        "pid": pid,
        "process_start_time": process_start_time,
        "nonce": nonce or uuid.uuid4().hex,
        "port": port,
        "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    LIFECYCLE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = LIFECYCLE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, LIFECYCLE_FILE)
    return rec


def _lifecycle_clear() -> None:
    """Remove the record — i.e. declare the browser cleanly down. Idempotent."""
    LIFECYCLE_FILE.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Journal — append-only, redacted history: who launched / switched / stopped
# ---------------------------------------------------------------------------
# The lifecycle record is ONE current state and a client's registry file is
# deleted on unregister, so neither can say who launched the headed browser at
# 10:42 or which command raised its window. The journal can: one JSON object
# per line in CACHE_DIR/journal.jsonl (so each instance has its own), appended
# with O_APPEND in a single os.write, so concurrent writers interleave whole
# lines, never bytes. Redacted like `status`: any URL in argv or a field is cut
# to its origin, an `eval` expression to its length. Best effort by contract —
# a journal failure warns once on stderr and never changes a command's outcome.

JOURNAL_NAME = "journal.jsonl"
# Past this size the next writer rotates journal.jsonl → .1 → .2 (oldest dropped).
JOURNAL_MAX_BYTES = 10 * 1024 * 1024
JOURNAL_KEEP = 2
# A line stays well under a pipe buffer, so one O_APPEND write lands whole.
JOURNAL_LINE_MAX = 4000
JOURNAL_PARENT_DEPTH = 5
JOURNAL_ARG_MAX = 160
JOURNAL_ARGV_MAX = 16
# URL-shaped substrings, matched fail closed (over-redaction is the price):
#   - the opaque schemes whose payload may hold quotes and spaces (a `data:`
#     page, a `javascript:` bookmarklet) — to the END of the string;
#   - `scheme://` or `scheme:\\` with ANY scheme-shaped prefix, no word
#     boundary needed (`foo_https://…`, `1https://…`), and `http(s):` followed
#     by any run of `/` or `\` including none (`https:h.example/p?t=…`);
#   - `mailto:` / `about:` not glued to a preceding scheme character.
# The URL body runs to the next whitespace and, when any later word of the
# same string carries a `?` or `#`, on through the last such word — so a URL
# with spaces in its path (`https://h/a b?t=…`) cannot leak its query.
_JOURNAL_URL_RE = re.compile(
    r"(?:(?<![A-Za-z])(?:data|javascript|vbscript|blob):.*"
    r"|(?:[A-Za-z][A-Za-z0-9+.-]*:[/\\]{2}|https?:[/\\]*"
    r"|(?<![A-Za-z0-9+.-])(?:mailto|about):)"
    r"\S*(?:(?:\s+\S+)*\s+\S*[?#]\S*)?)",
    re.DOTALL | re.IGNORECASE,
)
# An argument that is just a word (site, mode, target id, number, flag) — any
# other positional gets the origin treatment in the journal's argv.
_JOURNAL_PLAIN_ARG = re.compile(r"[A-Za-z0-9_.@+-]{1,80}")
_JOURNAL_STD_KEYS = (
    "ts",
    "instance",
    "event",
    "pid",
    "ppid",
    "parents",
    "argv",
    "mode",
)
# Events that carry the full parent chain. Client (un)registrations — one per
# attach, on every `eval` — and the watchdog carry pid + ppid only.
_JOURNAL_CHAIN_EVENTS = frozenset(
    {
        "up",
        "switch",
        "down",
        "login",
        "bring_to_front",
        "revert_headed",
        "revert_failed",
        "headed_lease",
        "guided_login",
        "maintenance",
        "watchdog_recover",
    }
)
# Per-process state: the redacted argv main() recorded, the parent chain (looked
# up once), what a command noted for its end event, and the warn-once flag.
_JOURNAL_ARGV: list[list[str]] = []
_JOURNAL_PARENTS: list[list[dict[str, object]]] = []
_JOURNAL_NOTES: dict[str, object] = {}
_JOURNAL_WARNED: list[bool] = []


def _journal_path() -> Path:
    """This instance's journal; ``CLAUDE_BROWSER_JOURNAL_FILE`` overrides (tests)."""
    override = os.environ.get("CLAUDE_BROWSER_JOURNAL_FILE")
    return Path(override) if override else CACHE_DIR / JOURNAL_NAME


def _journal_redact(text: object, limit: int = JOURNAL_ARG_MAX) -> str:
    """`text` with every URL reduced to its origin, printable, at most `limit`.

    The URL pass runs on the whole string BEFORE the cut, so a URL can never be
    half-kept; non-printable characters become ``?`` so a value cannot forge a
    line in the human `journal` output.
    """
    out = _JOURNAL_URL_RE.sub(lambda m: _tab_hint(m.group(0)), str(text))
    if not out.isprintable():
        out = "".join(c if c.isprintable() else "?" for c in out)
    return out if len(out) <= limit else out[: limit - 1] + "…"


def _journal_origin(arg: str) -> str:
    """Origin of a URL argument, fail closed; scheme-less ``host/path`` → host."""
    hint = _tab_hint(arg)
    if hint == "<unparseable url>" and "://" not in arg:
        alt = _tab_hint("//" + arg)  # `open h.example/reset?token=…`
        if alt.startswith("://"):
            return alt[3:]
    return hint


def _journal_wrapped_cmd(cmd: Sequence[str]) -> str:
    """A wrapped command as basename + argument count — never its arguments."""
    rest = list(cmd[1:] if cmd and cmd[0] == "--" else cmd)
    if not rest:
        return "(none)"
    return f"{os.path.basename(rest[0])} (+{len(rest) - 1} args)"


def _journal_set_argv(args: argparse.Namespace) -> None:
    """Record this process's redacted argv; main() calls it once after parsing.

    Structural first, by what each argument IS: an ``eval`` expression becomes
    its length (JS can carry anything, including a value it types into a
    form), `open`'s URL and `close`'s URLs their origin, a ``register-exec``
    command its basename + argument count. Any other value that is not a plain
    word (site, mode, id, number) gets the origin treatment too, and then
    everything goes through `_journal_redact` (URLs anywhere → origin).
    """
    cmd = getattr(args, "cmd", None)
    raw = list(sys.argv[1:])
    tail: list[str] = []
    if cmd == "register-exec":
        wrapped = list(getattr(args, "cmd_", None) or [])
        if wrapped and raw[-len(wrapped) :] == wrapped:
            raw = raw[: -len(wrapped)]
            if wrapped[0] == "--":
                raw.append("--")
        tail = [_journal_wrapped_cmd(wrapped)]
    js = getattr(args, "js", None) if cmd == "eval" else None
    urls: set[str] = set()
    if cmd == "open" and isinstance(getattr(args, "url", None), str):
        urls.add(args.url)
    if cmd == "close":
        urls.update(u for u in getattr(args, "urls", None) or [] if isinstance(u, str))
    argv = [os.path.basename(sys.argv[0]) if sys.argv else "browser.py"]
    for arg in raw:
        if js and arg == js:
            argv.append(f"<js: {len(arg)} chars>")
        elif arg in urls:
            argv.append(_journal_origin(arg))
        elif arg.startswith("-") and "=" in arg:
            flag, _, value = arg.partition("=")
            plain = _JOURNAL_PLAIN_ARG.fullmatch(value)
            argv.append(f"{flag}={value if plain else _journal_origin(value)}")
        elif arg.startswith("-") or _JOURNAL_PLAIN_ARG.fullmatch(arg):
            argv.append(arg)
        else:
            argv.append(_journal_origin(arg))
    _JOURNAL_ARGV[:] = [_journal_argv_redacted(argv + tail)]


def _journal_argv_redacted(argv: Sequence[str]) -> list[str]:
    """`argv` redacted per element and capped in count."""
    out = [_journal_redact(a) for a in argv[:JOURNAL_ARGV_MAX]]
    if len(argv) > JOURNAL_ARGV_MAX:
        out.append(f"<+{len(argv) - JOURNAL_ARGV_MAX} args>")
    return out


def _journal_argv() -> list[str]:
    """The argv main() recorded, else a generically redacted ``sys.argv``."""
    if _JOURNAL_ARGV:
        return _JOURNAL_ARGV[0]
    return _journal_argv_redacted(
        [os.path.basename(sys.argv[0]) if sys.argv else "?", *sys.argv[1:]]
    )


def _journal_parent_chain() -> list[dict[str, object]]:
    """Up to JOURNAL_PARENT_DEPTH ancestors as ``[{"pid", "comm"}, …]``, parent first.

    ONE ``ps -A`` call (2 s bound), cached for the process. Called ONLY from
    `_journaled_dispatch` before the command runs — never from `_journal`
    itself — so no ``ps`` ever runs while this process holds the registry gate
    or the interaction lease. Any failure (no ``ps``, the timeout, garbage
    output) yields an empty chain; it never raises.
    """
    if _JOURNAL_PARENTS:
        return _JOURNAL_PARENTS[0]
    chain: list[dict[str, object]] = []
    try:
        r = subprocess.run(
            ["ps", "-A", "-o", "pid=", "-o", "ppid=", "-o", "comm="],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
        table: dict[int, tuple[int, str]] = {}
        for line in str(r.stdout or "").splitlines():
            parts = line.split(None, 2)
            if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
                table[int(parts[0])] = (int(parts[1]), parts[2].strip())
        pid = os.getppid()
        while pid > 0 and len(chain) < JOURNAL_PARENT_DEPTH and pid in table:
            ppid, comm = table[pid]
            chain.append({"pid": pid, "comm": _journal_redact(comm, 100)})
            if pid in (1, ppid):
                break
            pid = ppid
    except Exception:  # pylint: disable=broad-exception-caught
        pass
    _JOURNAL_PARENTS[:] = [chain]
    return chain


def _journal_note(**fields: object) -> None:
    """Add fields to the END event main() writes for this command (e.g. ``flow``)."""
    _JOURNAL_NOTES.update(fields)


def _journal_warn(exc: BaseException) -> None:
    """Report a journal failure on stderr — once per process, never raising."""
    if _JOURNAL_WARNED:
        return
    _JOURNAL_WARNED.append(True)
    with contextlib.suppress(Exception):
        print(
            f"⚠ journal: not recorded ({_journal_path()}): {_exc_line(exc)}",
            file=sys.stderr,
        )


def _journal_encode(rec: dict[str, object]) -> bytes:
    """One JSON line ≤ JOURNAL_LINE_MAX; shrinks argv/parents, then minimal."""
    for attempt in range(3):
        line = json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n"
        if len(line) <= JOURNAL_LINE_MAX:
            return line.encode()
        if attempt == 0:
            argv = rec.get("argv")
            parents = rec.get("parents")
            rec = {
                **rec,
                "argv": [*(argv[:3] if isinstance(argv, list) else []), "<truncated>"],
                "parents": parents[:2] if isinstance(parents, list) else [],
            }
        else:
            rec = {k: rec.get(k) for k in ("ts", "instance", "event", "pid", "ppid")}
            rec["truncated"] = True
    return (json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def _journal_append(data: bytes) -> None:
    """Append one encoded line: O_APPEND, a single write, 0600; rotate when big.

    Rotation never waits: the writer that finds the file over
    JOURNAL_MAX_BYTES tries ``flock(LOCK_EX|LOCK_NB)`` on its fd — busy means
    another writer is rotating, so it just appends. Holding the lock it
    re-stats, and shifts ``.1`` → ``.2`` and renames the live file to ``.1``
    only while the path still names the file its fd has open (a writer that
    already rotated changed the inode). Plain appends take no lock, so its own
    line, and any racing writer's, lands in ``.1`` or the new file, never
    nowhere.
    """
    path = _journal_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        if os.fstat(fd).st_size >= JOURNAL_MAX_BYTES:
            _journal_rotate(path, fd)
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        os.write(fd, data)
    finally:
        os.close(fd)


def _journal_rotate(path: Path, fd: int) -> None:
    """Rotate `path` if `fd` still names it and no other writer is rotating."""
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return  # another writer holds it: that writer rotates
    try:
        st = os.fstat(fd)
        cur = os.stat(path)
        if st.st_size < JOURNAL_MAX_BYTES or (cur.st_ino, cur.st_dev) != (
            st.st_ino,
            st.st_dev,
        ):
            return
        for i in range(JOURNAL_KEEP, 1, -1):
            with contextlib.suppress(FileNotFoundError):
                os.replace(f"{path}.{i - 1}", f"{path}.{i}")
        os.replace(path, f"{path}.1")
    except OSError:
        return
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)


def _journal_ts() -> str:
    """Local ISO-8601 time with milliseconds and UTC offset, from ONE clock read."""
    now = time.time()
    local = time.localtime(now)
    return (
        time.strftime("%Y-%m-%dT%H:%M:%S", local)
        + f".{int(now * 1000) % 1000:03d}"
        + time.strftime("%z", local)
    )


def _journal(event: str, **fields: object) -> None:
    """Append one redacted event to the journal. Never raises.

    Every event carries who (pid, ppid), how (redacted argv) and the browser
    mode — from ``fields["mode"]`` when the caller knows it, else from the
    lifecycle record. The events in _JOURNAL_CHAIN_EVENTS also carry the
    parent chain — the one `_journaled_dispatch` collected BEFORE the command
    ran; this function never runs ``ps`` (it is called under the registry gate
    and the interaction lease, and from the eval watchdog). String field
    values are redacted again here (URLs → origin), so a caller cannot leak a
    path or query by accident.
    """
    try:
        rec: dict[str, object] = {
            "ts": _journal_ts(),
            "instance": INSTANCE or "default",
            "event": event,
            "pid": os.getpid(),
            "ppid": os.getppid(),
            "argv": _journal_argv(),
        }
        if event in _JOURNAL_CHAIN_EVENTS:
            rec["parents"] = _JOURNAL_PARENTS[0] if _JOURNAL_PARENTS else None
        if "mode" not in fields:
            lrec = _lifecycle_read()
            rec["mode"] = lrec.get("mode") if lrec else None
        for key, value in fields.items():
            rec[key] = (
                _journal_redact(value)
                if isinstance(value, str)
                else value
                if value is None or isinstance(value, (bool, int, float))
                else _journal_redact(value)
            )
        _journal_append(_journal_encode(rec))
    except Exception as exc:  # pylint: disable=broad-exception-caught
        _journal_warn(exc)


def _bring_to_front_skip(mode: str | None, lease_held: bool) -> str | None:
    """Why a raise must NOT happen (``"no-lease"``/``"headless"``), or None. Pure.

    Only the holder of the live headed lease (a guided login Albert started)
    may surface the window, and only while the browser is headed (tp#836).
    """
    if not lease_held:
        return "no-lease"
    if mode != "headed":
        return "headless"
    return None


def _bring_to_front(page: Any, reason: str, port: int | None = None) -> None:
    """Journal a focus-capable ``page.bring_to_front()``, then do it — or skip it.

    Outside a guided login (no headed lease held by this process tree) or in
    a headless browser it is a journaled no-op (``skipped``). Otherwise the
    journal entry is written FIRST so a raise that steals focus is on record
    even when the call itself then fails; the call's own exception propagates
    unchanged — callers keep their existing error handling.
    """
    try:
        origin = _tab_hint(str(getattr(page, "url", "") or ""))
    except Exception:  # pylint: disable=broad-exception-caught
        origin = "<unknown>"
    held = _headed_lease_held()
    mode = _browser_mode(DEFAULT_CDP_PORT if port is None else port) if held else None
    skip = _bring_to_front_skip(mode, held)
    if skip is not None:
        _journal("bring_to_front", command=reason, origin=origin, skipped=skip)
        return
    _journal("bring_to_front", command=reason, origin=origin)
    page.bring_to_front()


def _journal_read_lines(limit: int, event: str | None) -> list[str]:
    """The last `limit` raw journal lines (0 = all), optionally for one event.

    Reads the live file and, when it alone does not hold `limit` matching
    lines, the rotated ``.1``/``.2`` before it — oldest first in the result.
    Lines that are not a JSON object are skipped.
    """
    path = _journal_path()
    files = [path] + [Path(f"{path}.{i}") for i in range(1, JOURNAL_KEEP + 1)]
    picked: list[str] = []
    for f in files:
        try:
            raw = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except FileNotFoundError:
            continue
        chunk = []
        for line in raw:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and (event is None or rec.get("event") == event):
                chunk.append(line)
        picked = chunk + picked
        if limit and len(picked) >= limit:
            break
    return picked[-limit:] if limit else picked


def _journal_format(rec: dict) -> str:
    """One human line for a journal record — every value re-redacted."""
    event = _journal_redact(rec.get("event", "?"), 40)
    phase = rec.get("phase")
    head = f"{event}/{_journal_redact(phase, 10)}" if phase else event
    extras = [
        f"{_journal_redact(k, 40)}={_journal_redact(v, 80)}"
        for k, v in rec.items()
        if k not in _JOURNAL_STD_KEYS and k != "phase"
    ]
    mode = rec.get("mode")
    if mode:
        extras.insert(0, f"mode={_journal_redact(mode, 20)}")
    parents = rec.get("parents") or []
    chain = " < ".join(
        f"{os.path.basename(_journal_redact(p.get('comm', '?'), 100))}"
        f"({_journal_redact(p.get('pid', '?'), 10)})"
        for p in parents
        if isinstance(p, dict)
    )
    argv = rec.get("argv") or []
    argv_s = (
        " ".join(_journal_redact(a, 80) for a in argv) if isinstance(argv, list) else ""
    )
    return (
        f"{_journal_redact(rec.get('ts', '?'), 40)}  {head:<22} "
        f"pid {_journal_redact(rec.get('pid', '?'), 10)}  "
        + ("  ".join(extras) + "  " if extras else "")
        + (f"[{argv_s}]" if argv_s else "")
        + (f"  ← {chain}" if chain else "")
    )


def cmd_journal(lines: int, event: str | None, as_json: bool) -> int:
    """Print the tail of the journal: one human line per event, or raw JSON."""
    if lines < 0:
        return _fail("-n/--lines must be >= 0 (0 = everything)")
    picked = _journal_read_lines(lines, event)
    if not picked:
        print(
            f"(no journal entries{f' for event {event!r}' if event else ''} in "
            f"{_journal_path()})"
        )
        return 0
    for line in picked:
        if as_json:
            print(line)
        else:
            print(_journal_format(json.loads(line)))
    return 0


def _ps_field(pid: int, fmt: str) -> str | None:
    """One ``ps -o <fmt>`` field for PID, stripped; None if the process is gone.

    ``LC_ALL=C`` pins the formatting (notably ``lstart``'s month/day names), so
    a recorded start time stays comparable across locale changes.
    """
    try:
        r = subprocess.run(
            ["ps", "-p", str(pid), "-o", fmt],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() or None


def _proc_lstart(pid: int) -> str | None:
    """The process start time of PID (``ps -o lstart=``), or None if it's gone.

    (pid, start time) is what makes a PID unforgeable: a recycled PID always
    has a later start time than the one the record remembers.
    """
    return _ps_field(pid, "lstart=")


def _proc_command(pid: int) -> str | None:
    """The full command line of PID (``ps -o command=``), or None if it's gone."""
    return _ps_field(pid, "command=")


def _playwright_cache_root() -> Path:
    """Playwright's browser cache dir — the only place our chromium may live."""
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "ms-playwright"
    return Path.home() / ".cache" / "ms-playwright"


def _is_root_command(cmd: str, port: int) -> bool:
    """True if a ``ps`` command line is OUR ROOT browser process on `port`.

    Renderer/GPU/utility children inherit the flags but every one of them
    carries ``--type=<kind>``; only the top-level browser process has none. That
    single negative check separates the one process we may signal from its dozen
    helpers, and the profile-dir check keeps other people's Chromiums out.
    """
    return (
        f"remote-debugging-port={port}" in cmd
        and f"--user-data-dir={PROFILE_DIR}" in cmd
        and "--type=" not in cmd
    )


def _find_root_pids(port: int) -> list[int]:
    """PIDs of every root browser process for our profile on `port` (normally ≤1).

    pgrep on the debug-port flag catches the whole process tree, so each
    candidate is re-checked against its command line (`_is_root_command`). More
    than one hit means two roots on one profile — the corrupted state
    `_launch_guard` refuses to add to.
    """
    try:
        res = subprocess.run(
            ["pgrep", "-f", f"remote-debugging-port={port}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return []
    pids: list[int] = []
    for tok in res.stdout.split():
        if not tok.strip().isdigit():
            continue
        pid = int(tok)
        cmd = _proc_command(pid)
        if cmd and _is_root_command(cmd, port):
            pids.append(pid)
    return sorted(pids)


def _validated_root_pid(rec: dict | None) -> int | None:
    """The record's PID iff it is STILL the exact process the record describes.

    Every one of these must hold: an int PID; the process alive; its ``ps``
    start time identical to the recorded one; a command line that is a root
    browser for the recorded port and our profile; and an executable inside
    Playwright's browser cache. This is the ONLY PID this script ever signals
    directly — a recycled PID fails the start-time check, so we can never
    SIGTERM some unrelated process that inherited the number.
    """
    if not isinstance(rec, dict):
        return None
    pid, want_start, port = (
        rec.get("pid"),
        rec.get("process_start_time"),
        rec.get("port"),
    )
    if not (
        isinstance(pid, int)
        and isinstance(port, int)
        and isinstance(want_start, str)
        and want_start
    ):
        return None
    if _proc_lstart(pid) != want_start:
        return None
    cmd = _proc_command(pid)
    if not cmd or not _is_root_command(cmd, port):
        return None
    if not cmd.split()[0].startswith(str(_playwright_cache_root())):
        return None
    return pid


def _singleton_lock() -> tuple[Path, str | None]:
    """The profile's ``SingletonLock`` path plus its ``<host>-<pid>`` target.

    Chrome creates it as a DANGLING symlink (the target names a host and PID,
    not a real file), so presence must be probed with ``os.path.lexists`` —
    ``Path.exists()`` follows the link and reports False for a lock that is very
    much there. Second element is None when the lock is absent or unreadable.
    """
    lock = PROFILE_DIR / "SingletonLock"
    if not os.path.lexists(lock):
        return lock, None
    try:
        return lock, os.readlink(lock)
    except OSError:
        return lock, None


def _singleton_lock_stale(target: str | None, port: int) -> bool:
    """True if a present ``SingletonLock`` is crash debris, not a live lock.

    Stale when the PID part of the target can't be parsed, the PID is gone, or
    it belongs to something that is demonstrably not our browser. Deliberately
    CONSERVATIVE: a live PID whose command line mentions our profile dir counts
    as a real lock and is never removed — deleting a live lock invites two
    browsers onto one profile, the exact corruption this step exists to prevent.
    """
    pid_part = (target or "").rsplit("-", 1)[-1]
    if not pid_part.isdigit():
        return True
    pid = int(pid_part)
    cmd = _proc_command(pid)
    if cmd is None:
        return True  # nothing alive is holding it
    if str(PROFILE_DIR) in cmd:
        return False  # a live process on our profile: real lock, hands off
    return pid not in _find_root_pids(port)


def _iso_age_s(iso: object) -> float | None:
    """Seconds since a record's ``iso`` timestamp, or None if it won't parse."""
    import datetime as _dt

    if not isinstance(iso, str):
        return None
    try:
        then = _dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S%z")
    except (ValueError, TypeError):
        return None
    return (_dt.datetime.now(_dt.timezone.utc) - then).total_seconds()


def _record_problems(rec: dict, port: int, *, up: bool) -> list[str]:
    """Everything wrong with a PRESENT lifecycle record, relative to reality."""
    problems: list[str] = []
    state = str(rec.get("state", "?"))
    rec_port = rec.get("port")
    if isinstance(rec_port, int) and rec_port != port:
        problems.append(f"record is for port {rec_port}, not the probed port {port}")
    if state in TRANSITIONAL_STATES:
        age = _iso_age_s(rec.get("iso"))
        if age is None:
            problems.append(
                f"record is mid-transition ({state}) with an unparsable "
                f"timestamp {rec.get('iso')!r}"
            )
        elif age > TRANSITION_STALE_S:
            problems.append(
                f"record stuck mid-transition ({state}) for {age / 60:.1f} min — "
                "a transition died; `browser.py down` then `up` resets it"
            )
        return problems
    if state != "running":
        problems.append(f"record has an unknown state {state!r}")
        return problems
    if not up:
        problems.append(
            "record says 'running' but there is no CDP — the browser crashed "
            "or was killed"
        )
    if _validated_root_pid(rec) is None:
        problems.append(
            f"recorded pid {rec.get('pid')} does not validate any more (gone, "
            "restarted, or a different process)"
        )
    live_mode = _browser_mode(port)
    if live_mode is not None and live_mode != rec.get("mode"):
        problems.append(
            f"live browser is {live_mode.upper()} but the record says "
            f"{str(rec.get('mode')).upper()}"
        )
    return problems


def _lifecycle_problems(port: int) -> list[str]:
    """Human-readable list of lifecycle invariant violations; empty = healthy.

    The invariants: at most ONE validated root browser process; zero processes
    only while a transitional state is recorded; and, in state ``running``, a
    record that agrees with the live browser (pid, mode, port, CDP up). Used by
    ``status`` today and by ``doctor`` later.
    """
    rec = _lifecycle_read()
    roots = _find_root_pids(port)
    up = _is_up(port)
    problems: list[str] = []
    if len(roots) > 1:
        pids = ", ".join(str(p) for p in roots)
        problems.append(
            f"{len(roots)} root browser processes on this profile (pids {pids}) — "
            "expected at most one"
        )
    if rec is None:
        if up or roots:
            problems.append(
                "browser is running but there is no lifecycle record (started "
                "outside browser.py, or the record was lost)"
            )
    else:
        problems.extend(_record_problems(rec, port, up=up))
    lock, target = _singleton_lock()
    if not up and os.path.lexists(lock) and _singleton_lock_stale(target, port):
        problems.append(
            f"stale SingletonLock in the profile ({target or 'unreadable'}) — "
            "`browser.py up` clears it"
        )
    return problems


def _cdp_browser_close(port: int, budget_s: float = 5.0) -> bool:
    """Ask the browser to quit itself over CDP (``Browser.close``); True if sent.

    The graceful path: Chrome flushes the profile (cookies, sessions) and
    removes its own SingletonLock, neither of which a signal-based kill gets
    right. A dropped connection while the command is in flight is the EXPECTED
    success case (the browser died before answering), so that counts as sent;
    a timeout counts as NOT sent, so `_shutdown_browser` escalates with its
    budget intact. Raw CDP on the browser-level websocket (`_cdp_ws_call`),
    never Playwright: a Playwright attach waits for every tab and one wedged
    renderer stalls it (tp#693). Registration-free on purpose — `switch`/`down`
    call this while they hold the client gate EXCLUSIVELY, and a second fd
    asking for the same gate shared would deadlock against our own hold (see
    the deadlock rule in the client-coordination section).
    """
    ws_url = _browser_ws_url(port)
    if ws_url is None:
        return False
    res = _cdp_ws_call(ws_url, "Browser.close", None, budget_s)
    return res.status == "ok" or (res.status == "transport-error" and res.sent)


def _wait_for_roots_gone(port: int, timeout_s: float) -> bool:
    """Poll in 0.25 s steps until no root browser process is left; True if gone."""
    deadline = time.monotonic() + timeout_s
    while True:
        if not _find_root_pids(port):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def _clear_lock_after_shutdown(port: int) -> None:
    """Drop a ``SingletonLock`` the stopped browser left behind (best-effort).

    Chrome removes the lock only on a GRACEFUL exit; after a SIGTERM/pkill it
    dangles and the next launch refuses to start ("profile appears to be in
    use"). Give the browser up to 5 s to clean up after itself, then unlink the
    lock ourselves — but only if it is provably stale — and say so on stderr.
    """
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        lock, _target = _singleton_lock()
        if not os.path.lexists(lock):
            return
        time.sleep(0.25)
    lock, target = _singleton_lock()
    if not os.path.lexists(lock):
        return
    if not _singleton_lock_stale(target, port):
        print(
            f"⚠ SingletonLock ({target}) still looks live — left in place.",
            file=sys.stderr,
        )
        return
    try:
        lock.unlink()
        print("  removed the SingletonLock the killed browser left.", file=sys.stderr)
    except OSError as exc:
        print(f"⚠ could not remove {lock}: {exc}", file=sys.stderr)


def _shutdown_browser(port: int, rec: dict | None = None) -> bool:
    """Stop the shared browser, escalating only as far as needed. True if gone.

    Assumes the caller ALREADY wrote a transitional record (``stopping`` /
    ``switching``), so an observer that finds zero processes can tell a
    transition from a crash. Ladder, every step polled instead of slept blindly:

      1. CDP ``Browser.close`` — graceful, flushes the profile, drops the lock.
      2. up to 5 s waiting for every root process to disappear.
      3. ``SIGTERM`` to the ONE validated root PID (`_validated_root_pid` of the
         pre-shutdown record — never a bare PID from a file), then wait until
         10 s total have passed.
      4. ``pkill -f user-data-dir=<profile>`` — pattern-scoped to our profile,
         the fallback for `open`-launched roots whose PID we never captured.
      5. a final ≤5 s poll, plus removal of a leftover SingletonLock.
    """
    rec = _lifecycle_read() if rec is None else rec
    pid = _validated_root_pid(rec)
    start = time.monotonic()
    # Skip the graceful close only on a CONFIRMED down (tp#3206): a busy
    # browser still gets its Browser.close attempt before any signal.
    if _is_up(port) or _cdp_liveness(port, budget_s=6.0) != "down":
        _cdp_browser_close(port)
    if not _wait_for_roots_gone(port, 5.0):
        if pid is not None:
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        remaining = max(0.5, 10.0 - (time.monotonic() - start))
        if not _wait_for_roots_gone(port, remaining):
            # Pattern must NOT start with '-', or BSD pkill parses it as an
            # option ("illegal option -- -"); 'user-data-dir=<profile>' still
            # matches only our browser's processes.
            subprocess.run(["pkill", "-f", f"user-data-dir={PROFILE_DIR}"], check=False)
            _wait_for_roots_gone(port, 5.0)
    gone = not _find_root_pids(port)
    if gone:
        _clear_lock_after_shutdown(port)
    return gone


def _launch_guard(port: int) -> str | None:
    """Reason a relaunch must ABORT, or None when launching is safe.

    Blockers: a surviving root process (a second root on one profile is the
    corruption this step exists to prevent) and a ``SingletonLock`` that is not
    demonstrably stale. A provably stale lock is removed here (crash leftover);
    a dead transitional record is NOT a blocker — it is reported and then
    overwritten by the launch.
    """
    roots = _find_root_pids(port)
    if roots:
        pids = ", ".join(str(p) for p in roots)
        return f"a root browser process for this profile is still alive (pid(s) {pids})"
    if _cdp_liveness(port) == "unresponsive":  # tp#3206: launch only on a down
        return (
            f"CDP on port {port} listens but did not answer within "
            f"{CDP_LIVENESS_BUDGET_S:g}s (busy or wedged, not down)"
        )
    lock, target = _singleton_lock()
    if os.path.lexists(lock):
        if not _singleton_lock_stale(target, port):
            return f"the profile's SingletonLock is held by a live process ({target})"
        try:
            lock.unlink()
            print("removed stale SingletonLock (crash leftover)", file=sys.stderr)
        except OSError as exc:
            return f"the stale SingletonLock {lock} could not be removed: {exc}"
    rec = _lifecycle_read()
    state = str(rec.get("state", "?")) if rec else ""
    if state in TRANSITIONAL_STATES:
        age = _iso_age_s(rec.get("iso") if rec else None)
        if age is None or age > 60:
            print(
                f"overwriting a dead '{state}' lifecycle record "
                "(no browser process is running)",
                file=sys.stderr,
            )
    return None


def _lifecycle_transition(state: str, mode: str, rec: dict | None, port: int) -> dict:
    """Record a ``stopping``/``switching`` transition over the OLD process.

    Carrying the running browser's pid + start time into the transitional record
    keeps the shutdown ladder able to signal a *validated* PID after the record
    has already moved on; the nonce is fresh, one per transition. For
    ``switching``, ``mode`` is the TARGET mode. When the previous record does not
    (or does not any more) describe the live root — a browser started before
    this mechanism existed, or by hand — the pid + start time are re-read from
    the process table here, so the shutdown still gets a validated PID instead
    of falling straight through to ``pkill``.
    """
    pid = _validated_root_pid(rec)
    lstart = rec.get("process_start_time") if rec and pid is not None else None
    if pid is None:
        roots = _find_root_pids(port)
        pid = roots[0] if len(roots) == 1 else None
        lstart = _proc_lstart(pid) if pid is not None else None
    return _lifecycle_write(state, mode, pid=pid, process_start_time=lstart, port=port)


def _record_running(
    port: int, mode: str, pid: int | None = None, nonce: str | None = None
) -> int | None:
    """Write the ``running`` record for the live browser; return its root PID.

    The PID is resolved from the process table rather than trusted: an
    `open`-launched browser never handed us one. The finished record is then
    re-validated (`_validated_root_pid`) so a browser that does not match its
    own record is flagged immediately instead of at the next `down`.
    """
    roots = _find_root_pids(port)
    if pid not in roots:
        pid = roots[0] if roots else None
    lstart = _proc_lstart(pid) if pid is not None else None
    rec = _lifecycle_write(
        "running", mode, pid=pid, process_start_time=lstart, nonce=nonce, port=port
    )
    if pid is None:
        print(
            "⚠ browser is up but no root process matched our profile — "
            "lifecycle record written without a pid.",
            file=sys.stderr,
        )
    elif _validated_root_pid(rec) is None:
        print(
            f"⚠ pid {pid} does not validate against its own lifecycle record; "
            "`browser.py status` will keep reporting it.",
            file=sys.stderr,
        )
    else:
        PID_FILE.write_text(str(pid))  # legacy, for external observers only
    return pid


def _heal_running_record(port: int, mode: str) -> bool:
    """Make the record match an already-running browser; True if it was rewritten.

    Covers the honest cases where a perfectly good browser has a wrong record:
    it predates this mechanism, was started by hand, or the record was lost.
    """
    rec = _lifecycle_read()
    if (
        _validated_root_pid(rec) is not None
        and rec is not None
        and rec.get("state") == "running"
        and rec.get("mode") == mode
        and rec.get("port") == port
    ):
        return False
    _record_running(port, mode)
    return True


DOWNLOAD_DIR = CACHE_DIR / "downloads"
# Profile prefs merged into Default/Preferences before every launch (tp#836):
# permission requests default to "block" (2) — together with
# `--deny-permission-prompts` no permission prompt can appear — and downloads
# land in DOWNLOAD_DIR without a Save dialog. Prefs, not a CDP
# `Browser.setDownloadBehavior`: that one is reset when the CDP session that set
# it detaches (measured on CfT 153), and every Playwright attach sets its own.
# `--disable-notifications` is deliberately NOT used: with it, a plain page
# script probing `Notification`/`navigator.permissions` threw on CfT 153, and
# the block pref + `--deny-permission-prompts` already deny notifications.
_PROFILE_PREFS: tuple[tuple[tuple[str, ...], object], ...] = (
    (("profile", "default_content_setting_values", "notifications"), 2),
    (("profile", "default_content_setting_values", "geolocation"), 2),
    (("profile", "default_content_setting_values", "media_stream_camera"), 2),
    (("profile", "default_content_setting_values", "media_stream_mic"), 2),
    (("download", "prompt_for_download"), False),
    (("download", "directory_upgrade"), True),
)


def _profile_pref_values() -> list[tuple[tuple[str, ...], object]]:
    """Every pref `_apply_profile_prefs` enforces, the download dir included."""
    return [*_PROFILE_PREFS, (("download", "default_directory"), str(DOWNLOAD_DIR))]


def _merge_prefs(data: dict, values: Sequence[tuple[tuple[str, ...], object]]) -> bool:
    """Set each dotted-path pref in `data` (in place); True if anything changed."""
    changed = False
    for path, value in values:
        node = data
        for key in path[:-1]:
            nxt = node.get(key)
            if not isinstance(nxt, dict):
                nxt = {}
                node[key] = nxt
            node = nxt
        if node.get(path[-1]) != value:
            node[path[-1]] = value
            changed = True
    return changed


def _apply_profile_prefs() -> str | None:
    """Merge the native-UI prefs into the profile's Preferences; a problem or None.

    Called only by `_launch_and_record` after `_launch_guard` passed, i.e. while
    no browser runs on this profile, so Chrome cannot rewrite the file under
    us. A Preferences file that is not a JSON object is left untouched (a
    rewrite would lose whatever Chrome keeps there); the caller only warns —
    `--deny-permission-prompts` still blocks every permission prompt.
    """
    prefs = PROFILE_DIR / "Default" / "Preferences"
    try:
        DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
        data: object = (
            json.loads(prefs.read_text(encoding="utf-8")) if prefs.exists() else {}
        )
        if not isinstance(data, dict):
            return f"{prefs} is not a JSON object — left untouched"
        if not _merge_prefs(data, _profile_pref_values()):
            return None
        prefs.parent.mkdir(parents=True, exist_ok=True)
        tmp = _unique_tmp(prefs)
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.chmod(0o600)
        os.replace(tmp, prefs)
    except (OSError, ValueError) as exc:
        return f"{prefs}: {exc}"
    return None


# Proxy auto-config (PAC): a few hosts are reachable only from inside a campus
# network (groups.epfl.ch times out from home), and the Cloudflare-Access-gated
# *.dom42.space hosts answer without Access only from the home LAN. The shared
# browser routes ONLY the hosts listed in `bin/pac_hosts.json` through their
# SOCKS5 proxy (run by `vpn.sh epflproxy` / `ethproxy` / `homeproxy`; the
# broker keeps its own constant copy of the dom42 rule, `broker/pac.py`) and
# every other host DIRECT — no global
# proxy, never $ALL_PROXY. CDP is unaffected: clients connect TO Chrome on
# 127.0.0.1, the PAC only steers Chrome's own outgoing requests. Each rule ends
# in `; DIRECT`, so a stopped proxy degrades to the old direct attempt instead
# of an error page for that host — and nothing else changes at all.
#
# Chrome for Testing 153 IGNORES a `file://` --proxy-pac-url (measured
# 2026-10-09: groups.epfl.ch still timed out direct) and honours an inline
# `data:` URL, so the PAC travels inline. PAC_FILE is the 0600 copy of exactly
# what was passed, for a human to read; Chrome never reads it.
PAC_HOSTS_FILE = Path(__file__).resolve().parent / "pac_hosts.json"
PAC_HOSTS_ENV = "CLAUDE_BROWSER_PAC_HOSTS"
PAC_FILE = CACHE_DIR / "proxy.pac"
PAC_URL_PREFIX = "data:application/x-ns-proxy-autoconfig;base64,"
# A host label, optionally with a leading dot for "this domain and every
# subdomain" (`.epfl.ch`). Lowercase only; the loader lowercases first.
_PAC_HOST_RE = re.compile(
    r"\.?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)
# One proxy directive as Chrome's PAC result grammar spells it. Strict on
# purpose: the value is pasted into JavaScript, and DIRECT is implicit.
_PAC_PROXY_RE = re.compile(
    r"(SOCKS5|SOCKS4|SOCKS|PROXY|HTTPS) ([A-Za-z0-9.-]+):(\d{1,5})"
)


def _pac_hosts_path() -> Path:
    """The host → proxy map in force: $CLAUDE_BROWSER_PAC_HOSTS, else the repo's."""
    override = os.environ.get(PAC_HOSTS_ENV, "").strip()
    return Path(override).expanduser() if override else PAC_HOSTS_FILE


def _parse_pac_hosts(data: object) -> tuple[dict[str, str], list[str]]:
    """Validate a decoded host map; (the valid entries, one problem per bad one)."""
    if not isinstance(data, dict):
        return {}, ["not a JSON object of host → proxy"]
    hosts: dict[str, str] = {}
    problems: list[str] = []
    for raw_host, raw_proxy in data.items():
        host = str(raw_host).strip().lower()
        proxy = raw_proxy.strip() if isinstance(raw_proxy, str) else ""
        m = _PAC_PROXY_RE.fullmatch(proxy)
        if not _PAC_HOST_RE.fullmatch(host):
            problems.append(f"{raw_host!r}: not a host name")
        elif m is None or not 0 < int(m.group(3)) < 65536:
            problems.append(
                f"{raw_host!r}: proxy {raw_proxy!r} is not 'SOCKS5 HOST:PORT'"
            )
        else:
            hosts[host] = proxy
    return hosts, problems


def _load_pac_hosts() -> tuple[dict[str, str], list[str]]:
    """The valid host → proxy entries and every problem (never raises).

    A missing or unreadable file means no PAC at all — the browser then
    launches exactly as before this feature; an invalid entry is skipped
    (that host goes DIRECT) and named. Only the repo's own file may be absent
    silently; a missing $CLAUDE_BROWSER_PAC_HOSTS file is a problem.
    """
    path = _pac_hosts_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, ([] if path == PAC_HOSTS_FILE else [f"{path}: missing"])
    except (OSError, ValueError) as exc:
        return {}, [f"{path}: {exc}"]
    hosts, problems = _parse_pac_hosts(data)
    return hosts, [f"{path}: {p}" for p in problems]


def _render_pac(hosts: Mapping[str, str]) -> str:
    """The PAC script: each listed host via its proxy (then DIRECT), the rest DIRECT.

    Exact hosts are tested before `.domain` suffix rules, each group sorted, so
    the same map always renders the same bytes (the launch flag and `status`
    compare them). Values are JSON-quoted on top of the loader's validation.
    """
    exact = sorted(h for h in hosts if not h.startswith("."))
    suffix = sorted(h for h in hosts if h.startswith("."))
    lines = [
        "function FindProxyForURL(url, host) {",
        "  host = host.toLowerCase();",
    ]
    for h in exact:
        route = json.dumps(f"{hosts[h]}; DIRECT")
        lines.append(f"  if (host === {json.dumps(h)}) return {route};")
    for h in suffix:
        route = json.dumps(f"{hosts[h]}; DIRECT")
        lines.append(
            f"  if (host === {json.dumps(h[1:])} || host.endsWith({json.dumps(h)})) "
            f"return {route};"
        )
    lines += ['  return "DIRECT";', "}", ""]
    return "\n".join(lines)


def _pac_url(pac: str) -> str:
    """The inline ``data:`` URL Chrome accepts for --proxy-pac-url."""
    return PAC_URL_PREFIX + base64.b64encode(pac.encode("utf-8")).decode("ascii")


def _pac_summary(hosts: Mapping[str, str]) -> str:
    """``groups.epfl.ch → SOCKS5 127.0.0.1:1081, …`` (sorted, one line)."""
    return ", ".join(f"{h} → {hosts[h]}" for h in sorted(hosts))


def _proxy_flags() -> list[str]:
    """The launch flag for the PAC (``[]`` without hosts); writes PAC_FILE.

    No host → no flag, so the launch is byte-identical to the pre-PAC one.
    Problems only warn (stderr): a bad entry or an unwritable PAC_FILE must
    never stop the shared browser from coming up.
    """
    hosts, problems = _load_pac_hosts()
    for problem in problems:
        print(f"⚠ proxy PAC: {problem}", file=sys.stderr)
    if not hosts:
        return []
    pac = _render_pac(hosts)
    try:
        PAC_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = _unique_tmp(PAC_FILE)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(pac)
        os.replace(tmp, PAC_FILE)
    except OSError as exc:
        print(f"⚠ proxy PAC: copy not written to {PAC_FILE}: {exc}", file=sys.stderr)
    return [f"--proxy-pac-url={_pac_url(pac)}"]


def _running_pac_url(port: int) -> str | None:
    """The --proxy-pac-url of the running root browser; "" = none, None = unknown."""
    pids = _find_root_pids(port)
    if len(pids) != 1:
        return None
    cmd = _proc_command(pids[0])
    if cmd is None:
        return None
    m = re.search(r"--proxy-pac-url=(\S+)", cmd)
    return m.group(1) if m else ""


def _pac_status_line(port: int) -> str:
    """One ``Proxy PAC:`` line for `status`: the hosts and whether they are live."""
    hosts, problems = _load_pac_hosts()
    warn = f" ⚠ ignored: {'; '.join(problems)}" if problems else ""
    if not hosts:
        return f"Proxy PAC: none configured{warn}"
    if not _is_up(port):
        state = "applied at the next `browser.py up`"
    else:
        running = _running_pac_url(port)
        if running is None:
            state = "running browser unknown"
        elif running == _pac_url(_render_pac(hosts)):
            state = "active; DIRECT when the proxy is down"
        else:
            state = (
                "NOT in the running browser — "
                "`browser.py down` then `browser.py up` applies it"
            )
    return f"Proxy PAC: {_pac_summary(hosts)} ({state}){warn}"


def _launch_and_record(port: int, headless: bool) -> int:  # pylint: disable=too-many-branches
    """Cold-launch the shared browser and record it. Shared by ``up``/``switch``.

    Order matters: `_launch_guard` first (never a second root on one profile),
    then a ``starting`` record BEFORE the launch (so the window in which zero
    processes exist is an explicitly recorded transition), then a ``running``
    record with the validated PID once CDP answers. If CDP never comes up the
    ``starting`` record is deliberately left behind for `status`/`doctor`.
    """
    want = "headless" if headless else "headed"
    reason = _launch_guard(port)
    if reason is not None:
        return _fail(
            f"Refusing to launch a second browser on this profile: {reason}.\n"
            "   Stop the old one first: browser.py down   "
            "(then `browser.py doctor` should certify a clean state)."
        )
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    # Cold start (nothing was running, per _browser_mode): wipe stale tab-restore
    # state so the window opens clean instead of resurrecting every tab from the
    # last session.
    _clear_session_restore()
    binary = _chromium_binary()
    refusal = _keychain_grant_gate(binary)
    if refusal is not None:
        return _fail(f"Not launching: {refusal}")
    # A profile last run by an older Chrome major (tp#2537 B2b): its first start
    # on the pinned build would delete every cookie. Unattended → refuse;
    # attended → full backup + export through the old build now, import below.
    gate = _profile_version_gate(binary)
    if gate.refusal is not None:
        return _fail(f"Not launching: {gate.refusal}")
    migration: CookieMigration | None = None
    if gate.export_with is not None:
        try:
            migration = _cookie_migrate_prepare(gate, PROFILE_DIR)
        except (OSError, RuntimeError) as exc:
            return _fail(
                f"Not launching: the cookie migration {gate.profile_version} → "
                f"{gate.build_version} failed before the start ({_exc_line(exc)}); "
                f"the profile is unchanged. Runbook: {CHROMIUM_BUMP_RUNBOOK}"
            )
    # The canary's drop baseline (tp#2537 B2c): the jar's size before this spawn.
    _cookie_baseline_record()
    flags = [
        f"--user-data-dir={PROFILE_DIR}",
        f"--remote-debugging-port={port}",
        "--no-first-run",
        "--no-default-browser-check",
        "--hide-crash-restore-bubble",
        # No `--remote-allow-origins`: without it Chrome rejects (403) every
        # CDP WebSocket that sends an Origin header, so a web page can never
        # drive this browser. Every consumer (Playwright py/node, websockets
        # in this repo) sends none (tp#836).
        # Native UI: a permission request is denied instead of prompted
        # (notifications/geolocation/camera/mic also default to "block" in the
        # profile prefs, see `_apply_profile_prefs`).
        "--deny-permission-prompts",
        # The window deliberately opens behind the frontmost app and is
        # therefore usually OCCLUDED — macOS then pauses rendering, freezing
        # requestAnimationFrame, which makes Playwright's click actionability
        # wait ("stable" = 2 consecutive rAF frames) time out for EVERY driver
        # (observed 2026-08-19: anthropic-api.py --team-* clicks all timing
        # out). Keep rendering + timers alive while occluded/backgrounded:
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--disable-background-timer-throttling",
        # Lighter agent browser (tp#1759): Playwright's own defaults that do not
        # touch logins — no background fetches, component/default-app/sync
        # services, Translate, Cast, hint downloads or the NTP's Google bar.
        # NOT --renderer-process-limit (site isolation and stability).
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-sync",
        "--disable-features=Translate,MediaRouter,OptimizationHints,NtpOneGoogleBar",
    ]
    if headless:
        # `--headless=new` is the real browser minus the window (full CDP, same
        # profile, same logins). The anti-throttling flags above are kept — with
        # no window they're moot, but harmless, and one mode difference less.
        flags.append("--headless=new")
        user_agent = _headless_user_agent(binary)
        if user_agent:
            flags.append(f"--user-agent={user_agent}")
    # Only the hosts in bin/pac_hosts.json via their SOCKS proxy, all else DIRECT.
    flags.extend(_proxy_flags())
    # The start URL, last: a plain blank page instead of the New Tab Page and
    # its Google widgets (tp#1759); recorded as `via: "startup"` once up.
    flags.append("about:blank")
    pref_problem = _apply_profile_prefs()
    if pref_problem is not None:
        print(f"⚠ profile prefs not applied: {pref_problem}", file=sys.stderr)
    rec = _lifecycle_write("starting", want, port=port)
    # Launch in the background so it never steals focus (see _launch_browser).
    pid = _launch_browser(binary, flags, headless=headless)
    if pid is not None:
        PID_FILE.write_text(str(pid))
    for _ in range(50):  # up to ~10s
        if _is_up(port):
            pid = _record_running(port, want, pid, rec["nonce"])
            _tabstate_record_startup(port)
            migrated = (
                0 if migration is None else _cookie_migrate_finish(port, migration)
            )
            if headless:
                print(
                    f"✓ Shared browser launched HEADLESS "
                    f"(no window; pid {pid or '?'}, CDP http://127.0.0.1:{port}).\n"
                    "  Logins from the profile still apply; a login that needs "
                    "you runs as a guided login: agent-login.py -g <site>.\n"
                    f"  Profile: {PROFILE_DIR}"
                )
            else:
                print(
                    f"✓ Shared browser launched HEADED for the guided login "
                    f"(pid {pid or '?'}, CDP http://127.0.0.1:{port}).\n"
                    f"  Profile: {PROFILE_DIR}"
                )
            return migrated
        time.sleep(0.2)
    if migration is not None:
        print(
            f"❌ the exported cookies were not written back (no CDP); the "
            f"pre-migration backup is {migration.backup} — "
            f"`browser.py cookie-rollback -b {migration.backup}`",
            file=sys.stderr,
        )
    return _fail(
        "Browser started but CDP endpoint never came up — lifecycle record left "
        "in state 'starting' (see `browser.py status`)."
    )


# ---------------------------------------------------------------------------
# Client coordination — layer 1: CDP-client registry, layer 2: interaction lease
# ---------------------------------------------------------------------------
# One browser, many drivers (this script, Playwright MCP, anthropic-api.py,
# openai-team.py). Two advisory flocks under CACHE_DIR keep them out of each
# other's way; because they are flocks, the kernel releases them even when a
# holder is SIGKILLed, so there is no stale-lock class of bug to clean up.
#
#   Layer 1 — the GATE (REGISTRY_GATE). Every attached CDP client holds it
#   SHARED for the whole connection; `switch`/`down` take it EXCLUSIVELY, which
#   by construction waits for every registered client to drain before the
#   browser is touched. The per-client metadata file (CLIENTS_DIR/<nonce>.json,
#   LOCK_EX'd by its owner) turns that anonymous shared lock into a NAMED set:
#   the gate says somebody is attached, the files say who — and a file whose own
#   lock is free belongs to a client that died, i.e. it is debris to reap.
#
#   Layer 2 — the LEASE (INTERACTION_LOCK). Exclusive "I am the one driving
#   focus/input/screenshots right now", taken only around interactive sections.
#   It is the SAME file the consumer CLIs already flock, so they and we
#   serialise against each other.
#
# DEADLOCK RULE: an flock belongs to the open file DESCRIPTION, so a second fd
# in the SAME process conflicts with our own exclusive hold exactly as another
# process would. Any code path that already holds the gate exclusively must
# therefore NEVER register and never take the gate shared — which is why
# `_cdp_browser_close` (called from `switch`/`down` while the gate is held)
# deliberately bypasses `_connect`.

CLIENTS_DIR = CACHE_DIR / "clients"
REGISTRY_GATE = CLIENTS_DIR / ".registry.lock"
# How long a client waits for the gate to become shareable (i.e. for a mode
# switch or a shutdown to finish) before it fails loud instead of attaching.
REGISTRY_SH_WAIT_S = 15.0
# How long `switch`/`down` wait for every registered client to drain.
REGISTRY_EX_WAIT_S = 20.0
# `up` only needs to know that no switch/shutdown is mid-flight — a short wait.
REGISTRY_UP_WAIT_S = 5.0

INTERACTION_LOCK = CACHE_DIR / "interaction.lock"
INTERACTION_WAIT_S = 30.0
INTERACTION_HEARTBEAT_S = 10.0

# What this process is doing, for its registry entry — filled in by main() from
# the chosen subcommand. A one-element list (not a rebindable str) so main can
# set it without a `global` statement.
_PURPOSE: list[str] = []


def _set_purpose(text: str) -> None:
    """Record WHAT this process is doing; reported in its registry entry."""
    _PURPOSE[:] = [text]


def _purpose() -> str:
    """This process's purpose string, or a neutral default if never set."""
    return _PURPOSE[0] if _PURPOSE else "(unspecified)"


def _flock_wait(fd: int, kind: int, wait_s: float) -> bool:
    """Poll for `kind` (LOCK_SH/LOCK_EX) on `fd` in 0.25 s steps; True if held.

    Non-blocking polling rather than a blocking ``flock``: a blocking wait would
    hang a CLI forever behind a wedged holder, while a bounded poll lets every
    caller report WHO is in the way and exit.
    """
    deadline = time.monotonic() + wait_s
    while True:
        try:
            fcntl.flock(fd, kind | fcntl.LOCK_NB)
            return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.25)


def _read_json_dict(path: Path) -> dict | None:
    """Parse a JSON object from `path`, or None if absent/garbage/not an object."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _registry_live_clients(
    dead: list[dict] | None = None, *, prune_stale: bool = True
) -> list[dict]:
    """Every LIVE client registration; reaps the files of dead ones on the way
    (their records go into `dead` when the caller passes a list).

    Liveness is the file's own flock, not its content: a registrant holds
    LOCK_EX on its metadata file for as long as it is attached, so a file we
    CAN lock shared belongs to a process that is gone (crashed, SIGKILLed, or
    exited without releasing) and is unlinked here. That makes the listing
    self-healing — no reaper daemon, no timeout heuristics.

    ``prune_stale=False`` is the read-only scan (dry runs, the reap-idle mode
    probe): a lockable record is skipped as not live, left on disk and NOT
    appended to `dead`.
    """
    live: list[dict] = []
    try:
        paths = sorted(CLIENTS_DIR.glob("*.json"))
    except OSError:
        return live
    for path in paths:
        try:
            fd = os.open(str(path), os.O_RDONLY)
        except OSError:
            continue
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError:
                rec = _read_json_dict(path)  # locked → a live client
                if rec is not None:
                    live.append(rec)
                continue
            fcntl.flock(fd, fcntl.LOCK_UN)
            if not prune_stale:
                continue  # read-only scan: a dead client's debris stays
            if dead is not None and (gone := _read_json_dict(path)) is not None:
                dead.append(gone)
            path.unlink(missing_ok=True)  # lockable → dead client's debris
        finally:
            os.close(fd)
    return live


def _describe_client(rec: dict) -> str:
    """One human line for a registration: tool, pid, purpose, when, age."""
    age = _iso_age_s(rec.get("heartbeat_iso") or rec.get("iso"))
    return (
        f"{rec.get('tool') or '?'} pid {rec.get('pid') or '?'} — "
        f"{rec.get('purpose') or '(unspecified)'} "
        f"(since {rec.get('iso') or '?'}"
        + (f", {age:.0f}s ago)" if age is not None else ")")
    )


# Two fds, the metadata, the gate state and the bookkeeping of one registration:
# splitting them would only scatter one lock-holder's state.
class Registration:  # pylint: disable=too-many-instance-attributes
    """One live client registration (see `_registry_register`); calling it releases.

    Holds the gate SHARED and LOCK_EX on its own metadata file. `update`
    rewrites the metadata in place (the pause protocol of `register-exec`
    records its child's process group and its paused state there);
    `drop_gate`/`retake_gate` let a PAUSED long-lived client stop blocking a
    guided login's exclusive gate while keeping its registration (and so its
    "known client" status for the unregistered-peer check).
    """

    def __init__(  # pylint: disable=too-many-arguments
        self,
        path: Path,
        nonce: str,
        own_fd: int,
        gate_fd: int,
        rec: dict,
    ) -> None:
        self.path = path
        self.nonce = nonce
        self.own_fd = own_fd
        self.gate_fd = gate_fd
        self.rec = rec
        self.gate_held = True
        self.released = False
        self.registered_at = time.monotonic()
        # False for the once-a-minute `sweep-access` pass (tp#1468): a clean
        # pass writes no journal event, so its (un)registration writes none.
        self.journal = True

    def __call__(self) -> None:
        self.release()

    def update(self, **fields: object) -> None:
        """Merge `fields` into our metadata file (never raises).

        Written padded to the old length, then truncated: a concurrent reader
        sees either the old record or the new one plus trailing blanks, both
        valid JSON — never an empty file.
        """
        self.rec.update(fields)
        data = (json.dumps(self.rec) + "\n").encode()
        try:
            old = os.fstat(self.own_fd).st_size
            os.pwrite(self.own_fd, data.ljust(old), 0)
            os.ftruncate(self.own_fd, len(data))
        except OSError as exc:
            print(
                f"⚠ could not update registration {self.path.name}: {exc}",
                file=sys.stderr,
            )

    def drop_gate(self) -> None:
        """Stop holding the gate shared (the registration itself stays live)."""
        if self.gate_held:
            with contextlib.suppress(OSError):
                fcntl.flock(self.gate_fd, fcntl.LOCK_UN)
            self.gate_held = False

    def retake_gate(self, wait_s: float) -> bool:
        """Hold the gate shared again (bounded); True when held."""
        if not self.gate_held:
            self.gate_held = _flock_wait(self.gate_fd, fcntl.LOCK_SH, wait_s)
        return self.gate_held

    def release(self) -> None:
        """Drop the registration: unlink our file, then both locks. Idempotent."""
        if self.released:
            return
        self.released = True
        current = _read_json_dict(self.path)
        if current is not None and current.get("nonce") not in (None, self.nonce):
            print(
                f"⚠ registration {self.path.name} was overwritten by nonce "
                f"{current.get('nonce')} — leaving it alone (not ours to remove).",
                file=sys.stderr,
            )
        else:
            self.path.unlink(missing_ok=True)
        for fd in (self.own_fd, self.gate_fd):
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)
        if not self.journal:
            return
        _journal(
            "unregister",
            client=self.rec.get("tool"),
            client_pid=os.getpid(),
            nonce=self.nonce[:12],
            held_ms=int((time.monotonic() - self.registered_at) * 1000),
        )


def _registry_register(
    tool: str,
    purpose: str,
    port: int,
    wait_s: float = REGISTRY_SH_WAIT_S,
    *,
    journal_purpose: str | None = None,
    extra: dict[str, object] | None = None,
    journal: bool = True,
) -> Registration:
    """Register this process as an attached CDP client; return its `Registration`
    (call it — or its ``release()`` — to unregister).

    Two locks are taken and held until release: the gate SHARED (so `switch`
    and `down` — which need it exclusively — cannot pull the browser out from
    under a live connection) and LOCK_EX on our own metadata file (which is
    both the liveness signal other readers test and the record of who we are).
    The file is created ``O_EXCL`` and locked BEFORE it is written, so the
    window in which a concurrent reaper could mistake it for debris is as small
    as an open() syscall.

    Fails loud (exit) when the gate cannot be shared within `wait_s`
    (default REGISTRY_SH_WAIT_S; `close` passes what is left of its deadline):
    that means a mode switch or a shutdown is mid-flight, and attaching anyway
    is exactly the race this layer exists to prevent. Refuses with exit 2 while
    a guided login's maintenance record is live and this process does not
    carry its owner token ($CLAUDE_BROWSER_MAINTENANCE): the guided login owns
    the browser for its duration. `journal` False: no register/unregister
    journal events (the periodic `sweep-access` pass, tp#1468).
    """
    CLIENTS_DIR.mkdir(parents=True, exist_ok=True)
    gate_fd = os.open(str(REGISTRY_GATE), os.O_RDWR | os.O_CREAT, 0o600)
    if not _flock_wait(gate_fd, fcntl.LOCK_SH, wait_s):
        os.close(gate_fd)
        sys.exit(
            "❌ Cannot attach to the shared browser: it is being switched or "
            f"stopped right now (waited {wait_s:.0f}s for the client "
            "gate).\n   Retry in a moment; `browser.py status` shows the "
            "lifecycle state."
        )
    maint = _maint_live()
    owner = _maint_owner() if maint is not None else False
    if maint is not None and not owner:
        _gate_release(gate_fd)
        _journal("register_refused", client=tool, site=maint.get("site"))
        print(_maint_refusal(maint), file=sys.stderr)
        sys.exit(BUSY_RC)
    nonce = uuid.uuid4().hex
    while True:
        path = CLIENTS_DIR / f"{nonce}.json"
        try:
            own_fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            break
        except FileExistsError:
            nonce = uuid.uuid4().hex  # a 128-bit collision, humoured anyway
        except OSError as exc:
            _gate_release(gate_fd)
            sys.exit(f"❌ Cannot register a CDP client in {CLIENTS_DIR}: {exc}")
    fcntl.flock(own_fd, fcntl.LOCK_EX)  # uncontended by construction
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    rec: dict[str, object] = {
        "nonce": nonce,
        "pid": os.getpid(),
        "pid_start_time": _proc_lstart(os.getpid()),
        "tool": tool,
        "purpose": purpose,
        "port": port,
        "iso": now,
        "heartbeat_iso": now,
    }
    rec.update(extra or {})
    if owner:
        # A guided login's own client: never paused by its own transaction.
        rec["maintenance"] = os.environ.get(MAINTENANCE_ENV, "")
    os.pwrite(own_fd, (json.dumps(rec) + "\n").encode(), 0)
    reg = Registration(path, nonce, own_fd, gate_fd, rec)
    reg.journal = journal
    if journal:
        _journal(
            "register",
            client=tool,
            client_pid=os.getpid(),
            nonce=nonce[:12],
            purpose=purpose if journal_purpose is None else journal_purpose,
            port=port,
        )
    return reg


def _gate_acquire(kind: int, wait_s: float) -> int | None:
    """Hold the registry gate (`kind` = LOCK_SH/LOCK_EX); its fd, or None.

    NEVER call this from a path that already holds the gate exclusively — see
    the deadlock rule above. Silent on failure: the caller words the refusal,
    which differs per command (`switch` aborts, `down` warns and proceeds).
    """
    CLIENTS_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(REGISTRY_GATE), os.O_RDWR | os.O_CREAT, 0o600)
    if _flock_wait(fd, kind, wait_s):
        return fd
    os.close(fd)
    return None


def _gate_release(fd: int) -> None:
    """Drop a gate hold: unlock, then close. Fully guarded."""
    with contextlib.suppress(OSError):
        fcntl.flock(fd, fcntl.LOCK_UN)
    with contextlib.suppress(OSError):
        os.close(fd)


def _gate_busy(action: str, hint: str = "", wait_s: float = REGISTRY_EX_WAIT_S) -> str:
    """The "clients are still attached" refusal for `action`, naming them.

    `hint` is appended to the closing "Let them finish, then retry" line — the
    command's override, when it has one (`down` passes its `-f/--force`).
    `wait_s` is how long the caller really waited for the gate (a preflight
    revert waits PREFLIGHT_GATE_WAIT_S, not REGISTRY_EX_WAIT_S).
    """
    lines = [f"   still attached: {line}" for line in _registry_client_lines()]
    return (
        f"Cannot {action}: registered CDP client(s) did not drain within "
        f"{wait_s:.0f}s.\n"
        + (
            "\n".join(lines)
            or "   (no registration file left — see `browser.py clients`)"
        )
        + f"\n   Let them finish, then retry{hint}."
    )


def _registry_client_lines() -> list[str]:
    """One `_describe_client` line per live registration."""
    return [_describe_client(r) for r in _registry_live_clients()]


def _remote_port(name: str) -> int | None:
    """The REMOTE port of an lsof TCP name (``l:p->r:p``); None if it has none.

    lsof prints ``127.0.0.1:52345->127.0.0.1:9222`` (IPv6 as
    ``[::1]:52345->[::1]:9222``); the port after the LAST colon of the part
    after ``->`` is the peer's. A listening socket (no ``->``) has no peer.
    """
    _, sep, remote = name.partition("->")
    port = remote.rpartition(":")[2] if sep else ""
    return int(port) if port.isdigit() else None


def _established_cdp_clients(port: int) -> list[tuple[int, str]] | None:
    """(pid, command) for every process with an ESTABLISHED connection TO `port`.

    ``lsof -F`` prints one field per line, letter-prefixed (``p<pid>``,
    ``c<command>``, ``f<fd>``, ``n<local->remote>``), grouped per process —
    which is why the parse is a tiny state machine. ``-iTCP:<port>`` matches
    the port on EITHER end, so only a connection whose REMOTE port is `port`
    counts, and only while something LISTENS on `port` (a listener-less name
    in the same lsof run): an unrelated outgoing connection that merely got
    `port` as its local (ephemeral) port is not a CDP client (tp#905) — and
    neither is its loopback peer, whose remote port is then `port` but whose
    port nobody listens on — nor the browser's own accepting side (local port
    = `port`). The browser is also filtered out by its
    ``--user-data-dir=<our profile>`` command line, as is this process.
    None when the look FAILED (tp#3013): lsof missing, an OSError or a
    timeout, or empty output while the browser is up — its own LISTEN socket
    always matches, so silence then means lsof saw nothing (no permission, a
    broken binary), not "nobody is attached". Empty output while the browser
    is down is a plain [] (nothing listens, nothing to attach to). Callers
    MUST treat None as CANNOT VERIFY (see `_unknown_cdp_clients`).
    """
    try:  # a missing lsof is a FileNotFoundError (an OSError) here
        res = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:ESTABLISHED,LISTEN", "-Fpcn"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if not res.stdout.strip():
        # [] only on a CONFIRMED down; a busy endpoint is unverifiable (tp#3206).
        if _is_up(port) or _cdp_liveness(port, budget_s=2.0) != "down":
            return None
        return []
    commands: dict[int, str] = {}
    clients: set[int] = set()
    listening = False
    pid: int | None = None
    for line in res.stdout.splitlines():
        tag, value = line[:1], line[1:].strip()
        if tag == "p":
            pid = int(value) if value.isdigit() else None
        elif pid is None:
            continue
        elif tag == "c":
            commands[pid] = value
        elif tag == "n" and "->" not in value:
            listening = listening or value.rpartition(":")[2] == str(port)
        elif tag == "n" and _remote_port(value) == port:
            clients.add(pid)
    found: list[tuple[int, str]] = []
    for client in (clients - {os.getpid()}) if listening else set():
        cmd = _proc_command(client) or commands.get(client, "")
        if f"--user-data-dir={PROFILE_DIR}" not in cmd:
            found.append((client, cmd))
    return sorted(found)


def _proc_ppid(pid: int) -> int | None:
    """The parent PID of `pid`, or None when the process is gone."""
    out = _ps_field(pid, "ppid=")
    return int(out) if out and out.isdigit() else None


def _pid_or_ancestor_registered(pid: int, known: set[object]) -> bool:
    """True if `pid` or any ancestor (≤15 hops) is a registered client PID.

    A ``register-exec`` wrapper records the pid of the child it spawned, but
    the actual CDP socket may belong to a GRANDchild (npx → node for the
    Playwright MCP server), so a connection counts as registered when any
    process on its ancestry chain is.
    """
    for _ in range(15):
        if pid in known:
            return True
        parent = _proc_ppid(pid)
        if parent is None or parent <= 1:
            return False
        pid = parent
    return False


def _unknown_cdp_clients(
    port: int, *, prune_stale: bool = True
) -> list[tuple[int, str]] | None:
    """Attached CDP clients that are NOT registered; None if unverifiable.

    Compares the kernel's view (lsof) with the registry. ``None`` means the
    comparison could not be MADE at all (lsof missing or failed, see
    `_established_cdp_clients`) — fail-closed callers must treat that like
    "unknown clients present", never like "none". A connection is "known"
    when its pid OR an ancestor is registered (see
    `_pid_or_ancestor_registered`). ``prune_stale=False`` scans the registry
    read-only (see `_registry_live_clients`).
    """
    established = _established_cdp_clients(port)
    if established is None:
        return None
    known = {rec.get("pid") for rec in _registry_live_clients(prune_stale=prune_stale)}
    return [
        (pid, cmd)
        for pid, cmd in established
        if not _pid_or_ancestor_registered(pid, known)
    ]


def _unknown_clients_verdict(port: int) -> str | None:
    """Why stopping/switching the browser is unsafe, or None when it is safe.

    Fail-closed by design: an unregistered established CDP connection means
    somebody we cannot coordinate with is driving the browser — and so does
    being unable to LOOK. Both are reported; what to do about it is the
    caller's call (`switch` refuses, `down` only warns).
    """
    unknown = _unknown_cdp_clients(port)
    if unknown is None:
        return "cannot verify who is attached to the CDP port (lsof missing or failed)"
    if unknown:
        listing = "\n".join(f"     pid {pid}: {cmd}" for pid, cmd in unknown)
        return f"{len(unknown)} unregistered CDP client(s) attached:\n{listing}"
    return None


def _lease_record(base: dict) -> bytes:
    """The lease's one-line JSON record: `base` plus a FRESH ``heartbeat_iso``."""
    stamped = {**base, "heartbeat_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    return (json.dumps(stamped) + "\n").encode()


def _lease_write(fd: int, base: dict) -> None:
    """Replace the lease file's content with a freshly stamped record."""
    os.ftruncate(fd, 0)
    os.pwrite(fd, _lease_record(base), 0)


def _lease_heartbeat(fd: int, base: dict, stop: threading.Event) -> None:
    """Refresh the lease's ``heartbeat_iso`` until `stop` is set (daemon thread).

    A heartbeat proves the holder is not merely *alive* but still working — the
    flock alone cannot say that. The interval is read from
    INTERACTION_HEARTBEAT_S on every pass (so a test can shrink it), and any
    write error ends the thread quietly: the lock, not the file content, is the
    actual mutex.
    """
    while not stop.wait(INTERACTION_HEARTBEAT_S):
        try:
            _lease_write(fd, base)
        except OSError:
            return


def _lease_holder(fd: int) -> str:
    """Whatever the lease file says about its holder, for diagnostics only."""
    try:
        return os.pread(fd, 4096, 0).decode("utf-8", "replace").strip()
    except OSError:
        return ""


@contextlib.contextmanager
def _interaction_lease(
    purpose: str, wait_s: float = INTERACTION_WAIT_S
) -> Iterator[str]:
    """Hold the exclusive INTERACTION lease for the block; yield the owner nonce.

    Layer 2 of the coordination: the gate only says "somebody is attached",
    this says "I am the one driving focus, input and screenshots right now".
    It locks the SAME file the consumer CLIs (anthropic-api.py, openai-team.py)
    already lock, so all of them serialise; they write a plain
    ``pid purpose timestamp`` line and we write JSON, and NEITHER side parses
    the other's — the flock is the contract, the content is diagnostics, so any
    format is tolerated when reporting a holder.

    LOCK ORDERING (never invert): the gate is taken FIRST (in `_connect`, via
    the registration) and the lease SECOND. `switch`/`down` take the gate
    exclusively and never take the lease, so no cycle can form.

    On timeout: fail loud naming the holder — never proceed into a browser
    somebody else is clicking. On release: stop the heartbeat, then
    compare-before-release (a foreign nonce means somebody wrote the file
    WITHOUT the lock, which flock should make impossible — so it is reported,
    loudly, instead of silently overwritten).

    REENTRANCY: a parent that already holds this lock and then shells
    ``browser.py login <site>`` (anthropic-api.py's --download-csv does) would
    deadlock the child against its own parent. Such a parent exports
    ``CLAUDE_BROWSER_LEASE_HELD=1``; the child then yields without locking —
    the parent's flock is the exclusion, exactly as before this lease existed.
    """
    if os.environ.get("CLAUDE_BROWSER_LEASE_HELD") == "1":
        yield "inherited"  # parent's flock is the real exclusion
        return
    INTERACTION_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(INTERACTION_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    if not _flock_wait(fd, fcntl.LOCK_EX, wait_s):
        holder = _lease_holder(fd) or "<unknown holder>"
        os.close(fd)
        sys.exit(
            f"❌ Another browser interaction holds the lease: {holder}\n"
            f"   Waited {wait_s:.0f}s. Retry later (lease: {INTERACTION_LOCK})."
        )
    nonce = uuid.uuid4().hex
    base = {
        "pid": os.getpid(),
        "pid_start_time": _proc_lstart(os.getpid()),
        "nonce": nonce,
        "purpose": purpose,
        "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    _lease_write(fd, base)
    stop = threading.Event()
    beat = threading.Thread(
        target=_lease_heartbeat,
        args=(fd, base, stop),
        name="browser-lease-heartbeat",
        daemon=True,
    )
    beat.start()
    try:
        yield nonce
    finally:
        stop.set()
        beat.join(timeout=2.0)
        current = _read_json_dict(INTERACTION_LOCK)
        if current is not None and current.get("nonce") not in (None, nonce):
            print(
                f"⚠ the interaction lease was rewritten by nonce "
                f"{current.get('nonce')} while we held it — somebody is writing "
                f"{INTERACTION_LOCK} without taking the lock.",
                file=sys.stderr,
            )
        with contextlib.suppress(OSError):
            os.ftruncate(fd, 0)
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


# ---------------------------------------------------------------------------
# Headless by default — desired mode, maintenance record, preflight revert (tp#836)
# ---------------------------------------------------------------------------
# THE INVARIANT: the shared browser runs HEADLESS unless a live guided-login
# MAINTENANCE RECORD of mode A exists. Only a guided login Albert starts himself
# (`agent-login.py -g SITE` → `browser.py assisted-login SITE`) writes that
# record; mode B (remote viewer) keeps the browser headless, mode A (fallback)
# switches headed for the login and back. With no window there is nothing that
# can take focus, be raised or pop native UI.
#
#   * DESIRED_MODE_FILE records the mode `up` launches in. It is always
#     "headless" (absent = headless); any other value is reported and ignored.
#   * MAINTENANCE_FILE {owner_nonce, pid, pid_start_time, site, mode A|B, state
#     preparing|active|succeeded, owned_targets, paused, watchdog_pid,
#     watchdog_start_time, started,
#     heartbeat} — ONE record, the single source of truth for "a guided login
#     owns the browser". Phase 2's headed lease IS this record with mode A
#     (a record without a mode is mode A). Refreshed every 10 s. It is LIVE
#     while the owner pid is alive with the recorded start time (no pid
#     reuse), unless the heartbeat is older than 120 s (a hung owner; a Mac
#     asleep for less than that keeps it). The owner exports its nonce as
#     $CLAUDE_BROWSER_MAINTENANCE, so its own `browser.py` children (switch
#     headed, login SITE, open -N, logged-in …) are recognised as the owner.
#   * While a record is live, a NEW client registration without that nonce
#     refuses (exit 2): the guided login owns the browser (see `_maintenance`).
#   * Every connecting command first reverts a headed browser that has NO
#     live mode-A record (`_preflight`), before it takes the registry gate
#     itself. A revert that fails only warns: the command proceeds and the next
#     command tries again (a lock-out of every agent is worse than a headed
#     minute).

DESIRED_MODE_FILE = CACHE_DIR / "desired-mode.json"
MAINTENANCE_FILE = CACHE_DIR / "maintenance.json"
# Serialises take/heartbeat/update/release of the record (never held for long).
MAINTENANCE_LOCK = CACHE_DIR / ".maintenance.lock"
MAINTENANCE_ENV = "CLAUDE_BROWSER_MAINTENANCE"
MAINTENANCE_HEARTBEAT_S = 10.0
# A live owner pid keeps the record; only a heartbeat older than this (a hung
# owner) ends it. Generous on purpose: a Mac asleep for a minute must not cost
# Albert his guided-login window.
MAINTENANCE_HUNG_S = 120.0
# Exit code of a login that needs Albert (same meaning as the broker's 4).
NEEDS_ALBERT_RC = 4
# Set to "1" by the guided login's own probes. Since tp#845 every `logged-in`
# check runs in a fresh owned background tab anyway, so it no longer changes
# anything; kept so older callers that set it stay valid.
PROBE_BACKGROUND_ENV = "CLAUDE_BROWSER_PROBE_BACKGROUND"
# Exit code while a guided login owns the browser (EX_TEMPFAIL): "busy, retry
# later" — never "not logged in" (2), so checks skip instead of logging in.
BUSY_RC = 75
# Exit code of a CDP endpoint that listens but did not answer within the
# liveness budget (tp#3206): busy or overloaded, NOT down — never restarted.
# Distinct from BUSY_RC, whose consumers reword it as "a guided login".
UNRESPONSIVE_RC = 76
# Exit codes of a `login`/`logged-in` whose LoginDeadline fired (tp#843): 124 =
# timed out, every tab it owned confirmed closed (agent-login retries a login
# once, after a failed check); 125 = timed out, tab cleanup NOT confirmed (no
# retry — see the journal, event owned_target). Never 75 (callers would skip
# it silently), 4 (would send Albert to -g) or 2 (reads as "not logged in").
LOGIN_TIMEOUT_RC = 124
LOGIN_TIMEOUT_DIRTY_RC = 125
# How long a preflight revert waits for registered clients to drain.
PREFLIGHT_GATE_WAIT_S = 5.0
# The maintenance record's `purpose`: a guided login (the default — records
# without the field are guided logins), or the short lease-less headless revert
# (`_revert_tx`; record site REVERT_SITE, mode B: it never allows headed).
GUIDED_PURPOSE = "guided-login"
REVERT_PURPOSE = "revert"
REVERT_SITE = "revert"
# The "until ~HH:MM" a caller refused during a revert sees, and how long a
# revert waits for ANOTHER process's revert in flight before standing down.
REVERT_UNTIL_S = 120.0
REVERT_WAIT_S = 30.0
# Commands that never drive the browser over CDP, plus the lifecycle commands
# that handle the mode themselves: no preflight revert for them.
_PREFLIGHT_SKIP_CMDS = frozenset(
    {
        "up",
        "status",
        "journal",
        "down",
        "switch",
        "clients",
        "login-log",
        "store-creds",
        "forget-creds",
        "cscs-store-creds",
        "cscs-forget-creds",
        "broker-sites",
        # Recovery tools: they must work in exactly the state a revert is for.
        "doctor",
        "cookie-rollback",
        "close-hung",
        "close",
        "reap-owned",
        "reap",
        "maintenance-watchdog",
        # Raw CDP only (tp#1109): they never attach Playwright.
        "tabs",
        "keep",
        "reap-idle",
        # The periodic team-cookie sweep (tp#1468): never switches or
        # relaunches a browser, raw CDP only.
        "sweep-access",
    }
)


class HeadedLeaseError(RuntimeError):
    """The maintenance record (headed lease) cannot be taken (see the message)."""


class HeadedLeaseBusy(HeadedLeaseError):
    """Another live guided login holds the maintenance record (or is taking it)."""


def _unique_tmp(path: Path) -> Path:
    """A sibling temp path no other process, thread or call can pick."""
    tag = f"{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}"
    return path.with_name(f".{path.name}.{tag}.tmp")


def _json_write_atomic(path: Path, data: dict) -> None:
    """Write `data` as JSON to `path` via a unique sibling tmp + ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = _unique_tmp(path)
    tmp.write_text(json.dumps(data) + "\n", encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, path)


def _desired_mode_state() -> str:
    """What the desired-mode file says, for `doctor`/`status` (never raises)."""
    if not DESIRED_MODE_FILE.exists():
        return "headless (no file — the default)"
    data = _read_json_dict(DESIRED_MODE_FILE)
    mode = data.get("mode") if data else None
    if mode == "headless":
        return "headless"
    return f"{mode!r} is not allowed — treated as headless"


def _desired_mode() -> str:
    """The mode `up` launches in: always ``"headless"`` (tp#836).

    Headed exists only inside a live mode-A maintenance record, so nothing
    persistent can ask for it; a stray value in the file is reported by
    `doctor`, not obeyed.
    """
    return "headless"


def _desired_mode_write() -> None:
    """Persist ``{"mode": "headless"}``; a write failure only warns."""
    try:
        _json_write_atomic(DESIRED_MODE_FILE, {"mode": "headless"})
    except OSError as exc:
        print(f"⚠ could not write {DESIRED_MODE_FILE}: {exc}", file=sys.stderr)


def _pid_alive(pid: int) -> bool:
    """True while `pid` exists (signal 0; EPERM = exists, another user's)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True  # EPERM, or cannot tell: never declare an owner dead on a hiccup
    return True


def _headed_lease_state(rec: dict | None, now: float | None = None) -> str:
    """``live``, or why not: ``none``, ``invalid``, ``hung owner``,
    ``dead pid`` or ``pid reused`` — the liveness rule of the maintenance record.

    The owner pid decides: alive with the recorded start time = LIVE, whatever
    the heartbeat's age (a Mac asleep for 40 s is not a dead owner) — unless the
    heartbeat is older than MAINTENANCE_HUNG_S (a hung owner). A recycled pid
    always has a later start time. When ``ps`` cannot read the start time of a
    live pid (timeout, failure) the answer is unknown, i.e. LIVE: a ``ps``
    hiccup must never revert a guided login's window.
    """
    if rec is None:
        return "none"
    pid, beat = rec.get("pid"), rec.get("heartbeat")
    pid_ok = isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
    fields_ok = bool(rec.get("owner_nonce")) and bool(rec.get("pid_start_time"))
    if not (pid_ok and fields_ok and isinstance(beat, (int, float))):
        return "invalid"
    assert isinstance(pid, int) and isinstance(beat, (int, float))  # for mypy
    age = (time.time() if now is None else now) - float(beat)
    if age > MAINTENANCE_HUNG_S:
        return "hung owner"
    if not _pid_alive(pid):
        return "dead pid"
    lstart = _proc_lstart(pid)
    if lstart is not None and lstart != rec.get("pid_start_time"):
        return "pid reused"
    return "live"


def _maint_mode(rec: dict) -> str:
    """``"B"`` (remote viewer, headless) or ``"A"`` (window) — no mode = A."""
    return "B" if rec.get("mode") == "B" else "A"


def _maint_live() -> dict | None:
    """The live maintenance record (any mode), or None."""
    rec = _read_json_dict(MAINTENANCE_FILE)
    return rec if _headed_lease_state(rec) == "live" else None


def _headed_lease_live() -> dict | None:
    """The live maintenance record of mode A (the "headed lease"), or None."""
    rec = _maint_live()
    return rec if rec is not None and _maint_mode(rec) == "A" else None


def _maint_owner() -> bool:
    """True when THIS process tree owns the live maintenance record (any mode).

    The owner exports its nonce in $CLAUDE_BROWSER_MAINTENANCE; a child sees
    the same value, a stranger does not know it. No TTY or other heuristics.
    """
    nonce = os.environ.get(MAINTENANCE_ENV, "")
    if not nonce:
        return False
    rec = _maint_live()
    return rec is not None and rec.get("owner_nonce") == nonce


def _headed_lease_held() -> bool:
    """True when THIS process tree owns the live record AND it is mode A."""
    return _maint_owner() and _headed_lease_live() is not None


def _headed_lease_describe() -> str:
    """One line on the maintenance record, for `status`/`doctor`/the journal."""
    rec = _read_json_dict(MAINTENANCE_FILE)
    state = _headed_lease_state(rec)
    if rec is None:
        return "none"
    who = (
        f"site {rec.get('site')!s}, mode {_maint_mode(rec)}, pid {rec.get('pid')!s}, "
        f"since {rec.get('started')!s}"
    )
    return f"{state} ({who})"


def _maint_refusal(rec: dict) -> str:
    """The refusal a registrant without the owner token gets while `rec` lives
    (first line machine-stable: ``busy: guided login for SITE in progress``, or
    ``busy: headless revert in progress`` for a revert transaction)."""
    until = rec.get("until")
    when = (
        time.strftime("%H:%M", time.localtime(float(until)))
        if isinstance(until, (int, float)) and not isinstance(until, bool)
        else "?"
    )
    if rec.get("purpose") == REVERT_PURPOSE:
        return (
            f"busy: headless revert in progress (until ~{when})\n"
            f"   browser.py (pid {rec.get('pid')!s}) is switching a headed browser "
            "without a guided-login lease back to headless; retry in a few "
            f"seconds (exit {BUSY_RC} = busy, not logged out)."
        )
    return (
        f"busy: guided login for {rec.get('site')!s} in progress (until ~{when})\n"
        f"   The guided login (agent-login.py -g {rec.get('site')!s}, mode "
        f"{_maint_mode(rec)}, pid {rec.get('pid')!s}) owns the shared browser; "
        f"retry after it ends (exit {BUSY_RC} = busy, not logged out)."
    )


def _maint_blocks(force_maintenance: bool) -> str | None:
    """Why `down`/`switch` must not touch the browser now, or None.

    A live guided login owns the browser: only its own process tree (the owner
    token) may switch it; everybody else needs ``-F/--force-maintenance``.
    """
    rec = _maint_live()
    if rec is None or force_maintenance or _maint_owner():
        return None
    return (
        _maint_refusal(rec)
        + "\n   -F/--force-maintenance overrides (the guided login loses its browser)."
    )


@contextlib.contextmanager
def _maint_locked(wait_s: float = 5.0) -> Iterator[bool]:
    """Hold MAINTENANCE_LOCK for the block; yields False when it timed out."""
    MAINTENANCE_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(MAINTENANCE_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        yield _flock_wait(fd, fcntl.LOCK_EX, wait_s)
    finally:
        os.close(fd)  # closing the fd drops its flock


def _maint_update(nonce: str, **fields: object) -> bool:
    """Merge `fields` (+ a fresh heartbeat) into the record iff it is ours.

    Compare-before-write under the lock: a record that names another owner (or
    is gone) is never written — a heartbeat or an update never resurrects a
    record. Returns True when written. OSError propagates (the heartbeat
    thread retries; other callers warn).
    """
    with _maint_locked(2.0) as ok:
        if not ok:
            return False
        cur = _read_json_dict(MAINTENANCE_FILE)
        if cur is None or cur.get("owner_nonce") != nonce:
            return False
        _json_write_atomic(
            MAINTENANCE_FILE, {**cur, **fields, "heartbeat": time.time()}
        )
        return True


def _headed_lease_heartbeat(nonce: str, stop: threading.Event) -> None:
    """Refresh the record's heartbeat every MAINTENANCE_HEARTBEAT_S (daemon thread).

    Stops once the record names another owner (or is gone). An OSError (full
    disk, a transient EIO) is logged once and retried on the next beat: giving
    up would make a live guided login look hung.
    """
    warned = False
    while not stop.wait(MAINTENANCE_HEARTBEAT_S):
        try:
            cur = _read_json_dict(MAINTENANCE_FILE)
            if cur is None or cur.get("owner_nonce") != nonce:
                return
            _maint_update(nonce)
        except OSError as exc:
            if not warned:
                print(
                    f"⚠ maintenance-record heartbeat failed (retrying): {exc}",
                    file=sys.stderr,
                )
                warned = True


@contextlib.contextmanager
def _maint_record(  # pylint: disable=too-many-arguments
    site: str,
    mode: str = "A",
    state: str = "active",
    *,
    purpose: str = GUIDED_PURPOSE,
    until_s: float | None = None,
    port: int | None = None,
) -> Iterator[str]:
    """Hold the MAINTENANCE RECORD for the block; yield the owner nonce.

    Refuses (`HeadedLeaseBusy`) while another live record exists. Sets
    $CLAUDE_BROWSER_MAINTENANCE for the block so this process's `browser.py`
    children are the owner; restores it on exit. Release is
    compare-before-release: the file is removed only while it still carries
    our nonce. The record alone — `_maintenance` is the full transaction.
    `purpose` says what owns the browser (``guided-login``, or ``revert`` for
    `_revert_tx`); `until_s` sets the "until ~HH:MM" a refused caller sees
    (default GUIDED_TOTAL_S); `port` is the CDP port the transaction acts on
    (the stale-record backstop runs its recovery against that port).
    """
    with _maint_locked(5.0) as ok:
        if not ok:
            raise HeadedLeaseBusy("another process is taking the maintenance record")
        current = _read_json_dict(MAINTENANCE_FILE)
        if _headed_lease_state(current) == "live" and current is not None:
            if current.get("purpose") == REVERT_PURPOSE:
                raise HeadedLeaseBusy(
                    f"a headless revert is in progress (pid {current.get('pid')}) "
                    "— retry in a few seconds"
                )
            raise HeadedLeaseBusy(
                f"a guided login already owns the browser (site "
                f"{current.get('site')}, mode {_maint_mode(current)}, pid "
                f"{current.get('pid')})"
            )
        nonce = uuid.uuid4().hex
        lstart = _proc_lstart(os.getpid())
        if not lstart:
            raise HeadedLeaseError(
                "cannot read this process's start time (`ps -o lstart=` failed); "
                "the maintenance record needs it to rule out pid reuse — retry"
            )
        base = {
            "owner_nonce": nonce,
            "pid": os.getpid(),
            "pid_start_time": lstart,
            "site": site,
            "mode": "B" if mode == "B" else "A",
            "state": state,
            "owned_targets": [],
            "paused": [],
            "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "until": time.time() + (GUIDED_TOTAL_S if until_s is None else until_s),
            "purpose": purpose,
        }
        if port is not None:
            base["port"] = port
        _json_write_atomic(MAINTENANCE_FILE, {**base, "heartbeat": time.time()})
    _journal(
        "headed_lease", phase="start", site=site, mode=base["mode"], purpose=purpose
    )
    old_env = os.environ.get(MAINTENANCE_ENV)
    os.environ[MAINTENANCE_ENV] = nonce
    stop = threading.Event()
    beat = threading.Thread(
        target=_headed_lease_heartbeat,
        args=(nonce, stop),
        name="browser-maintenance-heartbeat",
        daemon=True,
    )
    beat.start()
    try:
        yield nonce
    finally:
        stop.set()
        beat.join(timeout=3.0)
        if old_env is None:
            os.environ.pop(MAINTENANCE_ENV, None)
        else:
            os.environ[MAINTENANCE_ENV] = old_env
        _headed_lease_release(nonce)
        _journal("headed_lease", phase="end", site=site)


def _headed_lease(site: str) -> contextlib.AbstractContextManager[str]:
    """The mode-A maintenance record alone (Phase 2's "headed lease")."""
    return _maint_record(site, "A")


def _headed_lease_release(nonce: str) -> None:
    """Remove the record iff it still carries `nonce` (under the lock)."""
    try:
        with _maint_locked(5.0):
            cur = _read_json_dict(MAINTENANCE_FILE)
            if cur is not None and cur.get("owner_nonce") == nonce:
                MAINTENANCE_FILE.unlink(missing_ok=True)
            elif cur is not None:
                print(
                    f"⚠ the maintenance record was rewritten by owner "
                    f"{str(cur.get('owner_nonce'))[:8]} while we held it — left in "
                    f"place ({MAINTENANCE_FILE}).",
                    file=sys.stderr,
                )
    except OSError as exc:
        print(f"⚠ could not release the maintenance record: {exc}", file=sys.stderr)


def _preflight_action(cmd: str, mode: str | None, lease_live: bool) -> str | None:
    """``"revert"`` when `cmd` must first switch a lease-less headed browser
    back to headless; else None. Pure — the decision `_preflight` acts on."""
    if cmd in _PREFLIGHT_SKIP_CMDS or mode != "headed" or lease_live:
        return None
    return "revert"


def _revert_in_flight(port: int) -> bool:
    """Wait (bounded by REVERT_WAIT_S) for ANOTHER process's revert transaction;
    True when it ended and left nothing headed to revert.

    Only a live record of purpose ``revert`` is waited for — a guided login's
    record is its owner's business (our own transaction then gets BUSY and
    stands down). Two commands whose preflights race therefore run ONE
    revert: the second waits for the first instead of starting its own.
    """
    rec = _maint_live()
    if rec is None or rec.get("purpose") != REVERT_PURPOSE:
        return False
    nonce = rec.get("owner_nonce")
    _journal("revert_wait", owner_pid=rec.get("pid"))
    deadline = time.monotonic() + REVERT_WAIT_S
    while time.monotonic() < deadline:
        cur = _maint_live()
        if cur is None or cur.get("owner_nonce") != nonce:
            return _browser_mode(port) != "headed"
        time.sleep(0.2)
    return False


def _revert_headed(port: int, why: str) -> int:
    """Switch a headed browser that has no live lease back to headless.

    Journaled as ``revert_headed`` (start + end with the exit code). Runs the
    revert as a short maintenance transaction (`_revert_tx`: registered
    long-lived clients are paused so the exclusive gate is free, then
    `cmd_switch` with a short gate wait — never `--force`). A revert another
    process is running already is waited for (`_revert_in_flight`), not
    repeated. BUSY_RC = another maintenance record lives: nothing was
    touched (an ℹ️ line names who owns the browser).
    """
    print(
        f"⚠ the shared browser is HEADED without a live guided-login lease — "
        f"reverting to headless before {why} …",
        file=sys.stderr,
    )
    _journal(
        "revert_headed", phase="start", trigger=why, lease=_headed_lease_describe()
    )
    if _revert_in_flight(port):
        print("✓ another process reverted it meanwhile.", file=sys.stderr)
        rc = 0
    else:
        rc = _revert_tx(port, gate_wait_s=PREFLIGHT_GATE_WAIT_S)
    if rc == BUSY_RC:
        rec = _maint_live()
        owner = _maint_refusal(rec).splitlines()[0] if rec else "busy"
        print(f"ℹ️  not reverting now — {owner}", file=sys.stderr)
    _journal("revert_headed", phase="end", trigger=why, result=rc)
    return rc


@contextlib.contextmanager
def _stdout_to_stderr() -> Iterator[None]:
    """Route stdout — Python's AND fd 1, so child processes too — to stderr.

    A preflight revert must never print into the triggering command's stdout:
    consumers parse it (`slack-session` JSON, `token`, `open -N`'s target=).
    """
    sys.stdout.flush()
    saved = os.dup(1)
    try:
        os.dup2(2, 1)
        with contextlib.redirect_stdout(sys.stderr):
            yield
    finally:
        with contextlib.suppress(Exception):
            sys.stderr.flush()
        os.dup2(saved, 1)
        os.close(saved)


def _preflight(cmd: str, port: int) -> None:
    """Revert a lease-less headed browser before `cmd` works — best effort.

    Runs in `main` before the command takes the registry gate or any lease,
    so the revert's exclusive gate cannot deadlock against this process.
    Everything it prints goes to stderr. It never blocks the command: a fresh
    transition (another up/switch/down in flight) skips the revert, and a
    revert that fails is one ❌ line + a ``revert_failed`` journal event, then
    the command runs anyway — the next command enforces the invariant again.
    A revert that finds another maintenance record (a guided login, or a
    revert it waited for in vain) is skipped (``revert_skipped``, reason
    ``busy``) and the command proceeds; the preflight itself never exits 75
    (the command's own registration may, while that record lives).
    """
    if cmd in _PREFLIGHT_SKIP_CMDS:
        return
    mode = _browser_mode(port)
    if mode != "headed":
        return
    if _preflight_action(cmd, mode, _headed_lease_live() is not None) is None:
        return
    busy = _fresh_transition(_lifecycle_read())
    if busy is not None:
        _journal("revert_skipped", reason=f"transition:{busy}", trigger=cmd)
        return
    _journal_parent_chain()  # before the gate is taken (no ps under the gate)
    with _stdout_to_stderr():
        rc = _revert_headed(port, f"`{cmd}`")
    if rc == BUSY_RC:
        _journal("revert_skipped", reason="busy", trigger=cmd)
        return
    if rc != 0:
        reason = f"switch headless exit {rc}"
        _journal("revert_failed", trigger=cmd, reason=reason)
        print(
            f"❌ headed without lease — revert failed: {reason}; run browser.py "
            "switch headless",
            file=sys.stderr,
        )


def cmd_up(port: int, headless: bool = True) -> int:  # pylint: disable=unused-argument
    """Launch the shared browser HEADLESS if not already running (idempotent).

    ``headless`` is accepted for compatibility (``up -H``) and ignored: `up`
    always launches in the desired mode, which is always headless (tp#836).
    A running HEADED browser is fine only inside a live headed lease (a guided
    login); without one it is switched back to headless here. When the running
    mode matches, the lifecycle record is healed to describe the live process.

    A COLD launch takes the client gate shared for its duration, so it cannot
    slip into the middle of a `switch`/`down` window and race the relaunch that
    switch is about to do itself. The already-up branch needs no gate — it
    touches no process.

    Local Network privacy (tp#1663): a launchd context (`_launch_context`)
    never cold-starts the browser — BUSY_RC, the next interactive caller starts
    it. An interactive `up` that finds a running browser started by launchd
    (`_browser_launchd_rooted`) relaunches it from here
    (`_relaunch_from_terminal`), so it inherits the terminal's grant. An
    instance in `LAUNCHD_START_INSTANCES` (only `private`, tp#3307) needs no
    LAN: launchd may cold-start it and a terminal `up` reuses it as it is.
    """
    want = _desired_mode()
    _desired_mode_write()
    running = _browser_mode(port)
    if running is not None:
        return _up_running(port, running, want)
    if _cdp_liveness(port) == "unresponsive":  # tp#3206: never launch over it
        print(_unresponsive_line(port), file=sys.stderr)
        return UNRESPONSIVE_RC
    reason = _launch_context()
    if reason is not None and not _launchd_start_allowed():
        return _launchd_refusal(reason)
    gate = _gate_acquire(fcntl.LOCK_SH, REGISTRY_UP_WAIT_S)
    if gate is None:
        return _fail(
            "Not launching: a mode switch or shutdown is in progress (waited "
            f"{REGISTRY_UP_WAIT_S:.0f}s for the client gate). Retry in a moment; "
            "`browser.py status` shows the lifecycle state."
        )
    try:
        return _launch_and_record(port, want == "headless")
    finally:
        _gate_release(gate)


def _up_running(port: int, running: str, want: str) -> int:
    """`cmd_up` when a browser is already up: revert, relaunch or reuse it."""
    if running != want:
        live = _headed_lease_live()
        if live is not None:
            print(
                f"✓ Shared browser up, HEADED inside a guided login (site "
                f"{live.get('site')}, pid {live.get('pid')}); it returns to "
                f"headless when that login ends (CDP http://127.0.0.1:{port})."
            )
            return 0
        return _revert_headed(port, "`up`")
    healed = _heal_running_record(port, running)
    rooted = _browser_launchd_rooted(port)
    lan_free = _launchd_start_allowed()  # needs no LAN: keep it (tp#3307)
    if rooted is not None and not lan_free and _launch_context() is None:
        return _relaunch_from_terminal(port, rooted)
    print(
        f"✓ Shared browser already up, {running.upper()} "
        f"(CDP http://127.0.0.1:{port})."
        + (" (lifecycle record refreshed)" if healed else "")
    )
    if rooted is not None and not lan_free:
        print(
            f"⚠ it has no Local Network access ({rooted}); a terminal "
            "`browser.py up` relaunches it (tp#1663).",
            file=sys.stderr,
        )
    return 0


def _relaunch_from_terminal(port: int, why: str) -> int:
    """Stop the launchd-started browser and relaunch it from this terminal.

    The same short maintenance transaction as the headless revert
    (`_revert_tx` with ``relaunch``): registered long-lived clients are paused
    so the exclusive gate is free, then stop + relaunch on the SAME profile
    (every login persists). A relaunch that fails while the browser is still
    up keeps `up`'s contract (exit 0, it IS up) with one ❌ line; a browser
    left down returns the failure.
    """
    print(
        f"⚠ the shared browser has no Local Network access ({why}) — relaunching "
        "it from this terminal (same profile, logins persist) …",
        file=sys.stderr,
    )
    _journal("relaunch_launchd", phase="start", reason=why)
    rc = _revert_tx(port, gate_wait_s=PREFLIGHT_GATE_WAIT_S, relaunch=True)
    _journal("relaunch_launchd", phase="end", result=rc)
    if rc == 0:
        return 0
    if _browser_mode(port) is None and _cdp_liveness(port) == "unresponsive":
        print(_unresponsive_line(port), file=sys.stderr)
        return UNRESPONSIVE_RC
    if _browser_mode(port) is not None:
        print(
            f"❌ relaunch not done (exit {rc}); the browser stays up WITHOUT LAN "
            "access — retry `browser.py up` from a terminal, or "
            "`browser.py down -f` then `browser.py up`.",
            file=sys.stderr,
        )
        return 0
    return rc


def _no_mode_refusal(port: int, down_msg: str) -> int:
    """`switch` found no running mode: `UNRESPONSIVE_RC` with the
    UNRESPONSIVE line when CDP listens but does not answer (tp#3206), else
    `down_msg` (exit 1) — only a confirmed down is reported as down."""
    if _cdp_liveness(port) == "unresponsive":
        print(_unresponsive_line(port), file=sys.stderr)
        return UNRESPONSIVE_RC
    return _fail(down_msg)


def _switch_recheck(
    port: int, target: str, revert: bool, relaunch: bool = False
) -> int | None:
    """The re-check `cmd_switch` runs once it HOLDS the gate; an exit code when
    the switch must not happen any more, else None.

    While we waited, a guided login may have taken the lease (a preflight
    revert then stands down: ``revert_skipped``), another switch may have
    reached `target` already, or the browser may have gone down. A
    ``relaunch`` proceeds in `target` mode only while the browser is still
    launchd-rooted.
    """
    if revert and _headed_lease_live() is not None:
        _journal("revert_skipped", reason="lease")
        print("✓ a guided login took the headed lease meanwhile — not reverting.")
        return 0
    live = _browser_mode(port)
    if live is None:
        return _no_mode_refusal(
            port, "Nothing to switch — the shared browser went down meanwhile."
        )
    if live == target and relaunch:
        if _browser_launchd_rooted(port) is not None:
            return None
        print("✓ Shared browser relaunched from a terminal meanwhile.")
        return 0
    if live == target:
        print(f"✓ Shared browser already {target.upper()} (switched meanwhile).")
        return 0
    return None


def _switch_unknown_refusal(verdict: str) -> str:
    """`switch`'s refusal while unregistered CDP clients are attached."""
    return (
        f"Switch aborted — {verdict}\n"
        "   Stop the attached client(s) (or install lsof so they can be "
        "identified), then retry — or re-run with --force to switch anyway "
        "(any attached client WILL lose its connection)."
    )


HEADED_REFUSAL = (
    "❌ headed mode only inside a guided login: agent-login.py -g <site>\n"
    "   (the shared browser stays headless; `switch headed` needs the live "
    "headed lease that guided login holds)."
)


def cmd_switch(  # pylint: disable=too-many-arguments
    port: int,
    target: str,
    force: bool = False,
    gate_wait_s: float | None = None,
    *,
    revert: bool = False,
    force_maintenance: bool = False,
    relaunch: bool = False,
) -> int:
    """Switch the running browser between headed and headless, transactionally.

    ``switch headed`` is allowed ONLY to the holder of the live headed lease
    (`_headed_lease_held`, i.e. a guided login and its children); anybody
    else gets exit 2 and the guided-login hint. ``switch headless`` is always
    allowed — it is also what the preflight revert runs (``revert=True``).

    The mode is RE-READ once the gate is held: a waiting switch whose target
    another switch already reached does nothing, and a preflight revert stands
    down (journal ``revert_skipped``) when a guided login took the lease
    meanwhile — a revert queued behind the gate never kills a guided window.

    The mode is fixed at launch, so switching means stop + relaunch — on the
    SAME profile, so every login survives (they live in the profile, not the
    process). Each phase is recorded (``switching`` → ``starting`` → ``running``)
    and the relaunch is refused while the old root process or its SingletonLock
    is still around, so a failed switch leaves ONE state to inspect instead of
    two browsers fighting over one profile.

    Before ANY of that, the client gate is taken exclusively — which waits for
    every registered CDP client to drain — and the port is checked for clients
    nobody registered. An unknown client (or the inability to look, i.e. no
    lsof) makes an automatic switch FAIL CLOSED: killing a browser out from
    under a driver we cannot coordinate with is the interference this layer
    exists to prevent. ``--force`` is the deliberate override; the relaunch
    itself must NOT re-acquire the gate (deadlock rule), so `_launch_and_record`
    is called directly here while we still hold it.

    ``relaunch`` (only via `_relaunch_from_terminal`'s transaction) stops and
    relaunches a browser already in `target` mode that a launchd job started,
    so the new one inherits this terminal's Local Network grant (tp#1663).
    """
    # Each of the exits is a distinct, named refusal (down / already in that
    # mode / unknown CDP client / stale lock / no lease …) that callers read off
    # stdout; funnelling them through one return would hide which one refused.
    # The same holds for the branches deciding between them.
    # pylint: disable=too-many-return-statements,too-many-branches
    if target == "headed" and not _headed_lease_held():
        print(HEADED_REFUSAL, file=sys.stderr)
        return 2
    blocked = _maint_blocks(force_maintenance)
    if blocked is not None:
        print(blocked, file=sys.stderr)
        return BUSY_RC
    reason = _launch_context()
    if reason is not None:
        # A switch relaunches: from a launchd context the new browser would
        # have no LAN (tp#1663). Leave it to the next interactive caller.
        return _launchd_refusal(reason, "switch")
    if target == "headless":
        _desired_mode_write()
    live = _browser_mode(port)
    if live is None:
        return _no_mode_refusal(
            port,
            "Nothing to switch — the shared browser is down. Run: "
            f"{_instance_prefix(INSTANCE)}browser.py up",
        )
    if live == target and not relaunch:
        healed = _heal_running_record(port, live)
        print(
            f"✓ Shared browser already in {target.upper()} mode "
            f"(CDP http://127.0.0.1:{port})."
            + (" (lifecycle record refreshed)" if healed else "")
        )
        return 0
    if (
        target == "headless"
        and not revert
        and not _maint_owner()
        and _maint_live() is None
    ):
        # Headed without a lease: the same short transaction as the preflight
        # revert, so a registered long-lived client cannot hold the gate.
        rc = _revert_tx(port, force=force, gate_wait_s=gate_wait_s)
        if rc == BUSY_RC and (rec := _maint_live()) is not None:
            print(_maint_refusal(rec), file=sys.stderr)
        return rc
    wait_s = REGISTRY_EX_WAIT_S if gate_wait_s is None else gate_wait_s
    gate = _gate_acquire(fcntl.LOCK_EX, wait_s)
    if gate is None:
        return _fail(_gate_busy(f"switch to {target.upper()}", wait_s=wait_s))
    try:
        settled = _switch_recheck(port, target, revert, relaunch)
        if settled is not None:
            return settled
        verdict = _unknown_clients_verdict(port)
        if verdict is not None and not force:
            return _fail(_switch_unknown_refusal(verdict))
        if verdict is not None:
            print(f"⚠ --force: switching anyway — {verdict}", file=sys.stderr)
        switching = _lifecycle_transition("switching", target, _lifecycle_read(), port)
        print(
            f"Relaunching {target.upper()} from this terminal (stopping the browser)…"
            if relaunch
            else f"Switching {live.upper()} → {target.upper()} (stopping the browser)…"
        )
        if not _shutdown_browser(port, switching):
            survivors = ", ".join(str(p) for p in _find_root_pids(port)) or "unknown"
            return _fail(
                f"Switch aborted: the browser did NOT stop (pid(s) {survivors} "
                "still alive). The lifecycle record is left in state 'switching' "
                "— see `browser.py status`."
            )
        rc = _launch_and_record(port, target == "headless")
        if rc != 0:
            return rc
    finally:
        _gate_release(gate)
    print(
        f"✓ Relaunched {target.upper()} from this terminal."
        if relaunch
        else f"✓ Switched to {target.upper()}."
    )
    return 0


def _print_lifecycle(port: int) -> None:
    """Print the lifecycle record summary plus every invariant violation."""
    rec = _lifecycle_read()
    if rec is None:
        print("Lifecycle: no record (cleanly down, or never started by browser.py)")
    else:
        pid = rec.get("pid")
        print(
            f"Lifecycle: {rec.get('state', '?')} / {rec.get('mode', '?')} / "
            f"pid {pid if pid is not None else '-'} (since {rec.get('iso', '?')})"
        )
    for problem in _lifecycle_problems(port):
        print(f"  ⚠ {problem}")
    print(f"Desired mode: {_desired_mode_state()}")
    print(f"Headed lease: {_headed_lease_describe()}")
    print(_pac_status_line(port))


PROBE_MARKS = {"unresponsive": "  ⚠ unresponsive", "indeterminate": "  ? indeterminate"}


def cmd_status_availability(port: int) -> int:
    """`status -a`: ONE JSON object ``{"state", "mode"}`` for machine callers
    (agent-login). Exit 0 up, 1 down, 76 (`UNRESPONSIVE_RC`) unresponsive. No
    tab listing, no registration, no lifecycle read or action (tp#3206)."""
    state = _cdp_liveness(port)
    mode = _browser_mode(port) if state == "up" else None
    print(json.dumps({"state": state, "mode": mode}))
    return {"up": 0, "down": 1}.get(state, UNRESPONSIVE_RC)


def cmd_status(port: int, full_urls: bool = False, probe: bool = False) -> int:
    """Print CDP health, browser version, open tabs, and the lifecycle state.

    Tab lines show origins only (`_tab_line`): this output lands in logs and
    LLM transcripts, and an in-flight OAuth/magic-link tab carries its code or
    token in the path/query (tp#365). ``full_urls`` is the human opt-in.
    ``probe`` adds `_probe_targets`' verdict to each tab line (registered as a
    client for the probe's lifetime); without it `status` stays HTTP-only.
    A CDP endpoint that listens but does not answer within the liveness
    budget is UNRESPONSIVE (exit 76), never reported down (tp#3206); the
    lifecycle checks are skipped then — they need CDP and would call it a crash.
    """
    state = _cdp_liveness(port)
    if state == "unresponsive":
        print(_unresponsive_line(port))
        return UNRESPONSIVE_RC
    ver = _cdp_get(port, "/json/version") if state == "up" else None
    if state == "down":
        print(
            f"✗ Shared browser is DOWN (no CDP on http://localhost:{port}). "
            f"Run: {_instance_prefix(INSTANCE)}browser.py up"
        )
        _print_lifecycle(port)
        return 1
    if not isinstance(ver, dict):  # answered the liveness probe, then not
        print(_unresponsive_line(port))
        return UNRESPONSIVE_RC
    if probe:
        return _cmd_status_probe(port, full_urls)
    mode = _browser_mode(port) or "?"
    print(f"✓ Up — {ver.get('Browser')} ({mode}) | CDP http://localhost:{port}")
    tabs = _cdp_get(port, "/json/list")
    tab_list = tabs if isinstance(tabs, list) else []
    pages = [t for t in tab_list if isinstance(t, dict) and t.get("type") == "page"]
    print(f"  {len(pages)} tab(s):")
    for t in pages:
        print(_tab_line(t, full_urls))
    _print_lifecycle(port)
    return 0


def _cmd_status_probe(port: int, full_urls: bool) -> int:
    """`status -p`: the tab list with a responsiveness mark per tab. Called
    by `cmd_status` once the browser answered (down/unresponsive report there)."""
    release = _registry_register("browser.py", _purpose(), port)
    try:
        report = _probe_targets(port)
    finally:
        release()
    ver = _cdp_get(port, "/json/version")
    browser_name = ver.get("Browser") if isinstance(ver, dict) else "?"
    mode = _browser_mode(port) or "?"
    print(f"✓ Up — {browser_name} ({mode}) | CDP http://localhost:{port}")
    if report.indeterminate:
        print(f"  probe indeterminate: {report.indeterminate}")
        _print_lifecycle(port)
        return 1
    print(f"  {len(report.targets)} tab(s), probed:")
    for t in report.targets:
        line = _tab_line({"url": t.url, "title": t.title}, full_urls)
        print(line + PROBE_MARKS.get(t.outcome, ""))
    hung = report.with_outcome("unresponsive")
    if hung:
        print(
            f"  ⚠ {len(hung)} tab(s) answer no CDP command — they block every "
            "Playwright attach (open/eval/doctor/login). Remedy: "
            "`browser.py close-hung`."
        )
    _print_lifecycle(port)
    return 0


def _confirm(prompt: str) -> bool:
    """Ask yes/no on the TTY; False on no TTY, EOF or anything but y/yes."""
    if not sys.stdin.isatty():
        return False
    try:
        answer = input(prompt)
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes")


def cmd_close_hung(port: int, assume_yes: bool = False) -> int:
    """Close the tabs whose renderer answers no CDP command — only after asking.

    Contract: closes only tabs that failed THREE consecutive CDP probes (the
    listing probe, a re-probe, and a final re-probe AFTER confirmation, with
    an unchanged URL); a responsive tab is never a candidate. Never automatic —
    `open`/`eval`/`doctor` only NAME such a tab. Registered as a client and
    holding the interaction lease (gate-then-lease order) for the whole run.
    Exit 0 when nothing was hung or every approved candidate was closed or
    recovered; 1 on an indeterminate probe, a declined prompt, or a failed close.
    """
    if not _is_up(port):
        return _fail("Shared browser is down — nothing to close.")
    release = _registry_register("browser.py", _purpose(), port)
    try:
        with _interaction_lease("close-hung"):
            return _close_hung_locked(port, assume_yes)
    finally:
        release()


def _close_hung_locked(port: int, assume_yes: bool) -> int:
    """`close-hung` body; the caller holds the registration and the lease."""
    first = _probe_targets(port)
    if first.indeterminate:
        return _fail(f"probe indeterminate: {first.indeterminate} — closed nothing.")
    unsure = first.with_outcome("indeterminate")
    if unsure:
        print(f"? {len(unsure)} tab(s) could not be probed (left alone).")
    hung1 = first.with_outcome("unresponsive")
    if not hung1:
        print(f"✓ No unresponsive tab ({len(first.targets)} probed).")
        return 0
    second = _probe_targets(port, only_ids=[t.target_id for t in hung1])
    if second.indeterminate:
        return _fail(f"probe indeterminate: {second.indeterminate} — closed nothing.")
    urls1 = {t.target_id: t.url for t in hung1}
    cands = [
        t
        for t in second.with_outcome("unresponsive")
        if urls1.get(t.target_id) == t.url
    ]
    if not cands:
        print(f"✓ The {len(hung1)} unresponsive tab(s) recovered on a re-probe.")
        return 0
    print(f"{len(cands)} tab(s) failed two consecutive CDP probes:")
    for t in cands:
        print(f"   - {t.label()}")
    if not assume_yes and not _confirm("Close them? [y/N] "):
        print("Nothing closed (not confirmed; -y/--yes skips the question).")
        return 1
    return _close_approved(port, cands)


def _close_approved(port: int, cands: list[TargetProbe]) -> int:
    """Probe #3 on the approved tabs; close each one that is STILL wedged.

    A tab closes only when it is still ``unresponsive`` with an unchanged URL;
    a recovered, changed or vanished one is skipped and said so. 1 on an
    indeterminate probe or a failed close.
    """
    third = _probe_targets(port, only_ids=[t.target_id for t in cands])
    if third.indeterminate:
        return _fail(f"probe indeterminate: {third.indeterminate} — closed nothing.")
    now = {t.target_id: t for t in third.targets}
    failed = 0
    for t in cands:
        cur = now.get(t.target_id)
        if cur is None or cur.outcome == "gone":
            print(f"   skipped (already gone): {t.label()}")
        elif cur.outcome == "responsive":
            print(f"   skipped (recovered): {t.label()}")
        elif cur.outcome != "unresponsive":
            print(f"   skipped (probe indeterminate): {t.label()}")
            failed += 1
        elif cur.url != t.url:
            print(f"   skipped (changed): {t.label()}")
        elif _cdp_close_target(port, t.target_id):
            print(f"✓ closed: {t.label()}")
        else:
            print(f"❌ close failed: {t.label()}", file=sys.stderr)
            failed += 1
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# close — a caller closes the tabs it OWNS (tp#786)
# ---------------------------------------------------------------------------
# `close-hung` picks its victims by heuristic, so they may belong to anyone:
# three probes plus a confirmation. `close -i` closes only target ids the
# caller was handed by `open -N` — proof of ownership, not a heuristic. The URL
# mode (exact match sans query/fragment, http(s) only) exists for cleaning up
# legacy litter by hand; tools never use it. Both re-read the tab list under
# the interaction lease right before each close, never close the last page
# (tp#317), and run under ONE monotonic deadline over raw CDP, so a wedged
# foreign tab cannot stall them. Unregistered clients take no lease, so the
# re-check is best-effort against them. `close -i` on ids the CALLER owns
# (tab state: opened by `open` with the caller's exact opener identity; or its
# live owned-tab ledger) skips the lease wait (tp#1765): no login drives them.


def _close_refusal(url: str) -> str | None:
    """Why `close URL` refuses `url` (non-http(s), no hostname), or None."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "unparseable URL"
    if parts.scheme not in ("http", "https"):
        return "not an http(s) URL"
    if not host:
        return "no hostname"
    return None


def _close_matches(pages: Sequence[dict], urls: Sequence[str]) -> list[dict]:
    """The page targets whose URL equals one of `urls` after `_strip_query`."""
    wanted = {_strip_query(u) for u in urls}
    return [
        t
        for t in pages
        if t.get("type") == "page"
        and isinstance(t.get("url"), str)
        and _strip_query(t["url"]) in wanted
    ]


def _close_list_pages(port: int, left: Callable[[], float]) -> list[dict] | None:
    """The current page targets, read within what is left; None if unreadable."""
    listing = _cdp_get(port, "/json/list", timeout=max(0.01, min(2.0, left())))
    if not isinstance(listing, list):
        return None
    return [t for t in listing if isinstance(t, dict) and t.get("type") == "page"]


# One parameter per `close` flag; bundling them would only move the list.
def cmd_close(  # pylint: disable=too-many-arguments
    port: int,
    urls: Sequence[str] | None,
    ids: Sequence[str] | None,
    *,
    dry_run: bool = False,
    wait_s: float = CLOSE_WAIT_S,
    deadline_s: float = CLOSE_DEADLINE_S,
) -> int:
    """Close the tabs named by target id (`ids`) or by exact URL (`urls`).

    Order: validate the URLs, then the registration, then the interaction
    lease (gate → lease, the existing lock order), all under one monotonic
    deadline (`deadline_s`); the lease wait is ``min(wait_s, left)``. A lease
    timeout exits 1 with nothing closed (`_interaction_lease` raises
    SystemExit; the registration is released in the ``finally``). Id mode
    skips the lease when the caller owns every id (`_caller_owns_all`,
    tp#1765); the re-check and the keep-alive stay. Exit codes: see the
    `close` help.
    """
    deadline = time.monotonic() + deadline_s

    def left() -> float:
        return max(0.0, deadline - time.monotonic())

    urls, ids = list(urls or []), list(ids or [])
    for u in urls:
        why = _close_refusal(u)
        if why:
            return _fail(
                f"refusing to close by URL {_tab_hint(u)}: {why} — closed nothing."
            )
    if not _is_up(port):
        print("✓ Shared browser is down — nothing to close.")
        return 0
    release = _registry_register("browser.py", _purpose(), port, wait_s=left())
    try:
        if not urls and _caller_owns_all(ids):
            # tp#1765: nobody else drives the caller's own tab — no lease wait.
            return _close_locked(port, urls, ids, dry_run, left)
        with _interaction_lease("close", wait_s=min(wait_s, left())):
            return _close_locked(port, urls, ids, dry_run, left)
    finally:
        release()


def _lstart_epoch(lstart: str | None) -> float | None:
    """`_proc_lstart`'s ``Fri Nov  6 09:50:21 2026`` (``LC_ALL=C``) as epoch s."""
    try:
        parsed = time.strptime(" ".join((lstart or "").split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return time.mktime(parsed)


def _opened_by_caller(entry: object, me: dict[str, object]) -> bool:
    """True when tab-state `entry` was made by `open` from exactly the caller.

    The whole recorded opener (session, cwd, pid, tool) must equal
    `_opener_identity()` here, and the opener pid must have started no later
    than the tab was created (a recycled pid starts after it)."""
    if not isinstance(entry, dict) or entry.get("via") != "open":
        return False
    pid, created = me.get("pid"), entry.get("created")
    if entry.get("opener") != me or not isinstance(pid, int) or pid <= 1:
        return False
    if not isinstance(created, (int, float)) or isinstance(created, bool):
        return False
    started = _lstart_epoch(_proc_lstart(pid))
    return started is not None and started <= created


def _caller_ledger_tids() -> set[str]:
    """Target ids in the LIVE owned-tab ledgers of this process's parent (the
    caller), resolved strictly: stem pid, recorded pid and liveness."""
    ppid, found = os.getppid(), set[str]()
    directory = _owned_dir()
    if ppid <= 1 or not directory.is_dir():
        return found
    for stem in _ledger_stems(directory):
        path = directory / f"{stem}.json"
        if _stem_pid(stem) != ppid or not path.exists():
            continue
        rec = _read_json_dict(path)
        if not rec or rec.get("pid") != ppid or _owner_state(path) != "live":
            continue
        for entry in rec.get("entries") or []:
            if isinstance(entry, dict) and isinstance(entry.get("tid"), str):
                found.add(entry["tid"])
    return found


def _caller_owns_all(ids: Sequence[str]) -> bool:
    """`close -i`: does the caller own EVERY id — opened by it via `open`
    (tab state, `_opened_by_caller`) or in its live owned-tab ledger? Anything
    unreadable or unrecorded is False (then `close` takes the lease)."""
    if not ids:
        return False
    try:
        targets = _tabstate_read()["targets"]
    except (TabStateError, OSError):
        targets = {}
    me = _opener_identity()
    ledger: set[str] | None = None
    for tid in ids:
        if _opened_by_caller(targets.get(tid), me):
            continue
        if ledger is None:
            ledger = _caller_ledger_tids()
        if tid not in ledger:
            return False
    return True


def _close_candidates(
    pages: list[dict], urls: list[str], ids: list[str]
) -> tuple[list[dict], list[str]]:
    """``(candidates, missing ids)`` from the first listing."""
    if urls:
        return _close_matches(pages, urls), []
    by_id = {t.get("id"): t for t in pages}
    cands: list[dict] = []
    missing: list[str] = []
    for tid in dict.fromkeys(ids):  # dedupe, keep order
        if tid in by_id:
            cands.append(by_id[tid])
        else:
            missing.append(tid)
    return cands, missing


def _label_of(t: dict) -> str:
    """`_target_label` of a ``/json/list`` entry."""
    return _target_label(t.get("url"), t.get("title"), t.get("id"))


def _close_locked(
    port: int,
    urls: list[str],
    ids: list[str],
    dry_run: bool,
    left: Callable[[], float],
) -> int:
    """`close` body; the caller holds the registration and the lease (or owns
    every id, `_caller_owns_all`)."""
    ws_url = _browser_ws_url(port, timeout=max(0.01, min(2.0, left())))
    if ws_url is None:
        return _fail("could not read the browser endpoint — closed nothing.")
    pages = _close_list_pages(port, left)
    if pages is None:
        return _fail("could not read the tab list — closed nothing.")
    cands, missing = _close_candidates(pages, urls, ids)
    for tid in missing:
        print(f"- gone: {_id8(tid)}")
    if not cands and urls:
        print("✓ No matching tab — nothing to close.")
    if dry_run or not cands:
        for t in cands:
            print(f"would close: {_label_of(t)}")
        return 0
    run = _CloseRun(port, ws_url, {_strip_query(u) for u in urls} if urls else None)
    rc = 0
    for i, t in enumerate(cands):
        now = _close_list_pages(port, left) if left() > 0 else None
        if now is None:
            why = "deadline" if left() <= 0 else "tab list unreadable"
            for rest in cands[i:]:
                print(f"❌ failed ({why}): {_label_of(rest)}", file=sys.stderr)
            return 1
        rc |= _close_one(run, t, now, left)
    return rc


@dataclass
class _CloseRun:
    """What every `_close_one` of one `close` run shares.

    ``wanted`` is the set of `_strip_query`'d URLs in URL mode, None in id mode.
    """

    port: int
    ws_url: str
    wanted: set[str] | None


def _close_one(
    run: _CloseRun, t: dict, now: list[dict], left: Callable[[], float]
) -> int:
    """Re-check candidate `t` against the fresh listing `now`; close it. 0/1.

    Gone → ``- gone``; URL mode (``run.wanted`` set) and the URL no longer matches →
    ``skipped (changed)``; the only page left → a blank keep-alive first
    (tp#317: zero tabs break every `connect_over_cdp`), and if that fails the
    tab stays open.
    """
    tid = str(t.get("id") or "")
    label = _label_of(t)
    cur = next((p for p in now if p.get("id") == tid), None)
    if cur is None:
        print(f"- gone: {label}")
        return 0
    cur_url = cur.get("url")
    if run.wanted is not None and not (
        isinstance(cur_url, str) and _strip_query(cur_url) in run.wanted
    ):
        print(f"skipped (changed): {label}")
        return 0
    if len(now) <= 1 and not _cdp_create_background_target(
        run.ws_url, "about:blank", min(5.0, left())
    ):
        print(
            f"❌ failed (could not open a keep-alive tab; left open): {label}",
            file=sys.stderr,
        )
        return 1
    if _cdp_close_target(run.port, tid, left(), ws_url=run.ws_url):
        print(f"✓ closed: {label}")
        return 0
    print(f"❌ failed: {label}", file=sys.stderr)
    return 1


def cmd_clients(port: int) -> int:
    """Show who is attached over CDP: the registered clients and the unknown ones.

    Purely diagnostic — it reports, it never judges, so it always exits 0;
    turning an unknown client into a refusal is `switch`'s job. Listing the
    registrations also REAPS the files of clients that died holding one, so
    running this is the cheapest way to clean up after a crash.
    """
    dead: list[dict] = []
    live = _registry_live_clients(dead)
    for rec in dead:
        if rec.get("kind") == "exec":
            how = _kill_orphan_group(rec)
            if how in ("terminated", "killed"):
                print(
                    f"⚠ {rec.get('tool')}: its register-exec wrapper died; the "
                    f"orphaned child group {rec.get('child_pgid')} was {how}."
                )
    if live:
        print(f"{len(live)} registered CDP client(s):")
        for rec in live:
            # A register-exec client a guided login has SIGSTOPped says so.
            paused = " — PAUSED (guided login)" if rec.get("paused") is True else ""
            print(f"  - {_describe_client(rec)}{paused}")
    else:
        print("No registered CDP clients.")
    unknown = _unknown_cdp_clients(port)
    if unknown is None:
        print(
            "Unregistered clients: CANNOT VERIFY (lsof missing or failed) — "
            "`switch` fails closed in this state; --force overrides."
        )
    elif unknown:
        print(f"{len(unknown)} UNREGISTERED client(s) on port {port}:")
        for pid, cmd in unknown:
            print(f"  - pid {pid}: {cmd}")
    else:
        print(f"No unregistered clients on port {port}.")
    return 0


def cmd_register_exec(
    port: int, tool: str, cmd: list[str], direct: bool = False
) -> int:
    """Run CMD as a registered CDP client; exit with CMD's exit code.

    CDP RELAY: a ``--cdp-endpoint`` argument naming this instance is pointed
    at a `_CdpEndpointRelay` the wrapper runs for as long as CMD does (unless
    `direct`): a target without a browser context (a zombie service worker)
    kills Playwright's driver on every direct attach, the relay hides it.

    For long-lived clients this script cannot instrument from the inside —
    above all the Playwright MCP server, which otherwise shows up as an
    UNKNOWN client and fails every `switch` closed. The wrapper registers
    (kind ``exec``, then its child's pid/start time and process group), stays
    alive as the parent with stdio inherited (transparent for MCP's stdio
    protocol), forwards SIGTERM/SIGINT/SIGHUP to the child's process group, and
    releases the registration when CMD exits.

    PAUSE PROTOCOL (guided login, `_maintenance`): the child runs in its OWN
    process group so the wrapper can freeze it as a whole (npx → node).
    SIGUSR1 = pause: only while a maintenance record is live, the wrapper
    SIGSTOPs the child's group, drops its shared hold on the registry gate
    (so the guided login can take it exclusively) and records
    ``paused: true``. SIGUSR2 = resume: retake the gate (bounded), SIGCONT the
    group, ``paused: false``. Every handler is installed BEFORE the
    registration says ``kind: exec`` and before the child exists: a signal in
    between is queued, never lost and never fatal. A paused wrapper resumes
    ITSELF once the record that paused it is gone or names another owner — or,
    as a last resort, after it has been not-live for EXEC_ORPHAN_RESUME_S (the
    watchdog that should have recovered it is presumed dead). A record whose
    owner merely died is NOT a reason: the watchdog first needs the gate
    exclusively to switch a headed browser back to headless.
    """
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]  # argparse.REMAINDER keeps the separator; drop it
    if not cmd:
        return _fail("register-exec: no command given (usage: … -t NAME -- CMD ARGS…)")
    wrapper = _ExecWrapper()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, wrapper.forward)
    signal.signal(signal.SIGUSR1, wrapper.request)
    signal.signal(signal.SIGUSR2, wrapper.request)
    # Register FIRST (fails loud while a switch holds the gate), THEN spawn:
    # a child must never run unregistered. The record carries the WRAPPER's
    # pid; the child's/grandchild's sockets resolve to it via the ancestry
    # walk in _unknown_cdp_clients.
    reg = _registry_register(
        tool,
        " ".join(cmd)[:160],
        port,
        journal_purpose=_journal_wrapped_cmd(cmd),
        extra={
            "kind": "exec",
            "paused": False,
            # Which agent session runs it (`tabs` shows it; tp#1109).
            "session": _opener_identity()["session"],
            "cwd": _opener_identity()["cwd"],
        },
    )
    cmd, relay = (cmd, None) if direct else _exec_cdp_relay(cmd, port)
    try:
        # Own process group (not a new session: the controlling terminal and
        # stdio stay as they were) — what the pause protocol stops as a whole.
        proc = subprocess.Popen(cmd, process_group=0)  # pylint: disable=consider-using-with
    except OSError as exc:
        reg.release()
        if relay is not None:
            relay.close()
        return _fail(f"register-exec: cannot start {cmd[0]!r}: {exc}")
    reg.update(
        child_pid=proc.pid,
        child_pgid=proc.pid,
        child_start_time=_proc_lstart(proc.pid),
        cdp_relay=relay.http_url if relay is not None else None,
    )
    try:
        return wrapper.run(reg, proc)
    finally:
        reg.release()
        if relay is not None:
            relay.close()


# How often a register-exec wrapper looks at its child and its pause state.
EXEC_POLL_S = 0.2
# How often a PAUSED wrapper re-checks the record that paused it.
EXEC_SELF_CHECK_S = 2.0
# A paused wrapper whose record has been NOT live (dead/hung owner) this long
# presumes the watchdog dead and resumes itself. (Test hook: a disposable
# cache dir may shorten it via $CLAUDE_BROWSER_EXEC_ORPHAN_S.)
EXEC_ORPHAN_RESUME_S = (
    float(os.environ.get("CLAUDE_BROWSER_EXEC_ORPHAN_S", "60"))
    if os.environ.get("CLAUDE_BROWSER_CACHE_DIR")
    else 60.0
)


def _exec_self_resume(
    rec: dict | None, paused_by: str, stale_since: float | None, now: float
) -> tuple[str | None, float | None]:
    """A paused wrapper's decision: (why to resume or None, new stale_since). Pure.

    Resume when the record FILE is gone or names another owner. A record that
    is still OURS but not live (owner dead/hung) is the watchdog's to recover —
    resuming now would retake the gate its revert needs — unless it has been
    not-live for EXEC_ORPHAN_RESUME_S (the watchdog is presumed dead).
    """
    if rec is None or rec.get("owner_nonce") != paused_by:
        return "maintenance record gone", None
    if _headed_lease_state(rec) == "live":
        return None, None
    since = now if stale_since is None else stale_since
    if now - since >= EXEC_ORPHAN_RESUME_S:
        return "guided login dead and not recovered (watchdog presumed dead)", since
    return None, since


class _ExecWrapper:
    """The `register-exec` main loop: wait for the child, act on pause/resume.

    Created (and its handlers installed) before the registration and the
    child exist; `run` gets both once they do.
    """

    def __init__(self) -> None:
        self.reg: Registration | None = None
        self.proc: subprocess.Popen | None = None
        self.pgid = 0
        self.pending: list[int] = []  # SIGUSR1/2, handled on the main loop
        self.early: list[int] = []  # terminating signals before the child exists
        self.paused_by = ""
        self.stale_since: float | None = None

    def forward(self, signum: int, _frame: object) -> None:
        """Forward a terminating signal to the child's group (resumed first)."""
        if not self.pgid:
            self.early.append(signum)
            return
        with contextlib.suppress(OSError):
            os.killpg(self.pgid, signum)
        if self.paused_by:
            with contextlib.suppress(OSError):
                os.killpg(self.pgid, signal.SIGCONT)

    def request(self, signum: int, _frame: object) -> None:
        """Signal handler: queue pause/resume for the main loop (no I/O here)."""
        self.pending.append(signum)

    def run(self, reg: Registration, proc: subprocess.Popen) -> int:
        """Wait for the child; pause/resume on request; self-resume when orphaned."""
        self.reg, self.proc, self.pgid = reg, proc, proc.pid
        for signum in self.early:  # a SIGTERM that came before the child did
            self.forward(signum, None)
        last_check = time.monotonic()
        while True:
            try:
                return proc.wait(timeout=EXEC_POLL_S)
            except subprocess.TimeoutExpired:
                pass
            while self.pending:
                if self.pending.pop(0) == signal.SIGUSR1:
                    self.pause()
                else:
                    self.resume("requested")
            now = time.monotonic()
            if self.paused_by and now - last_check >= EXEC_SELF_CHECK_S:
                last_check = now
                why, self.stale_since = _exec_self_resume(
                    _read_json_dict(MAINTENANCE_FILE),
                    self.paused_by,
                    self.stale_since,
                    now,
                )
                if why:
                    self.resume(why)

    def _tool(self) -> object:
        return self.reg.rec.get("tool") if self.reg is not None else None

    def pause(self) -> None:
        """SIGSTOP the child's group, release the gate — only inside a guided login."""
        if self.paused_by or self.reg is None:
            return
        rec = _maint_live()
        if rec is None:
            _journal("client_pause", client=self._tool(), result="ignored")
            return
        try:
            os.killpg(self.pgid, signal.SIGSTOP)
        except OSError as exc:
            _journal("client_pause", client=self._tool(), result=f"error:{exc}")
            return
        self.paused_by = str(rec.get("owner_nonce"))
        self.stale_since = None
        self.reg.drop_gate()
        self.reg.update(paused=True, paused_by=self.paused_by[:12])
        _journal(
            "client_pause",
            client=self._tool(),
            child_pgid=self.pgid,
            site=rec.get("site"),
        )

    def resume(self, why: str) -> None:
        """Retake the gate (bounded), SIGCONT the child's group."""
        if not self.paused_by or self.reg is None:
            return
        gate = self.reg.retake_gate(REGISTRY_SH_WAIT_S)
        with contextlib.suppress(OSError):
            os.killpg(self.pgid, signal.SIGCONT)
        self.paused_by = ""
        self.stale_since = None
        self.reg.update(paused=False, paused_by="")
        _journal(
            "client_resume",
            client=self._tool(),
            child_pgid=self.pgid,
            why=why,
            gate="held" if gate else "lost",
        )
        if not gate:
            print(
                "⚠ register-exec: resumed without the client gate (a switch or "
                "shutdown held it) — the next switch will not wait for this client.",
                file=sys.stderr,
            )


def _kill_orphan_group(entry: dict) -> str:
    """Stop the child group of a `register-exec` wrapper that is DEAD.

    Only a validated group: the wrapper pid must be gone (or reused) and the
    group leader must still run with the recorded start time. SIGTERM (+
    SIGCONT, a stopped process cannot act on it), then SIGKILL after 5 s.
    Returns what happened: ``killed``, ``terminated``, or why not.
    """
    if _client_validated(entry.get("pid"), entry.get("pid_start_time")):
        return "wrapper alive"
    child, lstart = entry.get("child_pid"), entry.get("child_start_time")
    pgid = entry.get("child_pgid")
    if not _client_validated(child, lstart) or pgid != child:
        return "no validated orphan"
    assert isinstance(child, int)  # for mypy (validated above)
    for sig in (signal.SIGTERM, signal.SIGCONT):
        with contextlib.suppress(OSError):
            os.killpg(child, sig)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not _pid_alive(child):
            break
        time.sleep(0.1)
    how = "terminated"
    if _pid_alive(child) and _proc_lstart(child) == lstart:
        with contextlib.suppress(OSError):
            os.killpg(child, signal.SIGKILL)
        how = "killed"
    _journal("orphan_kill", client=entry.get("tool"), child_pgid=child, how=how)
    return how


def _fresh_transition(rec: dict | None) -> str | None:
    """The record's transitional state if it is still FRESH, else None.

    Fresh = ``starting``/``stopping``/``switching`` no older than
    TRANSITION_STALE_S, or with an unparsable timestamp (fail safe: another
    process may be mid-launch/mid-switch with no CDP answer yet). A stuck,
    older transition is a dead one and reads as None.
    """
    if not rec:
        return None
    state = str(rec.get("state", ""))
    if state not in TRANSITIONAL_STATES:
        return None
    age = _iso_age_s(rec.get("iso"))
    return state if age is None or age <= TRANSITION_STALE_S else None


def _down_clear_stale(port: int, rec: dict | None) -> bool:
    """Clear a record no browser stands behind, WITHOUT the gate; True if done.

    With no CDP answer and no root process on our profile there is nothing a
    registered client could lose, so waiting for the gate would only let a
    long-lived client (the Playwright MCP server) keep a stale record alive
    forever. A FRESH transitional record is left alone — another process may be
    launching or switching and simply has no CDP yet. The record is re-read
    right before the unlink and cleared only if it is still the one judged
    here (same nonce), so a concurrent `up` that just wrote ``starting`` keeps
    its record.
    """
    if _fresh_transition(rec) is not None or _is_up(port) or _find_root_pids(port):
        return False
    current = _lifecycle_read()
    if rec is not None and (
        current is None or current.get("nonce") != rec.get("nonce")
    ):
        return False  # changed under us — let the gated path decide
    if rec is None and current is not None:
        return False
    _lifecycle_clear()
    PID_FILE.unlink(missing_ok=True)  # legacy, kept for external observers
    print(
        "Stopped (stale lifecycle record cleared)."
        if rec is not None
        else "Stopped (or was not running)."
    )
    return True


def cmd_down(port: int, force: bool = False, force_maintenance: bool = False) -> int:
    """Quit the shared browser: record the stop, escalate as needed, verify.

    A ``stopping`` record goes down FIRST, so a concurrent observer that finds
    zero browser processes can tell an intentional shutdown from a crash. The
    record is cleared only once no root process is left; otherwise it stays as
    the breadcrumb for `status` and this command reports failure instead of the
    old unconditional "✓ stopped".

    Like `switch` this waits (exclusively, on the client gate) for every
    registered CDP client to drain — but unknown clients only earn a WARNING
    here: a human asking for the browser to stop must not be blocked by
    something they can see in the message. Fail-closed is for the AUTOMATIC
    decision (`switch`), not for an explicit human one.

    Registered clients, by contrast, keep the default fail-closed: a client
    that does not drain within REGISTRY_EX_WAIT_S makes `down` refuse, naming
    it. ``force`` gives the gate a short grace (REGISTRY_UP_WAIT_S, enough for
    one-shot `open`/`eval` clients) and then stops WITHOUT it — the registered
    wrappers are not killed, only their CDP connection drops. Even ``force``
    refuses on a FRESH transitional record: a live `up`/`switch` is mid-flight.

    A record with no browser behind it (no CDP, no root process) is cleared
    straight away, without the gate — see `_down_clear_stale`.
    """
    blocked = _maint_blocks(force_maintenance)
    if blocked is not None:
        print(blocked, file=sys.stderr)
        return BUSY_RC
    rec = _lifecycle_read()
    if _down_clear_stale(port, rec):
        return 0
    if force and (busy := _fresh_transition(rec)) is not None:
        return _fail(
            f"Cannot force-stop the shared browser: a '{busy}' transition is in "
            "flight (another `up`/`switch`/`down`). Retry once it has finished; "
            "`browser.py status` shows the lifecycle state."
        )
    rec_mode = rec.get("mode") if rec else None
    mode = (
        _browser_mode(port)
        or (rec_mode if isinstance(rec_mode, str) else None)
        or "headed"
    )
    gate = _gate_acquire(
        fcntl.LOCK_EX, REGISTRY_UP_WAIT_S if force else REGISTRY_EX_WAIT_S
    )
    if gate is None and not force:
        return _fail(
            _gate_busy(
                "stop the shared browser",
                " — or re-run with -f/--force to stop anyway",
                wait_s=REGISTRY_EX_WAIT_S,
            )
        )
    if gate is None:
        print(
            "⚠ --force: stopping without draining — these registered CDP "
            "client(s) lose their connection:\n"
            + (
                "\n".join(f"   {line}" for line in _registry_client_lines())
                or "   (no registration file left — see `browser.py clients`)"
            ),
            file=sys.stderr,
        )
    try:
        verdict = _unknown_clients_verdict(port)
        if verdict is not None:
            print(f"⚠ stopping anyway — {verdict}", file=sys.stderr)
        stopping = _lifecycle_transition("stopping", mode, rec, port)
        if not _shutdown_browser(port, stopping):
            survivors = ", ".join(str(p) for p in _find_root_pids(port)) or "unknown"
            return _fail(
                f"Shared browser did NOT stop — root process(es) {survivors} still "
                "alive. The lifecycle record is left in state 'stopping'; retry "
                "`browser.py down`, or inspect with `browser.py status`."
            )
        _lifecycle_clear()
        PID_FILE.unlink(missing_ok=True)  # legacy, kept for external observers
    finally:
        if gate is not None:
            _gate_release(gate)
    print("✓ Shared browser stopped.")
    return 0


# ---------------------------------------------------------------------------
# Context-less targets: a filtering relay in front of Playwright's attach
# ---------------------------------------------------------------------------
# Playwright's CRBrowser asserts that every auto-attached target except the
# browser itself carries a ``browserContextId``. A target without one kills the
# Playwright driver ("Connection closed while reading from the driver") on
# EVERY attach until the browser restarts. Seen live (Chrome 156, Playwright
# 1.62): a zombie ``service_worker`` whose browser context had been disposed
# under it — it answers no CDP command, and ``Target.closeTarget`` reports
# success but leaves it listed. `_connect` therefore reads ``Target.getTargets``
# first and, when such a target exists, attaches through `_CdpAttachRelay`: a
# 127.0.0.1 websocket relay that hides the target's browser-level
# ``Target.attachedToTarget`` from Playwright and detaches that session itself.
# Every other message passes through unchanged.

# How long `_contextless_targets` may take; on expiry the attach goes direct.
CONTEXTLESS_CHECK_BUDGET_S = 3.0
# Command ids the relay sends upstream on its own (Playwright counts up from 1).
RELAY_ID_BASE = 2_000_000_000
# The relay's websockets logger stays silent: a `register-exec` wrapper shares
# its stderr with the wrapped MCP server.
_RELAY_LOG = logging.getLogger("browser.cdp_relay")
_RELAY_LOG.addHandler(logging.NullHandler())
_RELAY_LOG.propagate = False
# How long the endpoint relay waits for the browser's own /json/version.
RELAY_HTTP_TIMEOUT_S = 3.0


def _is_contextless(info: object) -> bool:
    """A ``TargetInfo`` Playwright's attach would assert on: not the browser,
    no ``browserContextId``."""
    return (
        isinstance(info, dict)
        and info.get("type") != "browser"
        and not info.get("browserContextId")
    )


def _contextless_targets(
    port: int, budget_s: float = CONTEXTLESS_CHECK_BUDGET_S
) -> list[dict]:
    """The targets without a browser context (``Target.getTargets``); ``[]``
    when there are none or the list cannot be read in `budget_s`."""
    ws_url = _browser_ws_url(port, timeout=min(2.0, budget_s))
    if ws_url is None:
        return []
    res = _cdp_ws_call(ws_url, "Target.getTargets", {}, budget_s)
    infos = (res.result or {}).get("targetInfos") if res.status == "ok" else None
    return [t for t in infos if _is_contextless(t)] if isinstance(infos, list) else []


class _RelayFilter:
    """One relayed connection's state: which browser→client messages Playwright
    must not see, and the detach commands the relay sends in their place."""

    def __init__(self) -> None:
        self.dropped: set[str] = set()  # session ids of hidden targets
        self.skipped: list[str] = []  # their target ids, for tests and logs
        self._next_id = RELAY_ID_BASE
        self._own_ids: set[int] = set()

    def _needs_parse(self, raw: str) -> bool:
        if '"Target.attachedToTarget"' in raw:
            return True
        if any(str(i) in raw for i in self._own_ids):
            return True
        return any(sid in raw for sid in self.dropped)

    def from_browser(self, raw: str | bytes) -> tuple[bool, str | None]:
        """``(forward, command)``: whether `raw` goes on to Playwright, and a
        command (JSON text) the relay must send to the browser, or None."""
        if isinstance(raw, bytes) or not self._needs_parse(raw):
            return True, None
        try:
            msg = json.loads(raw)
        except ValueError:
            msg = None
        if not isinstance(msg, dict):
            return True, None
        raw_params = msg.get("params")
        params: dict = raw_params if isinstance(raw_params, dict) else {}
        if self._swallowed(msg, params.get("sessionId")):
            return False, None
        command = self._hide_contextless_attach(msg, params)
        return command is None, command

    def _swallowed(self, msg: dict, sid: object) -> bool:
        """The reply to our own detach, anything from inside a hidden session,
        or a hidden session's ``Target.detachedFromTarget``."""
        if msg.get("id") in self._own_ids:
            self._own_ids.discard(msg["id"])
            return True
        if msg.get("sessionId") in self.dropped:
            return True
        if msg.get("method") == "Target.detachedFromTarget" and sid in self.dropped:
            self.dropped.discard(str(sid))
            return True
        return False

    def _hide_contextless_attach(self, msg: dict, params: dict) -> str | None:
        """The detach command (JSON) when `msg` is the browser session's own
        ``Target.attachedToTarget`` of a context-less target (then hidden),
        else None."""
        sid = params.get("sessionId")
        if (
            msg.get("method") != "Target.attachedToTarget"
            or "sessionId" in msg  # a page session's child, not the browser's
            or not isinstance(sid, str)
            or not _is_contextless(params.get("targetInfo"))
        ):
            return None
        self.dropped.add(sid)
        self.skipped.append(str(params["targetInfo"].get("targetId", "")))
        self._next_id += 1
        self._own_ids.add(self._next_id)
        detach = {
            "id": self._next_id,
            "method": "Target.detachFromTarget",
            "params": {"sessionId": sid},
        }
        return json.dumps(detach)


class _CdpAttachRelay:
    """A 127.0.0.1 websocket server relaying to the browser endpoint
    `upstream`, through one `_RelayFilter` per connection. ``ws_url`` is what
    Playwright connects to instead. Daemon threads only; `close` stops it."""

    def __init__(self, upstream: str) -> None:
        from websockets.sync.server import serve

        self.upstream = upstream
        self.filters: list[_RelayFilter] = []
        self.server = serve(
            self._handle,
            "127.0.0.1",
            0,
            compression=None,
            max_size=None,  # a CDP command or reply can be big
            ping_interval=None,
            process_request=self._http,
            logger=_RELAY_LOG,
        )
        self.own_port = int(self.server.socket.getsockname()[1])
        path = urllib.parse.urlsplit(upstream).path
        self.ws_url = f"ws://127.0.0.1:{self.own_port}{path}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.server.shutdown()

    def _http(self, _connection: Any, _request: Any) -> Any:
        """A plain HTTP request: None = go on with the websocket handshake."""
        return None

    def _upstream_url(self) -> str | None:
        """The browser websocket one new connection is relayed to."""
        return self.upstream

    def _handle(self, client: Any) -> None:
        from websockets.exceptions import ConnectionClosed
        from websockets.sync.client import connect as ws_connect

        target = self._upstream_url()
        if target is None:
            return  # browser down: the client sees its connection close
        try:
            upstream = ws_connect(
                target,
                open_timeout=10.0,
                proxy=None,  # 127.0.0.1 only — never route through $ALL_PROXY
                compression=None,
                max_size=None,
                ping_interval=None,
                user_agent_header=None,
                origin=None,  # no --remote-allow-origins (tp#836)
            )
        except Exception:  # pylint: disable=broad-exception-caught
            return  # the client sees its connection close
        filt = _RelayFilter()
        self.filters.append(filt)
        lock = threading.Lock()

        def to_browser(raw: str | bytes) -> None:
            with lock:
                upstream.send(raw)

        def pump_down() -> None:
            try:
                for raw in upstream:
                    forward, command = filt.from_browser(raw)
                    if command is not None:
                        to_browser(command)
                    if forward:
                        client.send(raw)
            except ConnectionClosed:
                pass
            finally:
                client.close()

        down = threading.Thread(target=pump_down, daemon=True)
        down.start()
        try:
            for raw in client:
                to_browser(raw)
        except ConnectionClosed:
            pass
        finally:
            upstream.close()
            down.join(timeout=CDP_WS_CLOSE_TIMEOUT_S)


# One relay per browser endpoint and process (`_connect` may run repeatedly).
_ATTACH_RELAYS: dict[str, _CdpAttachRelay] = {}


class _CdpEndpointRelay(_CdpAttachRelay):
    """The filtering relay as a whole CDP endpoint for a long-lived client
    (`register-exec`, above all the Playwright MCP server): ``http_url``
    answers ``GET /json/version`` with the browser's own reply, its
    ``webSocketDebuggerUrl`` pointing back at the relay, and every websocket
    is relayed to the browser websocket read anew per connection — so the
    relay outlives a browser restart, and a zombie that appears while the
    client runs cannot kill its next attach."""

    def __init__(self, port: int) -> None:
        self.port = port
        super().__init__(f"ws://127.0.0.1:{port}/devtools/browser")
        self.http_url = f"http://127.0.0.1:{self.own_port}"

    def _upstream_url(self) -> str | None:
        return _browser_ws_url(self.port, timeout=RELAY_HTTP_TIMEOUT_S)

    def _http(self, connection: Any, request: Any) -> Any:
        from http import HTTPStatus

        if str(request.headers.get("Upgrade", "")).lower() == "websocket":
            return None
        path = urllib.parse.urlsplit(request.path).path.rstrip("/")
        if path != "/json/version":
            return connection.respond(
                HTTPStatus.NOT_FOUND, "relay: /json/version only\n"
            )
        ver = _cdp_get(self.port, "/json/version", timeout=RELAY_HTTP_TIMEOUT_S)
        ws = ver.get("webSocketDebuggerUrl") if isinstance(ver, dict) else None
        if not isinstance(ver, dict) or not isinstance(ws, str) or not ws:
            return connection.respond(HTTPStatus.BAD_GATEWAY, "browser is down\n")
        own_ws = f"ws://127.0.0.1:{self.own_port}{urllib.parse.urlsplit(ws).path}"
        resp = connection.respond(
            HTTPStatus.OK, json.dumps({**ver, "webSocketDebuggerUrl": own_ws})
        )
        del resp.headers["Content-Type"]
        resp.headers["Content-Type"] = "application/json; charset=UTF-8"
        return resp


CDP_ENDPOINT_FLAG = "--cdp-endpoint"


def _relay_cdp_endpoint(
    cmd: Sequence[str], port: int, endpoint: str | None
) -> tuple[list[str], bool]:
    """`cmd` with every ``--cdp-endpoint URL`` / ``--cdp-endpoint=URL`` that
    names this instance (127.0.0.1 or localhost on `port`, http or ws) pointed
    at `endpoint`; and whether there was one. `endpoint` None only detects."""

    def ours(value: str) -> bool:
        try:
            parts = urllib.parse.urlsplit(value)
            return (
                parts.scheme in ("http", "ws")
                and parts.hostname in ("127.0.0.1", "localhost")
                and parts.port == port
            )
        except ValueError:
            return False

    out: list[str] = []
    found = False
    prev = ""
    for arg in cmd:
        new = arg
        if prev == CDP_ENDPOINT_FLAG and ours(arg):
            found, new = True, endpoint or arg
        elif arg.startswith(CDP_ENDPOINT_FLAG + "=") and ours(arg.split("=", 1)[1]):
            found, new = True, f"{CDP_ENDPOINT_FLAG}={endpoint or arg.split('=', 1)[1]}"
        out.append(new)
        prev = arg
    return out, found


def _exec_cdp_relay(
    cmd: list[str], port: int
) -> tuple[list[str], _CdpEndpointRelay | None]:
    """`register-exec`'s command with its ``--cdp-endpoint`` behind a
    `_CdpEndpointRelay`, and that relay; unchanged and None when the command
    names no endpoint of this instance or the relay cannot start (⚠ on
    stderr — never stdout, the MCP protocol's channel)."""
    if not _relay_cdp_endpoint(cmd, port, None)[1]:
        return cmd, None
    try:
        relay = _CdpEndpointRelay(port)
    except (OSError, ImportError) as exc:
        print(
            f"⚠ register-exec: no CDP relay ({exc}); {cmd[0]} attaches directly.",
            file=sys.stderr,
        )
        return cmd, None
    return _relay_cdp_endpoint(cmd, port, relay.http_url)[0], relay


def _attach_endpoint(port: int) -> str:
    """What Playwright attaches to: the browser's CDP HTTP endpoint, or — while
    a target without a browser context exists — a `_CdpAttachRelay` in front
    of its websocket, with one ⚠ line on stderr (once per process and
    endpoint) naming the hidden targets."""
    direct = f"http://127.0.0.1:{port}"
    zombies = _contextless_targets(port)
    ws_url = _browser_ws_url(port) if zombies else None
    if ws_url is None:
        return direct
    relay = _ATTACH_RELAYS.get(ws_url)
    if relay is not None:
        return relay.ws_url
    relay = _ATTACH_RELAYS[ws_url] = _CdpAttachRelay(ws_url)
    atexit.register(relay.close)
    names = "; ".join(
        f"{t.get('type')} {_target_label(t.get('url'), t.get('title'), t.get('targetId'))}"
        for t in zombies[:3]
    )
    print(
        f"⚠ attach: hiding {len(zombies)} target(s) without a browser context "
        f"from Playwright ({names}); a browser restart clears them.",
        file=sys.stderr,
    )
    return relay.ws_url


def _connect(port: int, purpose: str = ""):
    """Connect Playwright to the shared browser over CDP. Returns (pw, browser).

    Registers this process in the client registry FIRST (see
    `_registry_register`): the shared gate lock that registration holds is what
    makes `switch`/`down` wait for us instead of yanking the browser away
    mid-action. `purpose` defaults to the running subcommand (`_purpose`, set
    once in main) so no call site has to pass anything.

    The registration is dropped by an ``atexit`` handler rather than by the ~20
    callers: each already closes the browser in a ``finally`` and then returns
    straight into process exit, so releasing at exit is precise enough for the
    gate and leaves every call site untouched. NEVER call this from a path that
    already holds the gate exclusively — see the deadlock rule above.
    """
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright

    _require_up(port)  # exit 1 down / 76 unresponsive (tp#3206)
    _ensure_page_target(port)  # zero tabs => connect_over_cdp dies (tp#317)
    atexit.register(_registry_register("browser.py", purpose or _purpose(), port))
    # 127.0.0.1, not localhost — see _cdp_get (avoids the IPv6 ::1 stall).
    # A relay instead while a context-less target would kill the driver.
    endpoint = _attach_endpoint(port)
    pw = sync_playwright().start()
    try:
        # The explicit timeout replaces Playwright's 180 s launch default: one
        # tab whose renderer answers no CDP command stalls the attach (tp#693).
        browser = pw.chromium.connect_over_cdp(
            endpoint, timeout=CONNECT_TIMEOUT_S * 1000
        )
    except PlaywrightTimeoutError:
        _stop_playwright_bounded(pw)
        raise BrowserAttachTimeout(_attach_timeout_message(port)) from None
    return pw, browser


class BrowserAttachTimeout(Exception):
    """Playwright could not attach within CONNECT_TIMEOUT_S; the message names why.

    `main` turns it into a ❌ line and exit 1; `doctor` reports it as a check.
    """


class _PlaywrightStopStall(BaseException):
    """`_stop_playwright_bounded`'s bound ran out. A BaseException, so no
    `except Exception` inside Playwright swallows it."""


class _StopAlarm:  # pylint: disable=too-few-public-methods
    """`stopping` is set only while a bounded stop may still stall: a SIGALRM
    arriving outside that window (late, after the stop returned) is ignored."""

    stopping = False


def _on_stop_alarm(_signum: int, _frame: Any) -> None:
    if _StopAlarm.stopping:
        raise _PlaywrightStopStall


def _pw_internals(pw: Any) -> tuple[Any, Any, int | None]:
    """`(connection, driver process, driver pid)` of a sync Playwright, each
    None when the internals are missing (a test fake with only `.stop()`)."""
    conn = proc = pid = None
    try:
        conn = pw._impl_obj._connection
        proc = conn._transport._proc
        pid = int(proc.pid)
    except (AttributeError, TypeError, ValueError):
        pass
    return conn, proc, pid


def _driver_running(proc: Any) -> bool:
    """Playwright has not seen its driver exit (the asyncio process object,
    never a bare pid probe: a reaped driver's pid may be reused)."""
    try:
        return proc is not None and proc.returncode is None
    except (AttributeError, TypeError, ValueError):
        return False


def _stop_on_main_thread(pw: Any, wait_s: float) -> bool:
    """``pw.stop()`` under a `wait_s` SIGALRM bound; True when it stalled.
    The previous handler and any outer itimer are restored (the outer one
    with what is left of it). A handler installed outside Python (None) is
    never replaced: the stop then runs unbounded."""
    old_handler = signal.getsignal(signal.SIGALRM)
    if old_handler is None:
        with contextlib.suppress(Exception):
            pw.stop()
        return False
    old_left, old_interval = signal.getitimer(signal.ITIMER_REAL)
    start = time.monotonic()
    stalled = False
    signal.signal(signal.SIGALRM, _on_stop_alarm)
    _StopAlarm.stopping = True
    try:
        signal.setitimer(signal.ITIMER_REAL, max(wait_s, 0.001))
        pw.stop()
    except _PlaywrightStopStall:
        stalled = True
    except Exception:  # pylint: disable=broad-exception-caught
        pass
    finally:
        _StopAlarm.stopping = False
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
            if old_left:
                left = max(old_left - (time.monotonic() - start), 0.001)
                signal.setitimer(signal.ITIMER_REAL, left, old_interval)
        except _PlaywrightStopStall:  # an alarm racing the flag reset
            stalled = True
    return stalled


def _reap_driver(pid: int, loop: Any, wait_s: float = 1.0) -> None:
    """Let the killed driver be reaped before its loop closes. asyncio's own
    waitpid thread (macOS) reaps it and warns when the loop is already closed
    or the pid was reaped by someone else, so that thread is joined; without
    one (a pidfd watcher, or none found) the pid is reaped here."""
    try:
        reaper = loop._watcher._threads.get(pid)
    except (AttributeError, TypeError, ValueError):
        reaper = None
    if reaper is not None:
        with contextlib.suppress(RuntimeError):
            reaper.join(timeout=wait_s)
        return
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        try:
            done, _status = os.waitpid(pid, os.WNOHANG)
        except (ChildProcessError, OSError):
            return
        if done:
            return
        time.sleep(0.02)


def _kill_driver_tree(pid: int, loop: Any) -> None:
    """SIGKILL the driver `pid` and its descendants (never this process).
    The `pgrep -P` tree is read before the first kill: an orphan's parent is
    no longer `pid`. The driver is then reaped (`_reap_driver`)."""
    victims = [pid]
    for parent in victims:
        try:
            found = subprocess.run(
                ["pgrep", "-P", str(parent)],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            ).stdout.split()
        except (OSError, subprocess.SubprocessError):
            continue
        victims += [int(k) for k in found if k.isdigit() and int(k) not in victims]
    for victim in victims:
        if victim == os.getpid():
            continue
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(victim, signal.SIGKILL)
    _reap_driver(pid, loop)


def _unwind_playwright(conn: Any) -> None:
    """After a stall: end the dispatcher greenlet still suspended in its loop,
    cancel the loop's pending tasks and close it, and drop it as this
    thread's running loop, so a later `sync_playwright()` here works again
    and no "Task was destroyed" / "Event loop is closed" noise follows."""
    import asyncio  # only after a stalled stop

    try:
        fiber = conn._dispatcher_fiber
        loop = conn._loop
    except (AttributeError, TypeError, ValueError):
        return
    if fiber is not None and not getattr(fiber, "dead", True):
        with contextlib.suppress(Exception):
            fiber.throw()
    if loop is None:
        return
    with contextlib.suppress(Exception):
        if not loop.is_running():
            for task in asyncio.all_tasks(loop):
                task.cancel()
            loop.close()
    with contextlib.suppress(Exception):
        if asyncio._get_running_loop() is loop:
            asyncio._set_running_loop(None)


def _stop_playwright_bounded(pw: Any, wait_s: float = 5.0) -> None:
    """Stop a sync Playwright on the calling thread, bounded; never raises.

    Sync Playwright is bound to the thread that started it: a stop from any
    other thread fails with ``greenlet.error`` and leaves the driver alive and
    the thread's loop "running" (tp#1659). So on the main thread `pw.stop()`
    runs under a `wait_s` SIGALRM bound (`_stop_on_main_thread`: a flag-gated
    handler, so a late alarm after the stop returned is ignored, and an alarm
    racing the disarm is caught there too; the previous handler and outer
    itimer are restored). Off the main thread no signal is possible and the
    stop runs unbounded. Only when the stop stalled or Playwright never saw
    its driver exit is the driver's process tree SIGKILLed and the loop
    unwound (`_unwind_playwright`); a normal stop takes about 0.1 s.

    Callers (audited 2026-11-03): `_connect` after a timed-out attach and
    `_doctor_probe_cleanup`. Every `_connect` call site runs on the main
    thread, including under `LoginDeadline` (its watchdog thread only exits
    the process), and no `threading.Thread` target reaches `_connect`.
    """
    conn, proc, pid = _pw_internals(pw)
    stalled = False
    if threading.current_thread() is threading.main_thread() and hasattr(
        signal, "setitimer"
    ):
        stalled = _stop_on_main_thread(pw, wait_s)
    else:
        with contextlib.suppress(Exception):
            pw.stop()
    if not stalled and not _driver_running(proc):
        return
    try:
        if pid is not None and _driver_running(proc):
            _kill_driver_tree(pid, getattr(conn, "_loop", None))
        if conn is not None:
            _unwind_playwright(conn)
    except Exception:  # pylint: disable=broad-exception-caught
        pass


def _attach_timeout_message(port: int) -> str:
    """Diagnose a timed-out attach with `_probe_targets` and word the ❌ message."""
    report = _probe_targets(port)
    head = (
        f"Playwright could not attach to the shared browser within "
        f"{CONNECT_TIMEOUT_S:g}s (CLAUDE_BROWSER_CONNECT_TIMEOUT_S)."
    )
    if report.indeterminate:
        return (
            f"{head}\n   Tab probe indeterminate ({report.indeterminate}) — retry, "
            "or run `browser.py status -p`."
        )
    hung = report.with_outcome("unresponsive")
    unsure = len(report.with_outcome("indeterminate"))
    if not hung:
        return (
            f"{head}\n   No tab failed the CDP probe ({unsure} indeterminate) — "
            "the stall is elsewhere; retry, or run `browser.py status -p`."
        )
    lines = [
        f"{head}",
        f"   {len(hung)} tab(s) answer no CDP command, and one such tab blocks "
        "every Playwright attach:",
        *(f"   - {t.label()}" for t in hung),
        "   Remedy: `browser.py close-hung` (asks before closing), or reload/close "
        "that tab by hand.",
    ]
    if unsure:
        lines.append(f"   ({unsure} more tab(s) could not be probed.)")
    return "\n".join(lines)


def _is_blank(url: str) -> bool:
    """True for an empty/new-tab/blank page that's safe to reuse.

    An owned tab's marker (``about:blank#owned-…``) is NOT blank: that tab
    belongs to another process (tp#845).
    """
    if _is_owned_marker(url):
        return False
    return not url or url == "about:blank" or url.startswith("chrome://")


def _await_target_load(
    port: int, tid: str, timeout_s: float = 15.0, blank_ok: bool = False
) -> dict:
    """Poll ``/json/list`` until target `tid` left its marker; its listing.

    Returns the last listing seen for `tid` (``{}`` if it never appeared).
    Left = listed on a URL that is neither its owner marker nor
    ``about:blank`` (``about:blank`` counts as left when `blank_ok`: the
    caller asked for it). A listed URL of ``""`` is undecided — Chromium
    briefly lists one right after a commit (tp#1900 B1) — so the poll goes
    on; it never reads as "still on the marker".
    """
    info: dict = {}
    deadline = time.monotonic() + timeout_s
    while True:
        left = deadline - time.monotonic()
        targets = _cdp_get(port, "/json/list", timeout=max(0.01, min(2.0, left)))
        for t in targets if isinstance(targets, list) else []:
            if isinstance(t, dict) and t.get("id") == tid:
                info = t
                break
        if _open_nav_state(info.get("url"), blank_ok) == "left":
            break
        left = deadline - time.monotonic()
        if left <= 0:
            break
        time.sleep(min(0.25, left))
    return info


def _open_nav_state(url: object, blank_ok: bool) -> str:
    """Where a new `open` tab's listed URL stands: ``left`` its marker,
    ``stuck`` (still on its marker or ``about:blank``, unless `blank_ok`), or
    ``undecided`` (not listed, or the transient ``""``)."""
    if not isinstance(url, str) or not url:
        return "undecided"
    if _is_owned_marker(url):
        return "stuck"
    if url == "about:blank" and not blank_ok:
        return "stuck"
    return "left"


def _open_origin_key(url: object) -> tuple[str, str, int] | None:
    """``(scheme, host, port)`` of an http(s) URL, default ports filled in and
    the host lower-cased/IDNA-encoded; None for any other URL or a malformed one."""
    if not isinstance(url, str):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return None
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return scheme, host.lower(), port or (443 if scheme == "https" else 80)


def _open_committed(requested: str, landed: object) -> str:
    """`open`'s verdict on a tab that left its marker: ``target``, or
    ``redirect`` when it is on an http(s) origin other than the requested
    one's. Non-http(s) commits (``data:``, ``file:``, ``chrome://…``,
    ``about:…``) are ``target``: no origin to compare."""
    got = _open_origin_key(landed)
    if got is None or got == _open_origin_key(requested):
        return "target"
    return "redirect"


# `open -N` (tp#1792): how long the new tab's ``Page.navigate`` may take to
# answer (it answers on commit), its page websocket included — capped by
# what is left of OPEN_LOAD_BUDGET_S.
OPEN_NAVIGATE_BUDGET_S = 10.0
# `open` (tp#1900): the TOTAL deadline, after the tab is created, for
# ``Page.navigate`` plus the wait for the tab to leave its marker; a tab
# still on it then is closed and `open` exits 1. `-w/--wait` overrides it,
# clamped to OPEN_WAIT_MAX_S so guided login's 60 s `_self_run` kill of an
# `open` stays out of reach.
OPEN_LOAD_BUDGET_S = 15.0
OPEN_WAIT_MAX_S = 50.0


def _open_create_target(
    port: int, ws_url: str, url: str, wait_s: float | None = None
) -> tuple[str | None, str, dict]:
    """`open -N`'s tab → ``(tid, "", listing)``, or ``(None, why, {})`` with
    nothing left open.

    Created like an owned tab (tp#1759): ``Target.createTarget`` on a fresh
    v2 marker URL naming this process, then navigated to `url`
    (`_cdp_navigate_target`). A lost create reply is recovered by the marker
    — looked for up to OWNED_CREATE_POLL_S, then closed; a tab that appears
    even later is still on that marker, so the orphan-marker rule of
    `_reap_owned` closes it once this process is gone. A failed navigation
    closes the tab by its id (a failed close leaves it on its marker: same
    rule). Before tp#1792 the tab was created on `url` itself, so a late one
    was an unowned content tab no reap rule closes.

    After the navigate (tp#1900), the tab must leave its marker within
    `wait_s` (default OPEN_LOAD_BUDGET_S, one deadline over the navigate and
    the poll): a tab still on it — or on ``about:blank`` when `url` is not
    ``about:blank`` — is closed, a failure. A ``Page.navigate`` that answered
    ``errorText`` is not (Chrome's error page counts, tp#1792), nor a tab
    still listed on ``""`` or not listed at all. One ``open_navigate``
    journal event, origin only. `listing` is the tab's last ``/json/list``
    entry (``{}`` when it was never listed).
    """
    budget = OPEN_LOAD_BUDGET_S if wait_s is None else wait_s
    marker = _new_owned_marker()
    tid = _cdp_create_background_target(
        ws_url, _owned_marker_url(marker), OWNED_CREATE_BUDGET_S
    )
    if tid is None:
        stop = time.monotonic() + OWNED_CREATE_POLL_S
        while True:
            late = _marker_target(port, marker)
            if late is not None or time.monotonic() >= stop:
                break
            time.sleep(0.25)
        if late is not None:
            closed = _cdp_close_target(port, late, ws_url=ws_url)
            _journal("open_lost_reply", target=_id8(late), closed=closed)
        return None, "could not create a background tab (Target.createTarget).", {}
    t0 = time.monotonic()
    deadline = t0 + budget

    def event(loader: bool, error: str, committed: str) -> None:
        _journal(
            "open_navigate",
            target=_id8(tid),
            origin=_journal_origin(url),
            loader=loader,
            error=error,
            committed=committed,
            ms=round((time.monotonic() - t0) * 1000),
        )

    err, reply = _cdp_navigate_target(
        port,
        tid,
        url,
        min(OPEN_NAVIGATE_BUDGET_S, max(0.0, deadline - time.monotonic())),
    )
    if err is not None:
        event(False, err, "none")
        _cdp_close_target(port, tid, ws_url=ws_url)
        return (
            None,
            f"could not navigate the new tab {_id8(tid)}: {err} (tab closed).",
            {},
        )
    loader = bool(reply.get("loaderId"))
    page_error = reply.get("errorText")
    page_error = page_error if isinstance(page_error, str) else ""
    blank_ok = url == "about:blank" or url.startswith("about:blank#")
    info = _await_target_load(
        port, tid, max(0.0, deadline - time.monotonic()), blank_ok=blank_ok
    )
    landed = info.get("url")
    state = _open_nav_state(landed, blank_ok)
    if state == "stuck" and not page_error:
        event(loader, page_error, "none")
        closed = _cdp_close_target(port, tid, ws_url=ws_url)
        tail = "tab closed" if closed else "the tab could not be closed"
        return (
            None,
            f"open: the new tab did not navigate to {_tab_hint(url)} within "
            f"{budget:g}s ({tail}).",
            {},
        )
    if state == "left":
        committed = _open_committed(url, landed)
    elif state == "stuck":  # after an errorText: Chrome's error page, exit 0
        committed = "none"
    else:  # undecided: still listed on "" or not listed at all
        committed = "unknown"
    event(loader, page_error, committed)
    if committed == "redirect":
        print(f"⚠ open: redirected to {_tab_hint(str(landed))}", file=sys.stderr)
    return tid, "", info


def _cdp_navigate_target(
    port: int, tid: str, url: str, budget_s: float
) -> tuple[str | None, dict]:
    """``Page.navigate`` target `tid` to `url` over its own websocket →
    ``(None, reply)`` on success, else ``(why, {})``; `reply` is the CDP
    result (``frameId``, ``loaderId`` — absent for a same-document
    navigation — and ``errorText``). A page error (``errorText``: DNS,
    refused …) still counts as success — the tab shows Chrome's error page,
    as a tab created on `url` would. The target's websocket URL is looked
    for in ``/json/list`` until it is listed, within the same budget."""
    deadline = time.monotonic() + budget_s

    def left() -> float:
        return max(0.0, deadline - time.monotonic())

    page_ws: object = None
    while True:
        listing = _cdp_get(port, "/json/list", timeout=max(0.01, min(2.0, left())))
        for t in listing if isinstance(listing, list) else []:
            if isinstance(t, dict) and t.get("id") == tid:
                page_ws = t.get("webSocketDebuggerUrl")
        if isinstance(page_ws, str) and page_ws:
            break
        if left() <= 0:
            return "the new tab is not listed", {}
        time.sleep(min(0.1, left()))
    res = _cdp_ws_call(page_ws, "Page.navigate", {"url": url}, left())
    if res.status != "ok" or res.error:
        return res.error or res.status, {}
    return None, res.result or {}


def _open_background_tab(port: int, browser, url: str) -> dict:
    """Open URL in a NEW tab WITHOUT focusing it; return {url, title, id}.

    Playwright's ``ctx.new_page()`` sends CDP ``Target.createTarget`` with
    ``background: false``, which activates the tab and raises the Chrome
    window on macOS — stealing OS focus from whatever the user is doing.
    ``background: true`` avoids that, but Playwright never adopts targets
    created externally mid-session (they only appear on the next connect),
    so the tab is created and observed purely over CDP: creation through a
    browser-level CDP session, load progress through the ``/json`` HTTP
    target list.
    """
    session = browser.new_browser_cdp_session()
    created = session.send("Target.createTarget", {"url": url, "background": True})
    tid = created["targetId"]
    info: dict = {}
    deadline = time.time() + 15
    while time.time() < deadline:
        targets = _cdp_get(port, "/json")
        for t in targets if isinstance(targets, list) else []:
            if t.get("id") == tid:
                info = t
                break
        if info.get("url") not in (None, "", "about:blank"):
            break
        time.sleep(0.25)
    return {"url": info.get("url", url), "title": info.get("title", ""), "id": tid}


def _match_page(browser, url_substr: str | None):
    """`eval --url`'s tab: ``(ctx, page)``, or ``(ctx, None)`` when none fits.

    Reserved for `eval` (tp#845): it EVALUATES in the tab it finds and never
    navigates it — no in-repo check or login selects a tab by URL any more
    (they use `_owned_background_page`). With `url_substr`: a tab whose URL
    contains it — never another tab (tp#317: falling back silently ran a
    SharePoint query inside a Slack tab). Several matches: the one `open`
    created last (`_newest_opened`, tp#1283), plus one ⚠ line on stderr
    naming the count, the chosen target id and ``-T``. Without: the most
    recent content tab, else the most recent tab at all. Tabs still on an
    owned-tab marker URL (``about:blank#owned-…``, another process's check or
    login) are never a match.
    """
    ctx = browser.contexts[0] if browser.contexts else None
    pages = [
        pg
        for pg in (ctx.pages if ctx is not None else [])
        if not _is_owned_marker(pg.url)
    ]
    if url_substr:
        matches = [pg for pg in pages if url_substr in pg.url]
        if len(matches) <= 1:
            return ctx, (matches[0] if matches else None)
        tids = [_page_target_id(pg) for pg in matches]
        pick = _newest_opened(tids)
        how = "the one `open` created last"
        if pick is None:
            pick, how = 0, "no open record — the first in attach order"
        chosen = tids[pick] or "?"
        print(
            f"⚠ eval --url {url_substr!r}: {len(matches)} tabs match — evaluating "
            f"in target={chosen} ({how}); use -T <id> to address a tab exactly "
            "(`open` prints target=<id>)",
            file=sys.stderr,
        )
        return ctx, matches[pick]
    content = [pg for pg in pages if not _is_blank(pg.url)]
    if content:
        return ctx, content[-1]
    return ctx, (pages[-1] if pages else None)


def _page_target_id(page: Any) -> str | None:
    """A Playwright page's CDP target id (``Target.getTargetInfo``); None when
    it cannot be read."""
    try:
        session = page.context.new_cdp_session(page)
        try:
            info = session.send("Target.getTargetInfo").get("targetInfo") or {}
        finally:
            session.detach()
    except Exception:  # pylint: disable=broad-exception-caught
        return None
    tid = info.get("targetId") if isinstance(info, dict) else None
    return tid if isinstance(tid, str) and tid else None


def _newest_opened(tids: Sequence[str | None]) -> int | None:
    """Index of the target `open` created last, by `tabs.json` ``created``
    (tp#1283); None when the state is unreadable or no target has a record.

    A lock-free read: a torn or busy state only loses the preference, never
    the eval."""
    try:
        targets = _tabstate_read()["targets"]
    except (TabStateError, OSError):
        return None
    best: int | None = None
    best_t = float("-inf")
    for i, tid in enumerate(tids):
        entry = targets.get(tid) if tid else None
        created = entry.get("created") if isinstance(entry, dict) else None
        if isinstance(created, bool) or not isinstance(created, (int, float)):
            continue
        if created > best_t:
            best, best_t = i, float(created)
    return best


def _strip_query(url: str) -> str:
    """URL without query/fragment or trailing slash — for tab-reuse matching."""
    return url.split("#", 1)[0].split("?", 1)[0].rstrip("/")


def _tab_hint(url: str) -> str:
    """Origin-only rendering of a tab URL for `status` and the `eval --url`
    no-match error.

    Only ``scheme://host[:port]`` survives: the path, query, fragment and
    userinfo are withheld because a password-reset tab, a magic-link tab or a
    ``data:`` page carries its secret there, and the error line lands in logs
    and LLM transcripts (tp#337). A URL without a hostname collapses to
    ``<scheme>:…``, except the literal ``about:blank`` (the "only a blank tab —
    use `open`" signal). Fails closed: a malformed URL renders as a placeholder
    and none of its bytes reach the output. Hostnames are NOT promised secret —
    they are the ``--url`` selector's own vocabulary, and `open` already prints
    every navigated URL.
    """
    if not url:
        return "(empty)"
    if url == "about:blank":
        return url
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port  # both raise on malformed input
    except ValueError:
        return "<unparseable url>"
    if not host:
        return f"{parts.scheme}:…" if parts.scheme else "<unparseable url>"
    if not host.isprintable():  # urlsplit lets control characters through
        return "<unparseable url>"
    if ":" in host:  # IPv6 literal — urlsplit strips the brackets
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def _tab_title(title: object, url: object) -> str:
    """Fail-closed rendering of a tab title for `status`.

    Chrome titles a page that has no ``<title>`` with its own URL minus the
    scheme — path and query included — so a title-less OAuth callback or
    magic-link hop would print its token through the title column even once
    the URL column is origin-only (tp#365). A title contained in the raw or
    the percent-decoded URL therefore renders as ``(untitled)``, as does a
    non-string, blank or non-printable one (a newline in ``document.title``
    would forge output lines). Long titles are cut at 100 characters. A site
    that deliberately writes a secret into its own ``<title>`` is site
    content — the same bytes every CDP client reads — and outside this guard.
    """
    if not isinstance(title, str) or not title.strip():
        return "(untitled)"
    if isinstance(url, str) and url:
        if title in url or title in urllib.parse.unquote(url):
            return "(untitled)"
    if not title.isprintable():
        return "(untitled)"
    if len(title) > 100:
        return title[:97] + "…"
    return title


def _tab_line(target: dict[str, object], full_urls: bool = False) -> str:
    """One `status` tab line: fail-closed title, origin-only URL.

    ``full_urls`` puts the raw URL in the URL column — the title column still
    goes through `_tab_title` (the flag opts into raw URLs, not raw bytes on
    stdout). A ``url`` that is not a string never reaches `_tab_hint`.
    """
    url = target.get("url")
    title = _tab_title(target.get("title"), url)
    if url is None:
        hint = "(empty)"
    elif not isinstance(url, str):
        hint = "<unparseable url>"
    elif full_urls:
        hint = url or "(empty)"
    else:
        hint = _tab_hint(url)
    return f"   - {title}  →  {hint}"


def _open_new_raw(
    port: int, url: str, keep: bool = False, wait_s: float | None = None
) -> int:
    """`open` (and `open -N`): a NEW background tab over raw CDP; prints
    ``target=<id>``.

    No Playwright attach (it waits for every page target, so one heavy or
    wedged foreign tab would slow this down — tp#786). Registers; takes no
    lease. Exit 1 when the tab cannot be created, or did not navigate within
    `wait_s` (`-w`, default OPEN_LOAD_BUDGET_S; the tab is closed and no
    ``target=`` line is printed — tp#1900). The tab's opener (agent
    session, cwd) goes to the tab state (tp#1109, best effort); with `keep`
    (`-k`) it is also pinned, and a pin that cannot be recorded is exit 1
    (the tab stays open, its ``target=`` line is printed).
    """
    _require_up(port)  # exit 1 down / 76 unresponsive (tp#3206)
    _ensure_page_target(port)  # zero tabs: createTarget may open a window
    release = _registry_register("browser.py", _purpose(), port)
    try:
        ws_url = _browser_ws_url(port)
        if not ws_url:
            return _fail("could not create a background tab (Target.createTarget).")
        tid, why, info = _open_create_target(port, ws_url, url, wait_s)
        if tid is None:
            return _fail(why)
        print(f"✓ Opened: {info.get('url', url)}  (title: {info.get('title', '')!r})")
        print(f"target={tid}")
        try:
            _tabstate_record_open(tid, info.get("url", url), keep=keep)
        except (TabStateError, OSError) as exc:
            if keep:
                return _fail(f"pin NOT recorded for {_id8(tid)}: {exc}")
            print(f"⚠ tab state not updated (open): {exc}", file=sys.stderr)
        return 0
    finally:
        release()


def _reuse_same_url_tab(port: int, url: str) -> bool:
    """`open -r`: navigate the oldest tab already on `url` (compared without
    query/fragment); False when there is none. Manual use only (tp#786)."""
    pw, browser = _connect(port)
    try:
        ctx = browser.contexts[0] if browser.contexts else None
        base = _strip_query(url)
        pages = ctx.pages if ctx is not None else []
        same = [pg for pg in pages if _strip_query(pg.url) == base]
        if not same:
            return False
        page = same[0]  # oldest match
        page.goto(url, wait_until="domcontentloaded")
        print(f"✓ Reused tab: {page.url}  (title: {page.title()!r})")
        return True
    finally:
        browser.close()  # detaches CDP; the real browser keeps running
        pw.stop()


def cmd_open(
    port: int,
    url: str,
    *,
    reuse: bool = False,
    new: bool = False,
    keep: bool = False,
    wait_s: float | None = None,
) -> int:
    """Open URL in a NEW background tab; prints ``target=<id>`` (tp#863).

    Never navigates a tab it did not create: a blank tab may be another
    client's fresh `open -N` handoff (``about:blank`` until its URL commits),
    so there is no blank-tab reuse. `reuse` (-r, manual use only) first
    navigates an existing tab already on this URL and opens a new tab only
    when there is none. `new` (-N) is the default, kept as an explicit flag.
    `wait_s` (-w) is the new tab's total navigate deadline (default
    OPEN_LOAD_BUDGET_S), clamped to OPEN_WAIT_MAX_S (tp#1900).
    """
    if reuse and not new and _reuse_same_url_tab(port, url):
        return 0
    if wait_s is not None:
        wait_s = min(wait_s, OPEN_WAIT_MAX_S)
    return _open_new_raw(port, url, keep=keep, wait_s=wait_s)


def _eval_watchdog_fire(timeout_s: float) -> None:
    """`eval`'s deadline expired: say so and leave NOW, from the timer thread.

    ``os._exit`` because the main thread is blocked inside Playwright, where no
    exception can reach it. Skipping the atexit handlers is safe: the registry
    flock dies with the process and `_registry_live_clients` reaps the file.
    """
    sys.stderr.write(
        f"❌ eval: no result after {timeout_s:g}s (tab unresponsive or expression "
        "never settled)\n"
    )
    sys.stderr.flush()
    _journal("watchdog", command="eval", timeout_s=timeout_s)  # never raises
    os._exit(1)  # pylint: disable=protected-access


def cmd_eval(
    port: int,
    js: str,
    url_substr: str | None,
    timeout_s: float = EVAL_TIMEOUT_S,
    target: str | None = None,
) -> int:
    """Eval a JS expression in a tab and print the JSON result.

    ``timeout_s`` is a Python-side hard deadline over the whole command, armed
    BEFORE the attach: a timer inside the page could not bound it, because it
    would run in the very renderer that stopped answering (tp#693). An
    abandoned expression may keep running in the page.
    """
    watchdog = threading.Timer(timeout_s, _eval_watchdog_fire, args=(timeout_s,))
    watchdog.daemon = True
    watchdog.start()
    try:
        if target is not None:
            return _eval_target_raw(port, target, js, timeout_s)
        return _eval_attached(port, js, url_substr)
    finally:
        watchdog.cancel()


def _cdp_exception_line(details: object) -> str:
    """One printable line (≤200 chars) from a CDP ``exceptionDetails``."""
    text = ""
    if isinstance(details, dict):
        exc = details.get("exception")
        desc = exc.get("description") if isinstance(exc, dict) else None
        text = desc if isinstance(desc, str) and desc else str(details.get("text", ""))
    line = (text.splitlines() or ["JS exception"])[0]
    line = "".join(ch if ch.isprintable() else "?" for ch in line)
    return line[:200] or "JS exception"


def _eval_target_raw(port: int, tid: str, js: str, budget_s: float) -> int:
    """`eval -T`: ``Runtime.evaluate`` on target `tid`'s own websocket; print JSON.

    Registers (no lease), finds `tid` in ``/json/list`` and sends ONE
    ``Runtime.evaluate`` with ``awaitPromise`` and ``returnByValue`` under what
    is left of `budget_s`. A JS exception, a missing target or a timeout is a
    ❌ line and exit 1. ``undefined`` prints ``null``; a value JSON cannot hold
    (NaN, Infinity, -0, a BigInt) prints as its JS spelling in a string.
    """
    deadline = time.monotonic() + budget_s

    def left() -> float:
        return max(0.0, deadline - time.monotonic())

    _require_up(port)  # exit 1 down / 76 unresponsive (tp#3206)
    release = _registry_register("browser.py", _purpose(), port)
    try:
        listing = _cdp_get(port, "/json/list", timeout=max(0.01, min(2.0, left())))
        if not isinstance(listing, list):
            return _fail("could not read the tab list — nothing evaluated.")
        found = next(
            (t for t in listing if isinstance(t, dict) and t.get("id") == tid), None
        )
        ws_url = found.get("webSocketDebuggerUrl") if found else None
        if not isinstance(ws_url, str) or not ws_url:
            return _fail(
                f"no tab with target id {_id8(tid)} (closed, or not attachable) — "
                "nothing evaluated."
            )
        res = _cdp_ws_call(
            ws_url,
            "Runtime.evaluate",
            {"expression": f"({js})", "awaitPromise": True, "returnByValue": True},
            left(),
        )
        if res.status == "timeout":
            return _fail(
                f"eval: no result after {budget_s:g}s (tab unresponsive or "
                "expression never settled)"
            )
        if res.status != "ok" or res.error:
            return _fail(f"eval -T {_id8(tid)}: {res.error or res.status}")
        out = res.result or {}
        if out.get("exceptionDetails"):
            return _fail(f"eval -T: {_cdp_exception_line(out['exceptionDetails'])}")
        remote = out.get("result")
        remote = remote if isinstance(remote, dict) else {}
        value = remote.get("value", remote.get("unserializableValue"))
        print(json.dumps(value, indent=2, default=str))
        _tabstate_touch(tid)
        return 0
    finally:
        release()


def _eval_attached(port: int, js: str, url_substr: str | None) -> int:
    """`eval`'s attach-pick-evaluate body (the watchdog is the caller's)."""
    pw, browser = _connect(port)
    try:
        ctx, page = _match_page(browser, url_substr)
        if page is None:
            # Tabs are named by origin only (tp#337): the path, query, fragment
            # and userinfo of a reset/magic-link/data: tab are secrets, and this
            # line lands in logs and transcripts. Deduplicate ALL hints first
            # (first-appearance order, ×N per repeated origin), THEN cap at 8 —
            # the "+N more" unit is origins, not tabs.
            counts: dict[str, int] = {}
            for pg in ctx.pages if ctx is not None else []:
                hint = _tab_hint(pg.url)
                counts[hint] = counts.get(hint, 0) + 1
            hints = [h if n == 1 else f"{h} ×{n}" for h, n in counts.items()]
            open_tabs = ", ".join(hints[:8]) or "none"
            if len(hints) > 8:
                open_tabs += f", … (+{len(hints) - 8} more origins)"
            return _fail(
                f"No tab matching {url_substr!r} — nothing evaluated. Open one "
                f"first: browser.py open <url>. Open tabs: {open_tabs}"
            )
        result = page.evaluate(f"() => ({js})")
        print(json.dumps(result, indent=2, default=str))
        _touch_page(page)
        return 0
    finally:
        browser.close()
        pw.stop()


def _touch_page(page: Any) -> None:
    """`_tabstate_touch` for a Playwright page (its target id via CDP; best effort)."""
    tid = _page_target_id(page)
    if tid:
        _tabstate_touch(tid)


# `eval-fresh`: how long the fresh tab may take to reach readyState "complete".
EVAL_FRESH_READY_S = 15.0
EVAL_FRESH_POLL_S = 0.25


def _eval_fresh_in(page, js: str) -> tuple[str, object]:
    """`eval-fresh`'s body in its own tab: ``("ok", value)``, ``("not-ready",
    None)`` or ``("error", one printable line)``."""
    from playwright.sync_api import Error as PlaywrightError

    deadline = time.monotonic() + EVAL_FRESH_READY_S
    while True:
        try:
            state = page.evaluate("() => document.readyState")
        except PlaywrightError:
            state = ""  # mid-navigation: the context was replaced
        if state == "complete":
            break
        if time.monotonic() >= deadline:
            return "not-ready", None
        page.wait_for_timeout(EVAL_FRESH_POLL_S * 1000)
    try:
        return "ok", page.evaluate(f"() => ({js})")
    except PlaywrightError as exc:
        line = (str(exc).splitlines() or ["JS error"])[0]
        return "error", "".join(c if c.isprintable() else "?" for c in line)[:200]


def cmd_eval_fresh(
    port: int, url: str, js: str, timeout_s: float = EVAL_TIMEOUT_S
) -> int:
    """`eval-fresh URL JS`: evaluate in a fresh tab of its own, then close it.

    The tab is created, loaded, evaluated and closed inside this one process
    (`_background_page_run`: owned, ledgered, closed over raw CDP), under a
    `LoginDeadline` of `timeout_s` armed even inside a guided login (its -t
    is a promise). Exit 0 + the JSON result; 1 not ready within
    EVAL_FRESH_READY_S, a JS error or no tab; 2 a non-http(s) URL; 75 busy;
    124/125 the deadline fired. Never selects or navigates another tab.
    """
    try:
        scheme = urllib.parse.urlsplit(url).scheme
    except ValueError:
        scheme = ""
    if scheme not in ("http", "https"):
        print("❌ eval-fresh: URL must be http(s)", file=sys.stderr)
        return 2
    hint = _tab_hint(url)
    with _login_deadline(port, "eval-fresh", hint, timeout_s, always=True):
        res = _background_page_run(
            port, url, None, functools.partial(_eval_fresh_in, js=js)
        )
    if res is None:
        return _fail(f"eval-fresh: could not load {hint} in a fresh background tab")
    kind, value = res
    if kind == "not-ready":
        return _fail(
            f"eval-fresh: {hint} did not finish loading within "
            f"{EVAL_FRESH_READY_S:g}s — nothing evaluated"
        )
    if kind == "error":
        return _fail(f"eval-fresh: {value}")
    print(json.dumps(value, indent=2, default=str))
    return 0


# ---------------------------------------------------------------------------
# doctor — certify a RUNNING browser without touching a single real tab
# ---------------------------------------------------------------------------
# `status` answers "does the browser reply?"; `doctor` answers "can it actually
# be DRIVEN?" — and proves it the only way that is safe on a shared, logged-in
# browser: on a disposable `data:` page of its own, under the interaction lease
# (so no other driver is clicking meanwhile), with every step bounded by a
# timeout or a JS sentinel. The frontmost app and the window z-order are
# snapshotted before and after, because the whole point of the background launch
# is that driving the browser NEVER steals focus: a probe that raised the window
# is a regression to report, not a detail to shrug at.

DOCTOR_MARKS = {"ok": "✅", "warn": "⚠", "fail": "❌"}
# The probe page: a title to recognise it by, and one button whose handler sets
# a sentinel — so a click is VERIFIED from the page instead of inferred from the
# absence of an exception.
DOCTOR_PROBE_URL = (
    "data:text/html,<title>doctor-probe</title>"
    '<button id="b" onclick="window.__clicked=1">go</button>'
)
# Chrome percent-encodes the quotes and spaces of that URL once it is loaded, so
# a probe tab is recognised by this prefix plus the title word, never by the
# full string — and that pair matches nothing but our own throwaway pages.
DOCTOR_PROBE_PREFIX = "data:text/html"
# Rendering liveness: 2 nested requestAnimationFrame callbacks (Playwright's own
# "element is stable" criterion) RACED against a 5 s setTimeout sentinel. The
# race is what bounds the evaluate — an occluded window whose rendering macOS
# paused never fires a frame, and without the sentinel the evaluate would hang
# forever instead of reporting the freeze.
DOCTOR_RAF_JS = """() => {
  const t0 = performance.now();
  const frames = new Promise((res) =>
    requestAnimationFrame(() => requestAnimationFrame(() => res(true))));
  const sentinel = new Promise((res) => setTimeout(() => res(false), 5000));
  return Promise.race([frames, sentinel]).then(
    (alive) => ({ alive, delta: performance.now() - t0 }));
}"""
# How a Chrome-for-Testing window identifies itself as an app/window owner
# (matched case-insensitively): "Google Chrome for Testing".
CHROME_OWNER_MARK = "chrome for testing"
# One-line AppleScript for `osascript -e`: the name of the active application.
FRONTMOST_OSASCRIPT = (
    'tell application "System Events" to get name of first process '
    "whose frontmost is true"
)


def _doctor_add(log: list[str], level: str, check: str, detail: str) -> None:
    """Print one ``✅/⚠/❌ <check>: <detail>`` line; record its level in `log`.

    The log is nothing but the list of levels — the verdict counts them — and
    printing as we go keeps a probe that takes seconds readable in real time.
    """
    print(f"{DOCTOR_MARKS[level]} {check}: {detail}")
    log.append(level)


def _exc_line(exc: BaseException) -> str:
    """The first, clipped line of an exception message — enough to diagnose."""
    lines = str(exc).strip().splitlines()
    return lines[0][:160] if lines else type(exc).__name__


def _is_probe_url(url: str) -> bool:
    """True only for one of doctor's own disposable probe pages.

    Deliberately narrow: a bare ``data:text/html`` test would also match a page
    somebody else opened, and doctor closes what this matches.
    """
    return url.startswith(DOCTOR_PROBE_PREFIX) and "doctor-probe" in url


def _frontmost_app() -> str | None:
    """The name of the frontmost macOS application, or None if unreadable.

    Read through System Events, which needs Automation permission for the
    calling terminal; a refusal (or any other osascript failure) is reported as
    a SKIPPED check, never as a violation — not knowing is not a regression.
    """
    try:
        res = subprocess.run(
            ["osascript", "-e", FRONTMOST_OSASCRIPT],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout.strip() or None


def _quartz_module() -> Any:
    """The ``Quartz`` module if it is importable right now, else None."""
    try:
        import Quartz

        return Quartz
    except ImportError:
        return None


def _import_quartz() -> Any:
    """Quartz, self-healing ONE pyobjc install if missing; None if unavailable.

    pyobjc is NOT one of this script's dependencies (`ensure_deps`) — the window
    z-order check is the only thing that wants it — so it is installed on first
    need, into the same isolated venv and the same way a dep added after that
    venv was created is. If the install (no uv, no network) or the re-import
    fails, the caller degrades to a frontmost-only comparison.
    """
    quartz = _quartz_module()
    if quartz is not None:
        return quartz
    venv_python = CACHE_DIR / "venv" / "bin" / "python3"
    print(
        "doctor: installing pyobjc-framework-Quartz (window z-order check)…",
        file=sys.stderr,
    )
    try:
        subprocess.run(
            [
                "uv",
                "pip",
                "install",
                "--python",
                str(venv_python),
                "pyobjc-framework-Quartz",
            ],
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return _quartz_module()


def _window_owners() -> list[str] | None:
    """Owner app of every ordinary on-screen window, FRONT to BACK; None if unknown.

    ``CGWindowListCopyWindowInfo`` lists windows in z-order, frontmost first.
    Only layer 0 — the normal window layer — is kept: menu bars, the Dock,
    tooltips and other overlays appear and vanish on their own and would make
    the before/after comparison noisy without saying anything about who raised
    whose window.
    """
    quartz = _import_quartz()
    if quartz is None:
        return None
    owners: list[str] = []
    try:
        infos = quartz.CGWindowListCopyWindowInfo(
            quartz.kCGWindowListOptionOnScreenOnly
            | quartz.kCGWindowListExcludeDesktopElements,
            quartz.kCGNullWindowID,
        )
        for info in infos or []:
            if int(info.get("kCGWindowLayer") or 0) != 0:
                continue
            owners.append(str(info.get("kCGWindowOwnerName") or "?"))
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    return owners


def _window_snapshot() -> dict | None:
    """The desktop right now: ``{"frontmost", "owners"}``; None when not on macOS.

    Either field is None when that particular reading is unavailable (no
    Automation permission, no pyobjc), which the caller reports as a skipped
    check and then leaves out of the comparison.
    """
    if sys.platform != "darwin":
        return None
    return {"frontmost": _frontmost_app(), "owners": _window_owners()}


def _chrome_z_index(owners: list[str]) -> int:
    """Front-most z-order index of a Chrome-for-Testing window in `owners`.

    ``len(owners)`` — behind everything listed — when the shared browser has no
    on-screen window at all, so "its window appeared" compares as a move UP
    exactly like "its window was raised" does.
    """
    for i, name in enumerate(owners):
        if CHROME_OWNER_MARK in name.lower():
            return i
    return len(owners)


def _windows_verdict(before: dict, after: dict) -> tuple[str, str]:
    """Compare two `_window_snapshot`s: ``(level, message)`` for one check line.

    The invariant being certified is that DRIVING the browser never raises it: a
    tab-level ``bring_to_front``, a click and a screenshot must leave the
    desktop as they found it. Exactly two differences are real failures — the
    browser became frontmost, or it climbed the z-order — because only the
    browser can cause those. Every other difference is somebody using their Mac
    while doctor ran, which is reported as a warning to rerun on a quiet desktop
    rather than as a false accusation. Unknown readings are not compared at all.
    """
    fbefore, fafter = before.get("frontmost"), after.get("frontmost")
    obefore, oafter = before.get("owners"), after.get("owners")
    front_known = isinstance(fbefore, str) and isinstance(fafter, str)
    owners_known = isinstance(obefore, list) and isinstance(oafter, list)
    front_changed = front_known and fbefore != fafter
    owners_changed = owners_known and obefore != oafter
    if front_changed and CHROME_OWNER_MARK in str(fafter).lower():
        return "fail", (
            f"the browser RAISED ITSELF to the front ({fbefore!r} → {fafter!r}) "
            "— driving it must never steal focus"
        )
    if owners_known:
        zbefore = _chrome_z_index(list(obefore or []))
        zafter = _chrome_z_index(list(oafter or []))
        if zafter < zbefore:
            return "fail", (
                f"the browser moved UP the window z-order (index {zbefore} → "
                f"{zafter}) — something raised its window"
            )
    if front_changed or owners_changed:
        return "warn", (
            "window order changed by user activity (not the browser) — rerun "
            "doctor on a quiet desktop to confirm"
        )
    compared = (
        " + ".join(
            name
            for name, known in (
                ("frontmost app", front_known),
                ("z-order", owners_known),
            )
            if known
        )
        or "nothing — both readings unavailable"
    )
    return "ok", f"unchanged by the probe ({compared})"


def _doctor_lifecycle(log: list[str], port: int) -> bool:
    """Validate the lifecycle record against reality; True if a browser is up.

    Every entry `_lifecycle_problems` reports is an INVARIANT violation (two
    roots on one profile, a record that disagrees with the live browser, crash
    debris), so each becomes a ❌ here — where `status`, a pure report, only
    lists them.
    """
    problems = _lifecycle_problems(port)
    for problem in problems:
        _doctor_add(log, "fail", "lifecycle", problem)
    if not problems:
        rec = _lifecycle_read()
        if rec is None:
            _doctor_add(
                log, "ok", "lifecycle", "no record — nothing is recorded as running"
            )
        else:
            _doctor_add(
                log,
                "ok",
                "lifecycle",
                f"record agrees with the live browser: {rec.get('state')}/"
                f"{rec.get('mode')}, pid {rec.get('pid')} (since {rec.get('iso')})",
            )
    return _is_up(port)


def _doctor_mode(log: list[str], port: int) -> None:
    """Certify the headless invariant (tp#836): mode, desired mode, headed lease.

    ❌ when the browser runs headed without a live headed lease (the preflight
    revert failed or something launched it behind browser.py's back); headed
    under a live lease is a guided login in progress (⚠, informational).
    """
    mode = _browser_mode(port)
    lease = _headed_lease_live()
    lease_line = _headed_lease_describe()
    if mode == "headless":
        _doctor_add(log, "ok", "mode", "headless")
    elif mode == "headed" and lease is not None:
        _doctor_add(
            log, "warn", "mode", f"headed inside a guided login — lease {lease_line}"
        )
    elif mode == "headed":
        _doctor_add(
            log,
            "fail",
            "mode",
            f"HEADED without a live guided-login lease (lease: {lease_line}) — "
            "run: browser.py switch headless",
        )
    else:
        _doctor_add(log, "fail", "mode", "unknown — /json/version did not answer")
    _doctor_add(
        log, "ok", "desired mode", f"{_desired_mode_state()} ({DESIRED_MODE_FILE})"
    )
    if lease is None:
        _doctor_add(log, "ok", "headed lease", lease_line)


def _doctor_coordination(log: list[str], port: int) -> None:
    """Report who else is attached over CDP — informational, never a failure.

    Turning an unregistered client into a refusal is `switch`'s job: it has to
    fail closed BEFORE it kills a browser somebody else is driving. Doctor only
    certifies, so an unknown (or unverifiable) client is a ⚠ that leaves the
    exit code alone. Listing the registrations also reaps dead ones.
    """
    live = _registry_live_clients()
    if live:
        listing = "; ".join(_describe_client(rec) for rec in live)
        _doctor_add(log, "ok", "registered clients", f"{len(live)} attached: {listing}")
    else:
        _doctor_add(log, "ok", "registered clients", "none attached")
    unknown = _unknown_cdp_clients(port)
    if unknown is None:
        _doctor_add(
            log,
            "warn",
            "unregistered clients",
            "cannot verify (lsof missing or failed) — `switch` fails closed in this state",
        )
    elif unknown:
        listing = "; ".join(f"pid {pid}: {cmd[:60]}" for pid, cmd in unknown)
        _doctor_add(
            log,
            "warn",
            "unregistered clients",
            f"{len(unknown)} nobody registered ({listing}) — `switch` would refuse",
        )
    else:
        _doctor_add(log, "ok", "unregistered clients", f"none on port {port}")


def _doctor_windows_before(log: list[str]) -> dict | None:
    """Snapshot the desktop BEFORE the probe; None when there is nothing to compare."""
    before = _window_snapshot()
    if before is None:
        _doctor_add(log, "warn", "window checks", "skipped (not macOS)")
        return None
    if before.get("frontmost") is None:
        _doctor_add(
            log,
            "warn",
            "frontmost check",
            "skipped (osascript could not name the frontmost app — Automation "
            "permission?)",
        )
    if before.get("owners") is None:
        _doctor_add(
            log,
            "warn",
            "z-order check",
            "skipped (pyobjc-framework-Quartz unavailable)",
        )
    if before.get("frontmost") is None and before.get("owners") is None:
        return None
    owners = before.get("owners")
    _doctor_add(
        log,
        "ok",
        "window snapshot",
        f"frontmost {before.get('frontmost')!r}, "
        + (
            f"{len(owners)} on-screen window(s)"
            if owners is not None
            else "z-order unknown"
        ),
    )
    return before


def _doctor_windows_after(log: list[str], before: dict) -> None:
    """Re-snapshot the desktop and judge whether the probe disturbed it."""
    after = _window_snapshot()
    if after is None:
        _doctor_add(
            log, "warn", "window order", "could not re-read the desktop after the probe"
        )
        return
    level, message = _windows_verdict(before, after)
    _doctor_add(log, level, "window order", message)


def _doctor_raf(log: list[str], page, *, escalated: bool) -> bool:
    """rAF liveness: does the (usually occluded) window still paint frames?

    The check that would have caught the 2026-08-19 regression, where macOS
    paused rendering for the occluded background window and EVERY driver's
    clicks timed out on Playwright's "element is stable" wait — 2 consecutive
    animation frames, exactly what is measured here. Returns True when alive.
    With ``escalated=False`` a frozen result is only a ⚠ — the caller retries
    after ``bring_to_front``; the second attempt (``escalated=True``) is the
    real verdict. (The 5 s setTimeout sentinel that bounds the evaluate relies
    on ``--disable-background-timer-throttling``, which ``up`` always sets.)
    """
    from playwright.sync_api import Error as PlaywrightError

    label = "rendering (rAF, after bring_to_front)" if escalated else "rendering (rAF)"
    try:
        result = page.evaluate(DOCTOR_RAF_JS)
    except PlaywrightError as exc:
        _doctor_add(log, "fail", label, f"evaluate failed: {_exc_line(exc)}")
        return False
    if not isinstance(result, dict):
        _doctor_add(log, "fail", label, f"unexpected probe result {result!r}")
        return False
    delta = result.get("delta")
    took = f"{float(delta):.0f} ms" if isinstance(delta, int | float) else "? ms"
    if result.get("alive"):
        _doctor_add(
            log,
            "ok",
            label,
            f"2 animation frames in {took} — the window paints while occluded",
        )
        return True
    if not escalated:
        _doctor_add(
            log,
            "warn",
            label,
            f"no animation frame within 5000 ms ({took}) — rendering is frozen "
            "(bring_to_front is the escalation, only inside a guided login)",
        )
        return False
    _doctor_add(
        log,
        "fail",
        label,
        f"no animation frame within 5000 ms ({took}) even after bring_to_front "
        "— rendering is frozen, so every click will time out",
    )
    return False


def _doctor_click(log: list[str], page) -> None:
    """A REAL click on the probe button — normal actionability, never forced.

    ``force=True`` would skip precisely the hit-testing and stability waits that
    a frozen or occluded window breaks, i.e. it would make this check pass while
    every consumer's click still failed. The button's handler sets
    ``window.__clicked``, so success is read back from the page.
    """
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.click("#b", timeout=8000)
        clicked = page.evaluate("() => window.__clicked === 1")
    except PlaywrightError as exc:
        _doctor_add(log, "fail", "click", f"page.click('#b') failed: {_exc_line(exc)}")
        return
    if clicked:
        _doctor_add(
            log, "ok", "click", "the button was clicked and its handler ran (no force)"
        )
    else:
        _doctor_add(
            log, "fail", "click", "click() returned but the handler set no sentinel"
        )


def _doctor_screenshot(log: list[str], page) -> None:
    """A bounded screenshot, kept in memory — the capture path consumers rely on."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        shot = page.screenshot(timeout=10000)
    except PlaywrightError as exc:
        _doctor_add(
            log, "fail", "screenshot", f"page.screenshot() failed: {_exc_line(exc)}"
        )
        return
    if len(shot) < 1000:
        _doctor_add(
            log,
            "warn",
            "screenshot",
            f"only {len(shot)} bytes — suspiciously small for a real capture",
        )
    else:
        _doctor_add(
            log,
            "ok",
            "screenshot",
            f"{len(shot)} bytes captured in memory (no file written)",
        )


def _doctor_drivability(log: list[str], page, port: int = DEFAULT_CDP_PORT) -> None:
    """The bounded drivability checks on the probe page, in consumer order.

    ``bring_to_front`` is an ESCALATION, not a default: on Chrome for Testing
    151 ``Page.bringToFront`` can raise the window and even steal macOS focus
    (measured 2026-08-20, reproducible), so the probe only reaches for it when
    rendering is actually frozen — exactly the situation in which a consumer
    would need it — and flags the escalation so the window checks that follow
    are read in that light. Headless, or outside the guided login that holds
    the headed lease, it never escalates (tp#836): a frozen frame is a ❌.
    """
    from playwright.sync_api import Error as PlaywrightError

    held = _headed_lease_held()
    if _doctor_raf(log, page, escalated=False):
        _doctor_add(
            log,
            "ok",
            "bring_to_front",
            "not needed — rendering is alive without it (and on CfT 151 it can "
            "raise the window / steal focus)",
        )
    elif _bring_to_front_skip(_browser_mode(port) if held else None, held):
        # Headless (or headed outside the guided login that owns the window):
        # never escalate — frozen rendering is the verdict, not a raise.
        _doctor_add(
            log,
            "fail",
            "rendering (rAF)",
            "frozen and NOT escalated — bring_to_front only inside a guided "
            "login (headless rendering should never freeze)",
        )
    else:
        try:
            _bring_to_front(page, "doctor", port)
            _doctor_add(
                log,
                "warn",
                "bring_to_front",
                "escalated: rendering was frozen without it — NOTE: on CfT 151 "
                "this can raise the window / steal focus",
            )
        except PlaywrightError as exc:
            _doctor_add(
                log,
                "fail",
                "bring_to_front",
                f"bring_to_front() failed: {_exc_line(exc)}",
            )
        _doctor_raf(log, page, escalated=True)
    _doctor_click(log, page)
    _doctor_screenshot(log, page)


def _doctor_open_probe(log: list[str], port: int, created: list[str]) -> bool:
    """Create the disposable probe tab in the BACKGROUND; True if it loaded.

    Created over CDP with ``background: true`` (see `_open_background_tab`) so
    it cannot raise the window, and this connection is then dropped again:
    Playwright only adopts targets that already existed when it attached, so the
    page object has to come from a FRESH connection. The new target's id is
    appended to `created` the moment it exists, so the caller's cleanup can
    close it by id even when Playwright never gets to see it.
    """
    pw, browser = _connect(port)
    try:
        info = _open_background_tab(port, browser, DOCTOR_PROBE_URL)
        if info.get("id"):
            created.append(str(info["id"]))
    finally:
        browser.close()
        pw.stop()
    url = str(info.get("url") or "")
    if not _is_probe_url(url):
        _doctor_add(
            log,
            "fail",
            "probe setup",
            f"the background probe tab never loaded (target url {url!r})",
        )
        return False
    _doctor_add(
        log,
        "ok",
        "probe page",
        f"disposable data: tab created in the background (title {info.get('title')!r})",
    )
    return True


def _close_probe_targets(port: int, browser) -> int:
    """Close every leftover probe target over CDP; return how many were closed.

    The fallback for the one case ``page.close()`` cannot cover: a probe tab
    Playwright never adopted. Scoped by `_is_probe_url`, so it can only ever
    close doctor's own throwaway pages.
    """
    session = browser.new_browser_cdp_session()
    targets = _cdp_get(port, "/json")
    closed = 0
    for t in targets if isinstance(targets, list) else []:
        tid = t.get("id") if isinstance(t, dict) else None
        if tid and _is_probe_url(str(t.get("url") or "")):
            session.send("Target.closeTarget", {"targetId": tid})
            closed += 1
    return closed


def _doctor_contextless(log: list[str], port: int) -> None:
    """Name every target without a browser context (``Target.getTargets``).

    Such a target (a zombie service worker whose context was disposed) makes a
    raw Playwright ``connect_over_cdp`` assert on attach; browser.py's own
    attaches and `register-exec` wrappers go through the filtering relay. Every
    target is named (no cap), origin only. Only ever ✅ or ⚠: never changes
    doctor's exit code.
    """
    infos = _target_infos(port)
    if infos is None:
        _doctor_add(log, "warn", "context-less targets", "inventory unavailable")
        return
    found = [i for i in infos if _is_contextless(i)]
    if not found:
        _doctor_add(log, "ok", "context-less targets", "0")
        return
    _doctor_add(
        log,
        "warn",
        "context-less targets",
        f"{len(found)} without a browser context",
    )
    for info in found:
        kind = info.get("type")
        kind_s = kind[:40] if isinstance(kind, str) and kind.isprintable() else "?"
        label = _target_label(info.get("url"), info.get("title"), info.get("targetId"))
        print(f"     {kind_s or '?'} {label}")
    prefix = _instance_prefix(INSTANCE)
    print(
        "     browser.py's own attaches and `register-exec` wrappers go through the "
        "filtering relay; raw Playwright clients die on attach. "
        f"`{prefix}browser.py down && {prefix}browser.py up` clears them."
    )


def _doctor_responsiveness(log: list[str], port: int) -> bool:
    """Probe every tab over raw CDP; False when one is wedged (skip the probe).

    A tab whose renderer answers no CDP command blocks every Playwright attach
    (tp#693) — the drivability probe would only time out behind it, so it is
    skipped and the tab is named instead. An indeterminate result is a ⚠: the
    probe still runs, bounded by CONNECT_TIMEOUT_S.
    """
    report = _probe_targets(port)
    if report.indeterminate:
        _doctor_add(
            log, "warn", "tab responsiveness", f"indeterminate: {report.indeterminate}"
        )
        return True
    hung = report.with_outcome("unresponsive")
    unsure = report.with_outcome("indeterminate")
    if hung:
        names = "; ".join(t.label() for t in hung)
        _doctor_add(
            log,
            "fail",
            "tab responsiveness",
            f"{len(hung)} tab(s) answer no CDP command ({names}) — they block every "
            "Playwright attach; run `browser.py close-hung`. Drivability probe skipped.",
        )
        return False
    if unsure:
        _doctor_add(
            log,
            "warn",
            "tab responsiveness",
            f"{len(unsure)} of {len(report.targets)} tab(s) could not be probed",
        )
        return True
    _doctor_add(
        log,
        "ok",
        "tab responsiveness",
        f"all {len(report.targets)} tab(s) answer CDP",
    )
    return True


# The LAN probe (tp#1663): one LAN URL loaded in doctor's disposable probe tab.
# A browser without a Local Network grant fails every LAN host but the gateway
# with ERR_ADDRESS_UNREACHABLE. Override with the env var; `off` disables it.
LAN_PROBE_ENV = "CLAUDE_BROWSER_LAN_PROBE_URL"
LAN_PROBE_DEFAULT_URL = "https://decide-lan.dom42.space/healthz"
LAN_PROBE_TIMEOUT_S = 10.0
LAN_PROBE_CONNECT_S = 3.0


def _lan_probe_url() -> str | None:
    """The LAN URL doctor loads, or None when disabled (``off``/empty)."""
    raw = os.environ.get(LAN_PROBE_ENV)
    if raw is None:
        return LAN_PROBE_DEFAULT_URL
    raw = raw.strip()
    return None if raw.lower() in ("", "off", "0", "none") else raw


def _lan_host_reachable(url: str) -> bool:
    """True when THIS process opens a TCP connection to the URL's host:port.

    Tells "the browser is denied the LAN" (❌) from "this Mac is not on that
    LAN at all" (⚠, skipped).
    """
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        port = parts.port or {"https": 443, "http": 80}.get(parts.scheme, 0)
    except ValueError:
        return False
    if not host or not port:
        return False
    try:
        with socket.create_connection((host, port), timeout=LAN_PROBE_CONNECT_S):
            return True
    except OSError:
        return False


def _doctor_lan(log: list[str], page: Any) -> None:
    """Load the LAN probe URL in the probe tab; ✅ reached, ❌ denied."""
    from playwright.sync_api import Error as PlaywrightError

    url = _lan_probe_url()
    if url is None:
        _doctor_add(log, "ok", "LAN probe", f"disabled ({LAN_PROBE_ENV}=off)")
        return
    if _launchd_start_allowed():
        _doctor_add(
            log,
            "ok",
            "LAN probe",
            f"skipped: the {INSTANCE} instance needs no LAN (tp#3307)",
        )
        return
    origin = _url_origin(url) or "?"
    if not _lan_host_reachable(url):
        _doctor_add(
            log,
            "warn",
            "LAN probe",
            f"{origin} is unreachable from this process too — not on that LAN? "
            "(skipped)",
        )
        return
    try:
        resp = page.goto(
            url, timeout=LAN_PROBE_TIMEOUT_S * 1000, wait_until="domcontentloaded"
        )
    except PlaywrightError as exc:
        line = _exc_line(exc)
        hint = (
            " — macOS Local Network privacy: the browser runs without a "
            "terminal's grant; relaunch it from a terminal: browser.py up "
            "(tp#1663)"
            if "ERR_ADDRESS_UNREACHABLE" in line
            else ""
        )
        _doctor_add(log, "fail", "LAN probe", f"{origin}: {line}{hint}")
        return
    status = getattr(resp, "status", None) if resp is not None else None
    if isinstance(status, int) and status < 400:
        _doctor_add(log, "ok", "LAN probe", f"{origin} loaded (HTTP {status})")
    else:
        _doctor_add(
            log,
            "warn",
            "LAN probe",
            f"{origin} reached, but answered HTTP {status if status else '?'}",
        )


def _doctor_launch_context(log: list[str], port: int) -> None:
    """✅ the browser inherits a terminal's Local Network grant, ❌ launchd-rooted
    (✅ with the reason for an instance in `LAUNCHD_START_INSTANCES`)."""
    rooted = _browser_launchd_rooted(port)
    if rooted is None:
        _doctor_add(
            log,
            "ok",
            "launch context",
            "not started by launchd (Local Network grant of its launcher)",
        )
        return
    if _launchd_start_allowed():
        _doctor_add(
            log,
            "ok",
            "launch context",
            f"{rooted} — fine: the {INSTANCE} instance visits public hosts "
            "only, launchd may start it (tp#3307)",
        )
        return
    _doctor_add(
        log,
        "fail",
        "launch context",
        f"{rooted} — no LAN access; a terminal `browser.py up` relaunches it (tp#1663)",
    )


def _doctor_probe(log: list[str], port: int) -> None:
    """Drive a disposable probe page and report every drivability check.

    Nothing here touches a real tab: the page is created by
    `_doctor_open_probe`, driven, and closed again in ONE ``finally`` that also
    covers the tab creation and the reconnect — by ``page.close()`` when
    Playwright has the page, else by the created target's id over raw CDP, else
    by the `_is_probe_url` sweep. A timed-out attach is a ❌ line, not a crash.
    A failed check therefore costs a throwaway tab at worst, never a login.
    """

    created: list[str] = []
    pw = browser = page = None
    try:
        if not _doctor_open_probe(log, port, created):
            return
        pw, browser = _connect(port)
        pages = [pg for ctx in browser.contexts for pg in ctx.pages]
        for candidate in pages:
            if _is_probe_url(candidate.url):
                page = candidate
                break
        if page is None:
            _doctor_add(
                log,
                "fail",
                "probe setup",
                f"the probe tab is invisible to Playwright after reconnecting "
                f"({len(pages)} tab(s) seen)",
            )
            return
        _doctor_drivability(log, page, port)
        # Last: it navigates the probe tab away from its probe page.
        _doctor_lan(log, page)
    except BrowserAttachTimeout as exc:
        _doctor_add(log, "fail", "attach", str(exc).replace("\n", " "))
    finally:
        _doctor_probe_cleanup(log, port, page, created, (pw, browser))


def _doctor_probe_cleanup(
    log: list[str], port: int, page: Any, created: list[str], conn: tuple[Any, Any]
) -> None:
    """Close the probe tab however we can, then drop the Playwright connection.

    ``page.close()`` when Playwright has the page; else the created target's id
    over raw CDP (works even when the re-attach timed out); else, with a live
    connection but no id, the `_is_probe_url` sweep. Never raises.
    """
    from playwright.sync_api import Error as PlaywrightError

    pw, browser = conn
    if page is not None:
        with contextlib.suppress(PlaywrightError):
            page.close()
    elif created:
        for tid in created:
            if not _cdp_close_target(port, tid):
                _doctor_add(
                    log,
                    "warn",
                    "probe cleanup",
                    f"could not close the probe tab [id {tid[:8]}]",
                )
    elif browser is not None:
        with contextlib.suppress(PlaywrightError):
            _close_probe_targets(port, browser)
    if browser is not None:
        with contextlib.suppress(PlaywrightError):
            browser.close()
    if pw is not None:
        _stop_playwright_bounded(pw)


def cmd_doctor(port: int) -> int:
    """Certify a RUNNING shared browser end to end; 0 only if nothing FAILED.

    The order is deliberate: the lifecycle record is validated against the live
    process first (a browser that disagrees with its own record is not worth
    probing, and a cleanly DOWN one is not certifiable at all — doctor's job is
    certifying a running browser, so that exits 1), then who else is attached,
    then the desktop snapshot, then whether every tab answers CDP at all (one
    wedged tab blocks every Playwright attach, so the probe is skipped behind
    it), then the probe itself.

    LOCKS: a client registration is held for the WHOLE probe before the
    interaction lease is taken — the documented gate-then-lease order — which
    also keeps a `switch`/`down` from stealing the browser between the probe's
    two CDP connections. ⚠ lines never change the exit code: "somebody else is
    attached" and "you moved a window mid-probe" are facts to report, not
    verdicts to fail on.
    """
    log: list[str] = []
    if not _doctor_lifecycle(log, port):
        _doctor_add(log, "fail", "doctor", "browser is down — nothing to probe")
        return 1
    _doctor_mode(log, port)
    _doctor_launch_context(log, port)
    _doctor_coordination(log, port)
    _doctor_owned_ledgers(log)
    _doctor_reap_idle_stamp(log)
    _doctor_access_team(log, port)
    _doctor_cookie_canary(log, port)
    _doctor_access_sweep(log)
    before = _doctor_windows_before(log)
    release = _registry_register("browser.py", _purpose(), port)
    try:
        with _interaction_lease("doctor") as owner:
            _doctor_add(
                log,
                "ok",
                "interaction lease",
                "inherited from the parent (CLAUDE_BROWSER_LEASE_HELD=1)"
                if owner == "inherited"
                else f"held exclusively for the probe (owner {owner[:8]})",
            )
            _doctor_contextless(log, port)
            if _doctor_responsiveness(log, port):
                _doctor_probe(log, port)
            if before is not None:
                _doctor_windows_after(log, before)
    finally:
        release()
    failed = log.count("fail")
    if failed:
        print(f"❌ doctor: {failed} check(s) failed")
        return 1
    print(f"✅ doctor: all checks passed ({log.count('ok')} ✅, {log.count('warn')} ⚠)")
    return 0


# The portal tab's token candidates: `waldur/auth/token` (the key the app
# reads) alone when present; only without it, up to 3 distinct 40-hex values
# found anywhere in localStorage. Plus the auth method (for the scheme).
_TOKEN_CANDIDATES_JS = (
    "() => { const re=/\\b[0-9a-f]{40}\\b/; const out=[];"
    " const method=localStorage.getItem('waldur/auth/method');"
    " const main=(localStorage.getItem('waldur/auth/token')||'').trim();"
    " if (main) return {tokens:[main], method};"
    " for (let i=0;i<localStorage.length && out.length<3;i++)"
    " {const v=localStorage.getItem(localStorage.key(i)); const m=v&&v.match(re);"
    " if (m && !out.includes(m[0])) out.push(m[0]);}"
    " return {tokens:out, method}; }"
)
PORTAL_API_CONFIG = "https://portal.cscs.ch/api/configuration/"


def _token_candidates(ctx, page) -> tuple[list[str], str | None]:
    """(token candidates, auth method) from the portal tab — ``waldur/auth/
    token`` first; without it 40-hex localStorage values, then the cookies
    sent to the portal (incl. httpOnly ones) — never the whole profile's: a
    40-hex cookie of another site must never be sent to CSCS. ([], None)
    when the page navigates mid-scan (the SPA re-renders): retry."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        got = page.evaluate(_TOKEN_CANDIDATES_JS)
        if isinstance(got, str):  # a single value (older callers' fakes)
            got = {"tokens": [got], "method": None}
        got = got if isinstance(got, dict) else {}
        tokens = [str(t) for t in got.get("tokens") or [] if t]
        raw_method = got.get("method")
        method = raw_method if isinstance(raw_method, str) else None
        if not tokens:
            for ck in ctx.cookies(PORTAL_PROFILE_URL):
                m = HEX40.search(str(ck.get("value", "")))
                if m and m.group(0) not in tokens:
                    tokens.append(m.group(0))
        return tokens, method
    except PlaywrightError:
        return [], None


def _scan_token(ctx, page) -> str | None:
    """The first token candidate of the portal tab (`_token_candidates`), or
    None — a CANDIDATE only: `_capture_and_cache_token` validates it."""
    tokens, _method = _token_candidates(ctx, page)
    return tokens[0] if tokens else None


# The whole token capture (`_capture_and_cache_token`: scans + every API
# call) stays well inside LOGGED_IN_TIMEOUT_S: a network stall exits 1, never
# the deadline's 124.
TOKEN_CAPTURE_BUDGET_S = 60.0
# One portal API call at most.
PORTAL_API_TIMEOUT_S = 15.0


def _api_timeout(deadline: float | None) -> float | None:
    """The timeout of one portal API call: ``PORTAL_API_TIMEOUT_S``, cut to
    what is left before `deadline`; None when nothing is left."""
    if deadline is None:
        return PORTAL_API_TIMEOUT_S
    left = deadline - time.monotonic()
    return min(PORTAL_API_TIMEOUT_S, left) if left > 0.5 else None


def _portal_auth_scheme(method: str | None, deadline: float | None = None) -> list[str]:
    """The Authorization scheme(s) to try, the portal app's own rule:
    ``Token`` for a local/passkey login; else ``Bearer`` only when the
    portal's configuration enables OIDC access tokens
    (``OIDC_ACCESS_TOKEN_ENABLED``), ``Token`` when it says not. A
    configuration that cannot be read decides nothing: both are tried, and a
    token is rejected only when every one is."""
    import requests

    if method in ("local", "passkey"):
        return ["Token"]
    timeout = _api_timeout(deadline)
    if timeout is None:
        return ["Token", "Bearer"]
    try:
        resp = requests.get(
            PORTAL_API_CONFIG,
            headers={"Accept": "application/json"},
            timeout=timeout,
            allow_redirects=False,
        )
        cfg = resp.json() if resp.status_code == 200 else None
    except (requests.RequestException, ValueError):
        cfg = None
    core = cfg.get("WALDUR_CORE") if isinstance(cfg, dict) else None
    if not isinstance(core, dict):
        return ["Token", "Bearer"]
    return ["Bearer"] if core.get("OIDC_ACCESS_TOKEN_ENABLED") is True else ["Token"]


def _validate_portal_token(
    token: str, schemes: list[str], deadline: float | None = None
) -> tuple[str, dict | None, str]:
    """Ask the portal's API whether `token` is live, under each of `schemes`
    in turn: (``valid``, its /users/me/ object, the scheme) on 200 with an
    identity (``uuid``/``username``); (``invalid``, None, "") only when every
    scheme got 401/403; else (``indeterminate``, None, "") — network,
    timeout, 5xx, a redirect, a malformed answer. Never logs the token or a
    response body."""
    undecided = False
    for scheme in schemes:
        state, me = _validate_portal_token_once(token, scheme, deadline)
        if state == PROOF_VALID:
            return state, me, scheme
        undecided = undecided or state == PROOF_UNDECIDED
    return (PROOF_UNDECIDED if undecided else PROOF_INVALID), None, ""


def _validate_portal_token_once(
    token: str, scheme: str, deadline: float | None = None
) -> tuple[str, dict | None]:
    """`_validate_portal_token` for one scheme: valid / invalid (401/403) /
    indeterminate (also when no time is left before `deadline`)."""
    import requests

    timeout = _api_timeout(deadline)
    if timeout is None:
        return PROOF_UNDECIDED, None
    try:
        resp = requests.get(
            PORTAL_API_ME,
            headers={
                "Authorization": f"{scheme} {token}",
                "Accept": "application/json",
            },
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.RequestException:
        return PROOF_UNDECIDED, None
    return _portal_me_answer(resp)


def _portal_me_answer(resp: Any) -> tuple[str, dict | None]:
    """A /users/me/ response: (valid, object) for 200 + identity, (invalid,
    None) for 401/403, (indeterminate, None) for anything else."""
    if resp.status_code in (401, 403):
        return PROOF_INVALID, None
    if resp.status_code != 200:
        return PROOF_UNDECIDED, None
    try:
        data = resp.json()
    except ValueError:
        return PROOF_UNDECIDED, None
    if isinstance(data, dict) and any(
        isinstance(data.get(f), str) and data.get(f) for f in ("uuid", "username")
    ):
        return PROOF_VALID, data
    return PROOF_UNDECIDED, None


def _write_token_cache(token: str) -> None:
    """Cache `token` 0600 — created and tightened BEFORE the write (a
    pre-existing file keeps its old mode through O_CREAT): never
    write-then-chmod, which leaves the token readable by others in between."""
    CSCS_TOKEN_CACHE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(CSCS_TOKEN_CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), 0o600)
        fh.write(token)


def _capture_and_cache_token(ctx, page) -> int:
    """Find the portal tab's DRF token, VALIDATE it against the portal's API
    and cache only a validated one: 0 cached, 2 the server rejects every
    candidate (log in again), 1 no candidate / could not tell.

    Shared by ``cmd_token`` and ``cmd_cscs_login`` so a login flow can grab the
    token from its existing connection instead of reconnecting over CDP (each
    ``connect_over_cdp`` re-attaches to every open tab and costs seconds).
    Resilient to the Waldur SPA navigating/repopulating: scans a few times with
    short waits, then reloads the portal profile once before giving up.
    Error lines name only states and status classes — never a token or body.
    """
    from playwright.sync_api import Error as PlaywrightError

    deadline = time.monotonic() + TOKEN_CAPTURE_BUDGET_S
    tokens: list[str] = []
    method: str | None = None
    for _ in range(4):  # SPA may be mid-navigation / still populating storage
        tokens, method = _token_candidates(ctx, page)
        if tokens:
            break
        page.wait_for_timeout(800)
    if not tokens:  # deterministic fallback: reload to a known-settled state
        try:
            page.goto(PORTAL_PROFILE_URL, wait_until="domcontentloaded")
            page.wait_for_timeout(1500)
        except PlaywrightError:
            pass
        tokens, method = _token_candidates(ctx, page)
    if not tokens:
        return _fail(
            "Logged in, but no portal token found in storage "
            f"({BROKER_CSCS_TOKEN_KEY} is empty). The portal may have changed "
            "where it stores the token — open DevTools → Network → an /api/ "
            "request → Authorization header to find it."
        )
    schemes = _portal_auth_scheme(method, deadline)
    undecided = False
    for token in tokens:
        state, me, scheme = _validate_portal_token(token, schemes, deadline)
        if state == PROOF_VALID and me is not None:
            _write_token_cache(token)
            print(f"✓ Token validated and cached at {CSCS_TOKEN_CACHE} (mode 0600).")
            if scheme != "Token":
                print(
                    f"⚠️ the portal wants '{scheme}' auth — cscs-api.py sends 'Token'.",
                    file=sys.stderr,
                )
            user, email = _printable(me.get("username")), _printable(me.get("email"))
            print(f"✓ Authenticated as: {user} ({email})")
            return 0
        undecided = undecided or state == PROOF_UNDECIDED
    if undecided:
        return _fail(
            "could not verify the portal token (network, timeout or a 5xx) — "
            "nothing cached; check the network, then re-run: browser.py token"
        )
    _fail(
        "the portal's API rejects its stored token — nothing cached; log into "
        "CSCS again (browser.py login cscs)."
    )
    return 2


def _token_in_page(page) -> int:
    """`cmd_token`'s check, in its own fresh tab: the server proof on the
    portal (`cscs_token_proof`), then the validated token cache. 0 cached, 2
    not logged in (the portal's API rejects its token / it sent us to
    Keycloak), 1 cannot tell (network, 5xx, timeout)."""
    _deadline_step("token:goto")
    page.goto(PORTAL_PROFILE_URL, wait_until="domcontentloaded")
    _deadline_step("token:proof")
    proof = str(_broker_cscs_token_proof(page, wait_s=CSCS_PROBE_WAIT_S))
    _result_set(proof_v=PROOF_V)
    if proof == PROOF_INVALID:
        _result_fail("client-proof", "logged_out")
        _fail(
            "Not logged in — the portal's API rejects its token (or the portal "
            "redirected to Keycloak).\n"
            "Run: browser.py login cscs   (then re-run: browser.py token)"
        )
        return 2  # distinct code: caller maps this to a 'needs login' hint
    if proof != PROOF_VALID:
        _result_fail("client-proof", "indeterminate")
        return _fail(
            "could not tell whether CSCS is logged in (the portal's API did not "
            "answer, answered 5xx or timed out) — retry: browser.py token"
        )
    _deadline_step("token:scan")
    rc = _capture_and_cache_token(page.context, page)
    if rc != 0:
        _result_fail("consumer-followup", "followup_failed", f"token exit {rc}")
    return rc


def cmd_token(port: int) -> int:
    """Read the 40-hex Waldur token from the CSCS portal and cache it.

    In a fresh background tab of its own, closed again (tp#845) — never a
    picked portal tab; lease-free like every check. Run directly (not as
    `logged-in cscs`) it is bounded by its own LoginDeadline.
    """
    with _login_deadline(port, "token", "cscs", LOGGED_IN_TIMEOUT_S):
        rc = _background_page_run(
            port, "about:blank", _broker_probe_viewport, _token_in_page
        )
    if rc is None:
        return _fail(
            "could not read the CSCS portal in a fresh background tab — retry: "
            "browser.py token"
        )
    return int(rc)


def _kc_account() -> str:
    """The keychain 'account' our items are stored under (the login user)."""
    import getpass

    return getpass.getuser()


_KC_PW_PREFIX = "password:"
_KC_HEX_RE = re.compile(r"0x([0-9A-Fa-f]*)(?: .*)?")


def _kc_parse_password(stderr: str) -> str | None:
    """Decode the secret from ``find-generic-password -g`` stderr, or ``None``.

    ``-g`` labels its encoding (tp#498): a quoted value is the stored text
    verbatim (inner ``"`` unescaped, so it is everything between the first and
    the last quote); otherwise ``0x<HEX>`` holds the UTF-8 bytes, optionally
    followed by a space and a rendering that is ignored. The last
    ``password:`` line wins. Empty, unparsable or non-UTF-8 values give
    ``None``. Never logs.
    """
    line = None
    for raw in stderr.split("\n"):
        if raw.startswith(_KC_PW_PREFIX):
            line = raw
    if line is None:
        return None
    text = line.rstrip("\r")[len(_KC_PW_PREFIX) :]
    if text.startswith(" "):
        text = text[1:]
    if text.startswith("0x"):
        m = _KC_HEX_RE.fullmatch(text)
        if m is None or not m.group(1) or len(m.group(1)) % 2:
            return None
        try:
            return bytes.fromhex(m.group(1)).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        return text[1:-1] or None
    return None


@dataclass(frozen=True)
class SecurityResult:
    """Outcome of one ``_security_run``.

    ``state``: ``"not_started"`` (``Popen`` raised ``OSError`` — provably
    nothing ran), ``"done"`` (the child exited normally; ``rc`` is its exit
    code) or ``"unknown"`` (it ran, but an error after launch or a signal
    death means its effect cannot be known).
    """

    state: str
    rc: int | None = None
    stdout: bytes = b""
    stderr: bytes = b""


class SecurityInterrupted(KeyboardInterrupt):
    """Ctrl-C arrived while ``security`` ran; raised only after it exited.

    ``result`` is that finished call's outcome, so a caller can still tell
    whether its mutation happened before it re-raises.
    """

    def __init__(self, result: SecurityResult) -> None:
        super().__init__()
        self.result = result


def _security_run(argv: Sequence[str], *, data: bytes | None = None) -> SecurityResult:
    """Run one ``security`` command to completion; never kill it, never time it out.

    On 2026-09-24 a 15 s ``subprocess.run`` timeout killed a ``security`` client
    while its SecurityAgent prompt was open, and ``securityd`` aborted
    (SIGABRT) at that moment — afterwards every login-keychain read hung. So:
    no deadline (a locked keychain makes a read wait for the user's unlock),
    no ``kill``/``terminate``/``send_signal``, and the child runs in its own
    session (``start_new_session``) so a terminal Ctrl-C never reaches it.

    A ``KeyboardInterrupt`` in the parent is deferred: the child is still
    drained and reaped, then ``SecurityInterrupted`` (carrying the result) is
    raised. ``data`` goes to the child's stdin (secrets never go on argv).
    """
    try:
        # pylint: disable-next=consider-using-with  # reaped below, never killed
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError:
        return SecurityResult("not_started")
    out: bytes | None = None
    err: bytes | None = None
    interrupted = broken = False
    pending = data
    while True:
        try:
            if broken:
                proc.wait()
            else:
                # a retry passes None: Popen keeps the unsent rest of the input
                out, err = proc.communicate(pending)
            break
        except KeyboardInterrupt:
            interrupted = True
        except Exception:  # pylint: disable=broad-exception-caught
            broken = True  # the child's effect is unknown; still reap it
        pending = None
    rc = proc.returncode
    state = "unknown" if broken or rc is None or rc < 0 else "done"
    result = SecurityResult(state, rc, out or b"", err or b"")
    if interrupted:
        raise SecurityInterrupted(result)
    return result


def _kc_target_keychain() -> str | None:
    """Path of the user's default keychain (where writes go), or ``None``.

    Delete and add both name this path, so they cannot address two different
    keychains (an unnamed delete takes the first search-list match, an unnamed
    add the default keychain). ``None`` unless it resolves to an existing file.
    """
    r = _security_run(["security", "default-keychain", "-d", "user"])
    if r.state != "done" or r.rc != 0:
        return None
    path = r.stdout.decode("utf-8", errors="replace").strip().strip('"').strip()
    return path if path and os.path.isfile(path) else None


def _keychain_get(service: str) -> str | None:
    """Read a generic-password item from the login keychain (prompt-free).

    Returns the secret string, or ``None`` if the item is absent or its value
    cannot be decoded. Reading an already-unlocked login keychain via the
    Apple-signed ``security`` binary needs NO Touch ID — that is the whole
    point versus the ``op`` path. The read names no keychain: it sees what
    every consumer sees (the first search-list match). A LOCKED keychain makes
    it wait for the user's unlock — ``security`` is never timed out.

    Uses ``-g`` (labelled dump on stderr), not ``-w``: ``-w`` prints
    non-printable values as bare hex with no marker, so ``cafe`` and the hex
    of a UTF-8 password are indistinguishable (tp#498). The captured output is
    never printed; a decode failure warns naming the service label only.
    """
    r = _security_run(
        ["security", "find-generic-password", "-a", _kc_account(), "-s", service, "-g"]
    )
    if r.state != "done" or r.rc != 0:
        return None
    # stdout holds only the attribute dump (account, service, description).
    value = _kc_parse_password(r.stderr.decode("utf-8", errors="replace"))
    if value is None:
        print(
            f"Keychain item {service} has an unreadable value — ignoring it.",
            file=sys.stderr,
        )
    return value


# `security -i` reads one command per line into a 4096-byte buffer; a longer
# line is split and its tail parsed as a new command (measured). Margin kept.
_KC_LINE_MAX = 4000


def _kc_quote(s: str) -> str:
    """Quote one token for the ``security -i`` tokenizer.

    Inside ``"…"`` only ``\\`` and ``\"`` are escapes (measured: spaces, quotes,
    backslashes, ``$;|&#`` and UTF-8 round-trip exactly).
    """
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _kc_add_line(
    service: str, value: str, description: str, keychain: str
) -> bytes | None:
    """The ``add-generic-password`` command line for ``security -i``, or ``None``.

    ``None`` when any field (the keychain path included) holds a control
    character (a newline would end the command early and the fragment would
    land in the keychain), cannot be encoded as UTF-8 (lone surrogates), or the
    line exceeds ``_KC_LINE_MAX`` bytes. Insert-only — no ``-U``: updating an
    existing item re-sets its access list, which can raise a SecurityAgent
    prompt (tp#504). The keychain is named explicitly, so an invalid path
    fails the insert instead of falling back. The value never appears in any
    error text.
    """
    fields = (_kc_account(), service, value, description, keychain)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for f in fields for c in f):
        return None
    account = fields[0]
    line = (
        f"add-generic-password -a {_kc_quote(account)} -s {_kc_quote(service)}"
        f" -w {_kc_quote(value)} -D {_kc_quote(description)}"
        f" -T /usr/bin/security {_kc_quote(keychain)}"
    )
    try:
        data = line.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if len(data) > _KC_LINE_MAX:
        return None
    return data + b"\n"


def _kc_delete_outcome(r: SecurityResult) -> str:
    """``"deleted"`` / ``"absent"`` / ``"rejected"`` / ``"unknown"`` for a delete."""
    if r.state == "unknown":
        return "unknown"
    if r.state == "done" and r.rc == 0:
        return "deleted"
    # 44 = errSecItemNotFound; anything else (51: locked) left the item stored
    return "absent" if r.state == "done" and r.rc == 44 else "rejected"


def _kc_delete(service: str, keychain: str) -> str:
    """Delete one item from *keychain*; the outcome of ``_kc_delete_outcome``."""
    argv = ["security", "delete-generic-password", "-a", _kc_account()]
    return _kc_delete_outcome(_security_run([*argv, "-s", service, keychain]))


def _kc_add_outcome(add: SecurityResult, gone: str) -> str:
    """``"added"`` / ``"uncertain"`` / ``"lost"`` / ``"rejected"`` for the add
    that followed a delete with outcome *gone* (``"deleted"`` or ``"absent"``).

    Only an add that never started is a provable no-op: a finished add with a
    non-zero exit is not proof that nothing was stored (tp#509), so after
    ``"absent"`` it is ``"uncertain"``.
    """
    if add.state == "unknown":
        return "uncertain"
    if add.state == "done" and add.rc == 0:
        return "added"
    if gone == "deleted":
        return "lost"
    return "rejected" if add.state == "not_started" else "uncertain"


class _KcTouched:
    """Whether a batch's keychain may already differ from before (mutable flag)."""

    def __init__(self) -> None:
        self.value = False


def _keychain_write(
    service: str,
    value: str,
    description: str,
    keychain: str,
    touched: _KcTouched | None = None,
) -> str:
    """Replace an item in *keychain* (delete, then add); return the outcome.

    ``"ok"``; ``"invalid"`` (``_kc_add_line`` refused it — nothing ran);
    ``"rejected"`` (the delete was refused, or the item was absent and the add
    never started — nothing changed); ``"lost"`` (the old item was deleted,
    then the add was refused — the item is now missing); ``"uncertain"`` (the
    delete or the add has an unknown effect, or the item was absent and the
    add exited non-zero — it may still have stored the item; after an unknown
    delete no add is started); ``"mismatch"`` (added, but the read-back
    differs).

    Delete-then-add instead of ``add -U``: an update re-sets the item's access
    list, which can prompt (tp#504); a fresh add does not. Not atomic — a
    concurrent reader can see the item missing in between. The secret goes to
    ``security -i`` on stdin, never on argv (argv is readable by every
    same-user process via ``ps``); ``-T /usr/bin/security`` scopes silent
    access to the ``security`` binary our reads use.

    The read-back goes through ``_keychain_get`` (unpinned) and must equal
    ``value`` exactly: a byte-exact round-trip check that also catches a
    tokenizer divergence (tp#498) and a shadowing copy earlier in the search
    list. *touched* is set while a mutation may have happened; it is reset
    only when a step proves to be a no-op (a refused delete, an add that never
    started), also when Ctrl-C interrupts the delete. A Ctrl-C during the add
    keeps it set: the add ran, so its effect is not provably nil.
    """
    line = _kc_add_line(service, value, description, keychain)
    if line is None:
        return "invalid"
    mark = touched if touched is not None else _KcTouched()
    before = mark.value
    mark.value = True
    try:
        gone = _kc_delete(service, keychain)
    except SecurityInterrupted as exc:
        if _kc_delete_outcome(exc.result) in ("absent", "rejected"):
            mark.value = before
        raise
    if gone == "unknown":
        return "uncertain"
    if gone == "rejected":
        mark.value = before
        return "rejected"
    add = _security_run(["security", "-i"], data=line)
    outcome = _kc_add_outcome(add, gone)
    if outcome == "rejected":
        mark.value = before
    if outcome != "added":
        return outcome
    return "ok" if _keychain_get(service) == value else "mismatch"


def _keychain_set(
    service: str, value: str, description: str = "cscs-api credential"
) -> bool:
    """Create/replace an item in the default keychain; ``True`` on success
    (see ``_keychain_write`` for the delete-then-add and the read-back)."""
    keychain = _kc_target_keychain()
    if keychain is None:
        return False
    return _keychain_write(service, value, description, keychain) == "ok"


@dataclass
class KeychainBatchResult:
    """Outcome of ``_keychain_set_all``.

    ``ok``: every item written and read back. ``changed``: the keychain may
    differ from before (a write ran, or its outcome is unknown). ``removed`` /
    ``surviving``: the batch's services the cleanup deleted / could NOT delete.
    """

    ok: bool
    changed: bool = False
    removed: tuple[str, ...] = ()
    surviving: tuple[str, ...] = ()


def _kc_cleanup(
    services: Sequence[str], keychain: str
) -> tuple[tuple[str, ...], tuple[str, ...], SecurityInterrupted | None]:
    """Delete every service from *keychain*: ``(removed, surviving, interrupt)``.

    A Ctrl-C during one delete does not stop the others; the first such
    interrupt is returned for the caller to re-raise.
    """
    removed: list[str] = []
    surviving: list[str] = []
    interrupt: SecurityInterrupted | None = None
    for svc in services:
        try:
            outcome = _kc_delete(svc, keychain)
        except SecurityInterrupted as exc:
            interrupt = interrupt or exc
            outcome = _kc_delete_outcome(exc.result)
        (removed if outcome in ("deleted", "absent") else surviving).append(svc)
    return tuple(removed), tuple(surviving), interrupt


def _keychain_set_all(
    items: Sequence[tuple[str, str]], description: str
) -> KeychainBatchResult:
    """Write several ``(service, value)`` items as one credential set.

    The target is the default keychain, resolved once; every delete and add
    names it (no ``-U`` — see ``_keychain_write``). Every item is validated
    before the first write, so an invalid last field leaves the keychain
    untouched. Writes stop at the first failure; unless the FIRST write
    provably changed nothing (its delete was refused, or its add never
    started), every item of the batch is then deleted — a mixed old/new set
    would make a login submit a wrong pair (lockout risk), a missing one makes
    it fall back to 1Password. A refused add after an absent first item is
    cleaned up too: the add may have stored it, and the old set was already
    unusable without that item. The cleanup can also delete an item a
    concurrent writer just created. A Ctrl-C (or any other exception) that
    aborts the batch after something may have changed runs the same cleanup,
    then propagates.

    Best effort, NOT atomic: a login running concurrently can still read a
    mixed or missing set in the window, and a delete can fail (``surviving``).
    """
    keychain = _kc_target_keychain()
    if keychain is None:
        return KeychainBatchResult(ok=False)
    if any(_kc_add_line(svc, v, description, keychain) is None for svc, v in items):
        return KeychainBatchResult(ok=False)
    services = [svc for svc, _ in items]  # every item: one may hold OLD bytes
    touched = _KcTouched()
    try:
        for i, (svc, v) in enumerate(items):
            outcome = _keychain_write(svc, v, description, keychain, touched)
            if outcome == "ok":
                continue
            if i == 0 and outcome in ("rejected", "invalid"):
                return KeychainBatchResult(ok=False)
            break
        else:
            return KeychainBatchResult(ok=True, changed=True)
    except BaseException as exc:
        if touched.value:
            _, surviving, _ = _kc_cleanup(services, keychain)
            word = "Interrupted" if isinstance(exc, KeyboardInterrupt) else "Aborted"
            print(
                f"{word} — the partially written keychain items were removed."
                if not surviving
                else f"{word} — keychain cleanup FAILED for "
                f"{', '.join(surviving)}; remove them with forget-creds.",
                file=sys.stderr,
            )
        raise
    removed, surviving, interrupt = _kc_cleanup(services, keychain)
    if interrupt is not None:
        raise interrupt
    return KeychainBatchResult(False, True, removed, surviving)


def _report_keychain_batch_failure(
    result: KeychainBatchResult, store_cmd: str, forget_cmd: str
) -> int:
    """The one failure line for a ``_keychain_set_all`` that did not succeed.

    Names service labels only, never values; claims the set is gone only when
    every delete succeeded.
    """
    if not result.changed:
        return _fail("Failed to write the keychain items — nothing changed.")
    if not result.surviving:
        return _fail(
            "Failed to write the keychain items; the partially written items were "
            f"removed — no stored set remains. Re-run `browser.py {store_cmd}`."
        )
    return _fail(
        "Failed to write the keychain items, and cleanup FAILED for "
        f"{', '.join(result.surviving)} — run `browser.py {forget_cmd}`."
    )


def _keychain_delete(service: str) -> bool:
    """Delete an item from the default keychain; ``True`` if deleted or already gone."""
    keychain = _kc_target_keychain()
    if keychain is None:
        return False
    return _kc_delete(service, keychain) in ("deleted", "absent")


def _totp_now(seed_or_uri: str) -> str | None:
    """Current 6-digit TOTP code from a base32 seed or an ``otpauth://`` URI.

    ``None`` for anything ``_parse_totp`` rejects.
    """
    otp = _parse_totp(seed_or_uri)
    return None if otp is None else str(otp.now())


def _fresh_totp(
    seed_or_uri: str,
    *,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> str | None:
    """A TOTP code with time left to be used (``broker.recipes.fresh_totp``).

    Called at fill time (see ``CscsCreds``) so a code is never stale by the
    time Keycloak checks it (tp#491 D2).
    """
    code: str | None = _broker_fresh_totp(seed_or_uri, clock=clock, sleep=sleep)
    return code


class CscsCreds(NamedTuple):
    """CSCS login credentials; the OTP is produced LAZILY at fill time.

    ``otp()`` returns a fresh code (or ``None`` on failure) and is called only
    once Keycloak shows the OTP field — a code captured before the password
    submit could be ~20 s stale by then (tp#491 D2).
    """

    user: str
    password: str
    otp: Callable[[], str | None]


def _keychain_creds() -> CscsCreds | None:
    """Read CSCS user/password/TOTP seed from the keychain.

    The OTP is generated locally from the stored seed at fill time (no live
    1Password call). Returns ``None`` if any item is missing or the seed can't
    produce a code, so the caller falls back to the Touch-ID ``op`` path.
    """
    user = _keychain_get(KEYCHAIN_SVC_USER)
    password = _keychain_get(KEYCHAIN_SVC_PASS)
    seed = _keychain_get(KEYCHAIN_SVC_TOTP)
    if not (user and password and seed):
        return None
    if _totp_now(seed) is None:
        return None
    return CscsCreds(user, password, functools.partial(_fresh_totp, seed))


def _op_totp_uri(item: str, account: str) -> str | None:
    """Read the TOTP ``otpauth://`` URI (the *seed*) for ONE 1Password item.

    Touch-ID-gated like the rest of ``op``. Returns the URI or ``None`` (some
    items expose only a live code, not the seed). Never printed/logged.
    """
    try:
        r = subprocess.run(
            [
                "op",
                "item",
                "get",
                item,
                "--account",
                account,
                "--fields",
                "type=otp",
                "--reveal",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    try:
        data = json.loads(r.stdout)
    except (ValueError, TypeError):
        return None
    fields = data if isinstance(data, list) else [data]
    for f in fields:
        if not isinstance(f, dict):
            continue
        for key in ("totp", "value"):
            v = f.get(key)
            if isinstance(v, str) and v.lower().startswith("otpauth://"):
                return v
    return None


def _op_otp(item: str, account: str) -> str | None:
    """The live TOTP code of ONE 1Password item (the ``--otp`` form of op).

    Run at fill time (see ``CscsCreds``), so the code is fresh when Keycloak
    checks it. ``None`` on any failure; the code is never printed/logged.
    """
    try:
        r = subprocess.run(
            ["op", "item", "get", item, "--account", account, "--otp"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.strip() or None


def _op_creds(item: str, account: str) -> CscsCreds | None:
    """Read username + password for ONE 1Password item via op; OTP stays lazy.

    Returns ``CscsCreds`` (its ``otp()`` runs ``_op_otp`` at fill time) or
    ``None`` on failure. Secrets are returned in memory and NEVER printed/logged.
    Touch-ID-gated when the 1Password desktop app's "Integrate with 1Password
    CLI" is enabled.
    """
    try:
        creds = subprocess.run(
            [
                "op",
                "item",
                "get",
                item,
                "--account",
                account,
                "--fields",
                "label=username,label=password",
                "--reveal",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if creds.returncode != 0:
        return None
    try:
        fields = {f.get("label"): f.get("value") for f in json.loads(creds.stdout)}
    except (ValueError, AttributeError, TypeError):
        return None
    user, password = fields.get("username"), fields.get("password")
    if not (isinstance(user, str) and isinstance(password, str) and user and password):
        return None
    return CscsCreds(user, password, functools.partial(_op_otp, item, account))


def _on_portal(page) -> bool:
    """True only on the settled, logged-in portal *app* (HomePort SPA).

    Excludes the Keycloak login and the transient OAuth-callback landing pages
    (``/api-auth/keycloak/complete/``, ``/oauth_login_completed/``, anything with
    a ``code=`` param) — those redirect away within a beat, so treating them as
    "logged in" and then evaluating JS on them races with the navigation and
    destroys the execution context.
    """
    url = page.url
    if "portal.cscs.ch" not in url or "auth.cscs.ch" in url:
        return False
    return not any(
        marker in url for marker in ("/api-auth/", "/oauth_login_completed/", "code=")
    )


def _cscs_creds(
    *, announce: bool = True, allow_op: bool = False
) -> tuple[CscsCreds | None, str]:
    """Resolve ``CscsCreds`` for CSCS plus the source that produced it.

    Keychain first (prompt-free; the 6-digit code is generated locally from the
    stored seed). The 1Password item (``op``, Touch-ID-gated — native UI) is
    tried ONLY when `allow_op` is set, i.e. by the human-only
    ``login-cscs-assisted``; an unattended ``login cscs`` never falls back to it
    (tp#836: no Touch ID prompt outside a human flow; ``op`` is not installed).
    Called once per login ATTEMPT; the OTP itself is produced only at fill time
    (``CscsCreds.otp``), so every OTP step gets a code with time left.
    """
    creds = _keychain_creds()
    if creds is not None:
        if announce:
            print("Using CSCS credentials from the macOS keychain (no Touch ID).")
        return creds, "keychain"
    if not allow_op:
        return None, "none"
    if announce:
        print(
            "No keychain credentials yet — falling back to 1Password "
            "(approve Touch ID). Run `browser.py cscs-store-creds` once to "
            "make future logins fingerprint-free."
        )
    return _op_creds(CSCS_OP_ITEM, CSCS_OP_ACCOUNT), "1password"


def _keycloak_flow_expired(page) -> bool:
    """True when Keycloak aborted the flow because ITS auth session went stale.

    Symptom (seen 2026-09-03): submitting a Keycloak login page that has been
    sitting open for hours carries a dead ``session_code``, so instead of the
    portal we land on ``/api-auth/keycloak/complete/`` with
    ``error=temporarily_unavailable`` +
    ``error_description=authentication_expired``
    — nothing is wrong with the credentials. A fresh navigation to the portal
    starts a new authorization request and succeeds, so this is worth exactly
    one retry (see ``cmd_cscs_login``).
    """
    # URL check first, so the common case needs no playwright import at all.
    if any(
        marker in page.url
        for marker in ("authentication_expired", "temporarily_unavailable")
    ):
        return True
    from playwright.sync_api import Error as PlaywrightError

    try:
        body = page.inner_text("body", timeout=2000).lower()
    except PlaywrightError:
        return False
    return any(
        phrase in body
        for phrase in (
            "your login attempt timed out",
            "action expired",
            "you took too long to login",
        )
    )


def _keycloak_otp_field(page):
    """The Keycloak OTP input element, or ``None`` when it is not on the page."""
    return (
        page.query_selector("#otp")
        or page.query_selector("input[name=otp]")
        or page.query_selector("input[autocomplete=one-time-code]")
    )


def _fill_keycloak_otp(page, otp: Callable[[], str | None]) -> bool:
    """Produce a fresh code NOW, then fill + submit the OTP step; ``True`` if sent.

    ``otp()`` may take seconds (``op`` / waiting out a step boundary), so the
    page is re-checked afterwards and the field re-queried: a page that moved
    on, or a detached field, gets NO code typed into it. Status lines are fixed
    text — never a code or exception detail.
    """
    from playwright.sync_api import Error as PlaywrightError

    code = otp()
    if not code:
        print("⚠ Could not produce a TOTP code — OTP step not submitted.")
        return False
    try:
        if _on_portal(page) or not _on_cscs_auth(page.url):
            print("⚠ The Keycloak page moved on before the OTP could be filled.")
            return False
        otp_input = _keycloak_otp_field(page)
        if otp_input is None:
            print("⚠ The Keycloak OTP field disappeared before it could be filled.")
            return False
        otp_input.fill(code)
        if not _click_keycloak_submit(page):
            print("⚠ No Keycloak button to submit the OTP — not submitted.")
            return False
    except PlaywrightError:
        print("⚠ The Keycloak OTP step changed while filling it — not submitted.")
        return False
    return True


def _submit_keycloak_login(page, creds: CscsCreds) -> bool:
    """Fill the Keycloak form (+ the OTP step) and wait for the portal to settle.

    Returns ``True`` once ``_on_portal`` holds, ``False`` after ~20s without it
    or when the OTP step could not be filled (the caller decides whether that is
    a stale flow worth retrying or a real credential failure). The OTP code is
    generated only once the OTP field is shown (``_fill_keycloak_otp``).
    """
    page.fill("#username", creds.user)
    page.fill("#password", creds.password)
    if not _click_keycloak_submit(page):
        print("⚠ No Keycloak login button found — the password was not submitted.")
        return False
    # Wait for EITHER the OTP step or a direct landing on the portal.
    otp_filled = False
    for _ in range(40):  # ~20s
        if _on_portal(page):
            return True
        if not otp_filled and _keycloak_otp_field(page):
            if not _fill_keycloak_otp(page, creds.otp):
                return _on_portal(page)
            otp_filled = True
        page.wait_for_timeout(500)
    return _on_portal(page)


def cmd_cscs_login(port: int, allow_op: bool = False) -> int:
    """Log into CSCS in the shared browser using stored credentials, then cache.

    Fills the Keycloak username/password + TOTP from the macOS keychain when set
    up (``cscs-store-creds``, no fingerprint); only with `allow_op` (the
    human-only ``login-cscs-assisted``) else from the single ``op`` item
    (Touch-ID-gated; vault never exposed to the browser). Captures the API token
    from the SAME tab. Idempotent: if already logged in, it skips the login
    form and just refreshes the token.

    Runs in a fresh background tab it owns (tp#845), closed again with every
    popup of the SSO flow — never a picked tab. That tab is navigated only
    under the INTERACTION lease, so it can never interleave with another
    tool's clicks (it waits, then fails loud naming the holder).
    """
    try:
        with _owned_background_page(port) as page:
            with _interaction_lease("login cscs"):
                return _cscs_login_owned(page, allow_op)
    except OwnedTabError as exc:
        return _fail(f"login cscs: {exc}")


def _on_cscs_auth(url: str) -> bool:
    """`url` is on CSCS's Keycloak (exact origin, never a substring:
    ``https://auth.cscs.ch.evil.example`` is not)."""
    return _url_origin(str(url or "")) == "https://auth.cscs.ch"


def _cscs_login_owned(page, allow_op: bool) -> int:
    """`cmd_cscs_login` in its owned tab, under the lease."""
    page.goto(PORTAL_PROFILE_URL, wait_until="domcontentloaded")
    page.wait_for_timeout(1500)
    if _on_portal(page):
        print("✓ Already logged into CSCS.")
    elif not _on_cscs_auth(page.url):
        return _fail(
            f"Unexpected page (not portal, not Keycloak): {_tab_hint(page.url)}"
        )
    else:
        cscs_login_mode = "keychain"
        for attempt in (1, 2):
            creds, cscs_login_mode = _cscs_creds(
                announce=attempt == 1, allow_op=allow_op
            )
            if creds is None:
                return _fail(
                    "No CSCS credentials in the macOS keychain. Run "
                    "`browser.py cscs-store-creds` once (keychain, no "
                    "fingerprint) — an unattended login never falls back "
                    "to 1Password/Touch ID."
                )
            if _submit_keycloak_login(page, creds):
                break
            # Only a stale Keycloak auth session earns a retry; a wrong
            # password must still fail on the first attempt (retrying it
            # would burn a second try toward the account lockout).
            if attempt == 2 or not _keycloak_flow_expired(page):
                return _fail(
                    "Login did not reach the portal — wrong "
                    "username/password/OTP, or an unexpected page "
                    f"({_tab_hint(page.url)})."
                )
            print(
                "Keycloak aborted the flow (authentication_expired) — "
                "restarting the login once from a fresh page."
            )
            page.goto(PORTAL_PROFILE_URL, wait_until="domcontentloaded")
            page.wait_for_timeout(1500)
            if _on_portal(page):
                break  # the fresh authorization request re-used the SSO session
            if not _on_cscs_auth(page.url):
                return _fail(
                    f"Retry did not reach the Keycloak form ({_tab_hint(page.url)})."
                )
        print("✓ Logged into CSCS.")
        _record_login_event("cscs", cscs_login_mode)
    # The token from THIS tab — no second attach, no second page load.
    return _capture_and_cache_token(page.context, page)


def cmd_cscs_store_creds() -> int:
    """One-time setup: store CSCS user/password/TOTP-seed in the macOS keychain.

    Pulls them from the single 1Password item by default (one last Touch ID),
    prompting interactively for anything ``op`` can't supply — notably the TOTP
    *seed*, which some items expose only as a live code. Validates the seed
    actually generates a code before writing. Afterwards ``cscs-login`` (and
    cscs-api.py auto-login) run fully unattended — no fingerprint.

    SECURITY: storing the password AND the TOTP seed on this machine collapses
    your 2-factor login into 1-factor for the CSCS account — anything that can
    run as you can now log in silently. FileVault + the 0600/ACL'd keychain
    protect the secrets at rest and from other local users, NOT from code
    running as you. This is the inherent cost of fingerprint-free automation.
    """
    import getpass

    print(
        "Setting up fingerprint-free CSCS login.\n"
        "Secrets are stored in your macOS login keychain (encrypted at rest, "
        "read only by the `security` tool, no Touch ID on later reads).\n"
        "⚠ Storing the password + TOTP seed together makes CSCS effectively "
        "single-factor on this machine — see the docstring.\n"
    )

    user: str | None = None
    password: str | None = None
    seed: str | None = None

    if shutil.which("op"):
        print(f"Reading '{CSCS_OP_ITEM}' from 1Password (approve Touch ID)…")
        creds = _op_creds(CSCS_OP_ITEM, CSCS_OP_ACCOUNT)
        if creds is not None:
            user, password, _ = creds
        seed = _op_totp_uri(CSCS_OP_ITEM, CSCS_OP_ACCOUNT)
    else:
        print("`op` not on PATH — entering everything manually.")

    if not user:
        user = input("CSCS username: ").strip()
    if not password:
        password = getpass.getpass("CSCS password: ")
    if not seed:
        print(
            "\nCould not read the TOTP *seed* from 1Password automatically.\n"
            "Paste the TOTP secret — either the base32 seed (the 'manual entry / "
            "setup key' shown when you enrolled CSCS 2FA) or a full otpauth://… URI."
        )
        seed = getpass.getpass("CSCS TOTP secret/URI: ").strip()

    if not (user and password and seed):
        return _fail("Missing username, password or TOTP seed — nothing stored.")

    if _totp_now(seed) is None:
        return _fail(
            "That TOTP secret did not produce a valid code (bad base32 / URI). "
            "Nothing stored — re-run and paste the correct seed."
        )

    print("If macOS shows a keychain dialog, answer it.", file=sys.stderr)
    result = _keychain_set_all(
        [
            (KEYCHAIN_SVC_USER, user),
            (KEYCHAIN_SVC_PASS, password),
            (KEYCHAIN_SVC_TOTP, seed),
        ],
        "cscs-api credential",
    )
    if not result.ok:
        return _report_keychain_batch_failure(
            result, "store-creds cscs", "forget-creds cscs"
        )

    print(
        "✓ Stored CSCS username, password and TOTP seed in the macOS keychain.\n"
        "  `browser.py cscs-login` (and cscs-api.py auto-login) now run without "
        "Touch ID.\n  Verify with:  browser.py cscs-login   (or: cscs-api.py --login)\n"
        "  Revoke with:  browser.py cscs-forget-creds"
    )
    return 0


def cmd_cscs_forget_creds() -> int:
    """Delete the CSCS credentials stored in the macOS keychain."""
    services = (KEYCHAIN_SVC_USER, KEYCHAIN_SVC_PASS, KEYCHAIN_SVC_TOTP)
    left = [svc for svc in services if not _keychain_delete(svc)]
    if left:
        return _fail(f"Could not remove keychain item(s): {', '.join(left)}.")
    print(
        "✓ Removed CSCS keychain credentials. `browser.py login cscs` uses the "
        "login broker (Bitwarden)."
    )
    return 0


# ---------------------------------------------------------------------------
# claude.ai (Anthropic) — assisted email-code login, no token
# ---------------------------------------------------------------------------


def _claude_billing_sentinel(page) -> bool:
    """True if the current page looks like the logged-in admin BILLING surface.

    A stable DOM/text sentinel (NOT merely "url isn't /login"): the billing page
    renders dollar-amount invoice rows each with a 'View' link. Tolerates the SPA
    still settling by being lenient on either signal. Returns False on any error
    (page mid-navigation), so the caller treats it as "not confirmed yet".
    """
    from playwright.sync_api import Error as PlaywrightError

    try:
        return bool(
            page.evaluate(
                "() => { const t = document.body ? document.body.innerText : '';"
                " const hasView = /\\bView\\b/.test(t);"
                " const hasAmt = /\\$\\s?[0-9][0-9,]*\\.[0-9]{2}/.test(t);"
                " const billingWord = /\\bBilling\\b/.test(t);"
                " return (hasView && hasAmt) || (billingWord && hasAmt); }"
            )
        )
    except PlaywrightError:
        return False


# claude.ai's own account endpoint, asked from a claude.ai page (5 s abort):
# 200 with an e-mail = a session, 401/403 = logged out, anything else (a
# redirect, an error page, a challenge, a timeout) = unknown. Only the enum
# leaves the page, never the e-mail (tp#2717 B3, modelled on CONSOLE_ACCOUNT_JS).
CLAUDE_SESSION_JS = r"""async () => {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 5000);
  try {
    const r = await fetch("/api/account", { credentials: "include",
      redirect: "manual", signal: ctl.signal });
    if (r.status === 401 || r.status === 403) return "logged_out";
    if (r.status !== 200) return "unknown";
    const j = await r.json();
    return j && typeof j.email_address === "string" && j.email_address
      ? "session" : "unknown";
  } catch (err) { return "unknown"; } finally { clearTimeout(timer); }
}"""
# How long the private session proof polls before it says "not confirmed".
CLAUDE_SESSION_WAIT_S = 15.0


def _claude_private_session(page) -> bool:
    """The private instance's claude.ai proof (tp#2717 B3): a private account
    has no Team admin billing page, so the session itself is the proof.

    Loads ``CLAUDE_HOME_URL`` unless the page already sits on claude.ai past
    ``/magic-link`` (a passive login watch is not navigated away), then polls
    ``CLAUDE_SESSION_JS`` for up to ``CLAUDE_SESSION_WAIT_S``: ``session`` =
    True; a ``/login``/``/logout`` URL, or ``logged_out`` that no persisting
    Cloudflare challenge explains, = False; never confirmed = False (fail
    closed). Never opens the billing page."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        url = page.url
    except PlaywrightError:
        url = ""
    on_app = (
        urllib.parse.urlparse(url).hostname == "claude.ai" and "/magic-link" not in url
    )
    if not on_app:
        try:
            page.goto(CLAUDE_HOME_URL, wait_until="domcontentloaded")
        except PlaywrightError:
            return False
    deadline = time.monotonic() + CLAUDE_SESSION_WAIT_S
    for _ in range(30):
        try:
            page.wait_for_timeout(500)
            url = page.url
        except PlaywrightError:
            return False
        if "/login" in url or "/logout" in url:
            return False  # definitive: bounced to the login surface
        try:
            got = page.evaluate(CLAUDE_SESSION_JS)
        except PlaywrightError:
            got = "unknown"
        if got == "session":
            return True
        if got == "logged_out" and not _challenge_persists(page):
            return False
        if time.monotonic() >= deadline:
            break
    return False  # never confirmed — treat as not logged in (fail closed)


def _claude_logged_in(page) -> bool:
    """ACTIVE check: navigate to the billing admin page and confirm we land there
    logged in (per O3 — reaching the SDSC admin/billing surface, not just "not
    /login"). A redirect to /login or /logout means not logged in; never reaching
    the billing route + sentinel within ~15 s means not confirmed (wrong org /
    no admin rights / SPA never settled).

    In the ``private`` instance only (tp#2717 B3) the proof is the session
    itself (`_claude_private_session`, ``/api/account``): a private account has
    no Team admin billing page. Every other instance (default, ``admin``,
    ``alt``) keeps the billing proof unchanged.

    POLLED, not a one-shot: the billing SPA renders its invoice rows well after
    domcontentloaded, and the old fixed 2.5 s wait raced that render — a cold
    SPA load intermittently produced FALSE NEGATIVES ("Not logged into Claude"
    while the profile session was fine, observed 2026-08-19 blocking
    anthropic-api.py --team-remove)."""
    if INSTANCE == "private":
        return _claude_private_session(page)
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(CLAUDE_BILLING_URL, wait_until="domcontentloaded")
    except PlaywrightError:
        return False
    for _ in range(30):  # up to ~15 s
        try:
            page.wait_for_timeout(500)
            url = page.url
        except PlaywrightError:
            return False
        if "/login" in url or "/logout" in url:
            return False  # definitive: bounced to the login surface
        if "/admin-settings/billing" in url and _claude_billing_sentinel(page):
            return True
    return False  # never confirmed — treat as not logged in (fail closed)


# claude.ai's cookie-consent banner (tp#2537 B4): a `region` carrying
# data-testid="consent-banner" with Customize / Reject all / Accept all buttons.
# It sat over /magic-link while the SPA showed "Loading…", and a Playwright
# role click on "Reject all cookies" timed out on the actionability checks, so
# the dismissal clicks through the DOM as a fallback. Privacy-preserving
# choices only: reject / necessary-only, else a close button — never
# "Accept all".
_CONSENT_JS = r"""(click) => {
  const REJECT = /^(reject( all)?( cookies)?|decline( all)?( cookies)?|(use )?necessary( cookies)? only|(accept|allow) (only )?(strictly )?necessary( cookies)?( only)?)$/i;
  const CLOSE = /^(close|dismiss)$/i;
  const label = (b) =>
    ((b.innerText || '').trim() || (b.getAttribute('aria-label') || '').trim());
  const shown = (el) => !!el && el.isConnected && el.getClientRects().length > 0
    && getComputedStyle(el).visibility !== 'hidden';
  let banner = document.querySelector('[data-testid="consent-banner"]');
  if (!banner) {
    const hit = [...document.querySelectorAll('button')].find((b) => {
      const box = b.closest('[role=region],[role=dialog],[role=alertdialog]');
      return REJECT.test(label(b)) && !!box && /cookie/i.test(box.innerText || '');
    });
    banner = hit
      ? hit.closest('[role=region],[role=dialog],[role=alertdialog]') : null;
  }
  if (!shown(banner)) return {present: false, clicked: null};
  if (!click) return {present: true, clicked: null};
  const btns = [...banner.querySelectorAll('button,[role=button]')].filter(shown);
  const pick = banner.querySelector('[data-testid="consent-reject"]')
    || btns.find((b) => REJECT.test(label(b)))
    || btns.find((b) => CLOSE.test(label(b)));
  if (!pick) return {present: true, clicked: null};
  pick.click();
  return {present: true, clicked: label(pick).slice(0, 40)};
}"""
_CONSENT_REJECT_SEL = '[data-testid="consent-banner"] [data-testid="consent-reject"]'


def _claude_consent_state(page, click: bool = False) -> dict:
    """The consent banner's state ({present, clicked}); `click` DOM-clicks its
    reject/necessary/close button. Any failure reads as "no banner"."""
    try:
        res = page.evaluate(_CONSENT_JS, click)
    except Exception:  # pylint: disable=broad-exception-caught
        return {"present": False, "clicked": None}
    return res if isinstance(res, dict) else {"present": False, "clicked": None}


def _claude_consent_gone(page, wait_ms: int) -> bool:
    """Poll (bounded by `wait_ms`) until the consent banner is gone."""
    for _ in range(max(1, wait_ms // 250)):
        if not _claude_consent_state(page).get("present"):
            return True
        try:
            page.wait_for_timeout(250)
        except Exception:  # pylint: disable=broad-exception-caught
            return False
    return not _claude_consent_state(page).get("present")


def _claude_dismiss_consent(page, click_timeout_ms: int = 3000) -> bool | None:
    """Dismiss claude.ai's cookie-consent banner (tp#2537 B4), bounded (~13 s).

    None: no banner showing (nothing done). True: it was showing and is gone.
    False: it is still showing after every attempt. Order: a real Playwright
    click on the reject button (short timeout), then a DOM click on
    reject / necessary-only / close; each followed by a bounded wait for the
    banner to disappear. Never raises — a stuck banner must not abort a login.
    """
    if not _claude_consent_state(page).get("present"):
        return None
    try:
        btn = page.locator(_CONSENT_REJECT_SEL).first
        if btn.count():
            btn.click(timeout=click_timeout_ms)
            if _claude_consent_gone(page, 5000):
                return True
    except Exception:  # pylint: disable=broad-exception-caught
        pass  # actionability timeout (the tp#2537 symptom) → DOM click below
    res = _claude_consent_state(page, click=True)
    if not res.get("present"):
        return True
    if not res.get("clicked"):
        return False  # no reject/necessary/close button to press
    return _claude_consent_gone(page, 5000)


def _claude_page_loading(page) -> bool:
    """True while the claude.ai SPA shows its "Loading…" interstitial."""
    try:
        text = page.evaluate("() => (document.body && document.body.innerText) || ''")
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    return bool(re.search(r"^\s*Loading(\.\.\.|…)?\s*$", str(text), re.MULTILINE))


def _claude_fill_email_and_continue(page, email: str) -> bool:
    """On /login: fill the email field and click 'Continue with email' (which makes
    Anthropic send the magic-link email). Returns True if it got that far. Tolerant
    of DOM drift; wrapped so a failure just yields False (→ assisted fallback)."""
    from playwright.sync_api import Error as PlaywrightError

    sel = "input[type=email], input[name=email], input[autocomplete=email]"
    cont = re.compile("continue with email", re.IGNORECASE)
    try:
        # The login SPA renders after domcontentloaded — WAIT for the field
        # (query_selector right away races the render and returns None).
        field = None
        try:
            field = page.wait_for_selector(sel, timeout=15000, state="visible")
        except PlaywrightError:
            field = None
        if field is None:  # some variants hide the field behind a first click
            btn0 = page.get_by_role("button", name=cont).first
            if btn0.count():
                btn0.click()
                try:
                    field = page.wait_for_selector(sel, timeout=8000, state="visible")
                except PlaywrightError:
                    field = None
        if field is None:
            return False
        # The consent banner overlays the form; dismissing it here also stores
        # the choice, so it does not reappear over /magic-link (tp#2537 B4).
        _claude_dismiss_consent(page)
        field.fill(email)
        btn = page.get_by_role("button", name=cont).first
        if not btn.count():
            # Its known button or nothing: Enter would fire whatever the
            # form's default button is (WS2-calibre) → the assisted fallback.
            return False
        btn.click()
        return True
    except PlaywrightError:
        return False


# --- himalaya: read the magic-link email to fully automate login -------------
# The login email contains a DIRECT https://claude.ai/magic-link#<token>:<b64email>
# whose credential is in the URL FRAGMENT (#…) — HTTP redirects drop fragments, so
# we must use this direct link (not the email's tracking link) and let the SPA read
# the hash. The link is a bearer secret → never printed/logged.
_MAGIC_LINK_RE = re.compile(r"https://claude\.ai/magic-link#[A-Za-z0-9:+/=_-]+")
# The Claude Console sends the same kind of link for its own host (tp#1421; subject
# "Your secure link to the Claude Console is here").
_CONSOLE_MAGIC_LINK_RE = re.compile(
    r"https://platform\.claude\.com/magic-link#[A-Za-z0-9:+/=_-]+"
)


def _himalaya_bin() -> str | None:
    """Locate the himalaya CLI (PATH, else ~/.cargo/bin); None if absent."""
    found = shutil.which("himalaya")
    if found:
        return found
    cargo = Path.home() / ".cargo" / "bin" / "himalaya"
    return str(cargo) if cargo.is_file() else None


def _himalaya_date_epoch(s: str) -> float:
    """Parse a himalaya envelope date ('2026-06-28 12:24+00:00') → epoch seconds."""
    import datetime as _dt

    try:
        return _dt.datetime.strptime(s.strip(), "%Y-%m-%d %H:%M%z").timestamp()
    except (ValueError, TypeError):
        return 0.0


# Anthropic has renamed the magic-link subject at least once. Observed subjects:
#   2026-08  "Your secure link to Claude.ai is here | <timestamp>"
# The original filter demanded "log in to Claude.ai", which never matched.
# The subject only RECOGNISES a login mail; the SENDER authorises it (tp#490):
# anyone can write that subject, but a From on mail.anthropic.com is covered by
# DMARC p=reject (anthropic.com and mail.anthropic.com), so a DMARC-honouring
# receiver drops a forgery. The localpart is randomised per message
# (`no-reply-<random>@mail.anthropic.com`), so the default entry is a domain.
_ANTHROPIC_LOGIN_MAIL_SENDERS_DEFAULT = ("mail.anthropic.com",)
_CLAUDE_SUBJECT_HINTS = ("secure link to Claude.ai", "log in to Claude.ai")
_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")


def _diag(sink: list[str] | None, msg: str) -> None:
    """Record a one-line reason for a silent skip, de-duplicated."""
    if sink is not None and msg not in sink:
        sink.append(msg)


def _printable(s: object, limit: int = 120) -> str:
    """`s` made safe to echo to a terminal: every non-printable character
    (ESC, CR, LF, other control and format characters) dropped, truncated to
    `limit` characters with '…'. For attacker-controlled senders/subjects."""
    out = "".join(c for c in str(s) if c.isprintable())
    return out if len(out) <= limit else out[: limit - 1] + "…"


def _valid_mail_domain(dom: str) -> bool:
    """Lower-case DNS name with at least one dot; labels [a-z0-9-], no edge '-'."""
    labels = dom.split(".")
    return (
        len(dom) <= 253
        and len(labels) >= 2
        and all(len(lb) <= 63 and _DOMAIN_LABEL_RE.fullmatch(lb) for lb in labels)
    )


def _login_mail_senders() -> tuple[tuple[str, ...], str | None]:
    """The login-mail sender allow-list → (entries, config error).

    `ANTHROPIC_LOGIN_MAIL_SENDERS` is comma-separated; each entry is an exact
    address (`no-reply@mail.anthropic.com`) or an exact domain
    (`mail.anthropic.com` or `@mail.anthropic.com`). Unset/blank → the default.
    Any invalid entry makes the whole override an error (entries `()`), so a
    typo disables auto-login instead of silently widening or narrowing it.
    Domain entries are returned bare, address entries with their '@'."""
    raw = os.environ.get("ANTHROPIC_LOGIN_MAIL_SENDERS", "")
    if not raw.strip():
        return _ANTHROPIC_LOGIN_MAIL_SENDERS_DEFAULT, None
    entries: list[str] = []
    for item in raw.split(","):
        entry = item.strip().lower()
        if not entry:
            continue
        if entry.startswith("@"):
            ok = "@" not in entry[1:] and _valid_mail_domain(entry[1:])
            entry = entry[1:]
        elif "@" in entry:
            local, _, dom = entry.partition("@")
            ok = (
                "@" not in dom
                and bool(local)
                and not any(c.isspace() for c in local)
                and local.isprintable()
                and _valid_mail_domain(dom)
            )
        else:
            ok = _valid_mail_domain(entry)
        if not ok:
            return (), (
                "ANTHROPIC_LOGIN_MAIL_SENDERS has an invalid entry "
                f"{_printable(item.strip())!r} (want an address or a domain)"
            )
        if entry not in entries:
            entries.append(entry)
    if not entries:
        return (), "ANTHROPIC_LOGIN_MAIL_SENDERS has no entries"
    return tuple(entries), None


def _sender_allowed(addr: str, allow: tuple[str, ...]) -> bool:
    """Exact-address or exact-domain match — never a suffix/subdomain match."""
    addr = (addr or "").strip().lower()
    if addr.count("@") != 1:
        return False
    dom = addr.partition("@")[2]
    return any(addr == e if "@" in e else dom == e for e in allow)


def _env_str(env: Mapping[str, object], key: str) -> str:
    """A himalaya envelope field as a string; any non-string shape is ``""``."""
    value = env.get(key)
    return value if isinstance(value, str) else ""


def _env_addrs(env: Mapping[str, object], key: str) -> tuple[str, list[str]]:
    """The lower-cased addresses of envelope field `key` as ``(state, addrs)``.

    himalaya's JSON shape varies across versions/backends: ``{"addr": …}``, a
    list of those or of strings, or a plain (possibly comma-separated,
    display-named) string. ``state`` is ``"absent"`` (missing/empty),
    ``"valid"`` or ``"malformed"`` — anything unparseable, so a sender check can
    never turn odd input into acceptance (tp#491 D4).
    """
    from email.utils import getaddresses

    raw = env.get(key)
    if raw is None or raw in ("", [], {}):
        return "absent", []
    addrs: list[str] = []
    for item in raw if isinstance(raw, list) else [raw]:
        if isinstance(item, dict):
            found = item.get("addr")
            if not isinstance(found, str):
                return "malformed", []
            parsed = [found.strip()]
        elif isinstance(item, str):
            parsed = [a.strip() for _name, a in getaddresses([item])]
        else:
            return "malformed", []
        if not parsed or any(a.count("@") != 1 for a in parsed):
            return "malformed", []
        addrs += [a.lower() for a in parsed]
    return "valid", addrs


def _mail_sender(env: Mapping[str, object]) -> str:
    """The one sender address, or ``""`` when absent, malformed or multiple."""
    state, addrs = _env_addrs(env, "from")
    return addrs[0] if state == "valid" and len(addrs) == 1 else ""


def _looks_like_claude_login_mail(env: Mapping[str, object]) -> bool:
    """Subject-only recognition of a magic-link mail — says nothing about who
    sent it. Ordinary product mail ("You have new requests from your team")
    ships from the same domain and must not match, or it would starve the real
    login mail."""
    subject = _env_str(env, "subject").lower()
    if any(h.lower() in subject for h in _CLAUDE_SUBJECT_HINTS):
        return True
    return "claude" in subject and "link" in subject


def _is_claude_login_mail(
    env: Mapping[str, object], allow: tuple[str, ...] | None = None
) -> bool:
    """A login-looking mail from an allow-listed sender (see
    `_login_mail_senders`; an invalid override allows nobody)."""
    if allow is None:
        allow = _login_mail_senders()[0]
    return _looks_like_claude_login_mail(env) and _sender_allowed(
        _mail_sender(env), allow
    )


def _himalaya_list_folder(
    himalaya: str,
    folder: str,
    account: str | None = None,
    diag: list[str] | None = None,
) -> list[dict] | None:
    """The newest 30 envelopes of `folder`, or None (reason in `diag`)."""
    argv = [himalaya, "envelope", "list", "--folder", folder]
    if account:
        argv += ["-a", account]
    argv += ["--page-size", "30", "-o", "json"]
    try:
        res = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _diag(diag, f"{folder}: himalaya could not be run ({exc})")
        return None
    if res.returncode != 0:
        _diag(
            diag,
            f"{folder}: himalaya exited {res.returncode} "
            f"({(res.stderr or '').strip()[:160] or 'no stderr'})",
        )
        return None
    try:
        envs = json.loads(res.stdout)
    except (ValueError, TypeError) as exc:
        _diag(diag, f"{folder}: himalaya output was not JSON ({exc})")
        return None
    if not isinstance(envs, list):
        _diag(diag, f"{folder}: himalaya JSON was not a list")
        return None
    return [e for e in envs if isinstance(e, dict)]


_LOGIN_MAIL_FOLDERS = ("INBOX", "Archive")  # a server rule auto-archives them


def _login_mail_folders() -> tuple[str, ...]:
    """The folders searched for login mail: `ANTHROPIC_LOGIN_MAIL_FOLDERS`
    (comma-separated, e.g. `INBOX` for a Gmail account, which has no
    `Archive`), else `_LOGIN_MAIL_FOLDERS`. Every listed folder must be
    listable, or the baseline refuses (old and new mails could mix)."""
    raw = os.environ.get("ANTHROPIC_LOGIN_MAIL_FOLDERS", "")
    folders = tuple(f.strip() for f in raw.split(",") if f.strip())
    return folders or _LOGIN_MAIL_FOLDERS


_MAX_REJECTED_SENDERS = 5


def _himalaya_login_mail_candidates(
    himalaya: str,
    email: str,
    since_ts: float,
    *,
    account: str | None = None,
    diag: list[str] | None = None,
    rejected_senders: list[str] | None = None,
    allow: tuple[str, ...] | None = None,
) -> list[tuple[str, str]]:
    """Every eligible Anthropic magic-link mail to `email` as (folder, id),
    newest first (a dated mail always before an undated one). Searches INBOX +
    Archive.

    A login-looking mail from a sender outside the allow-list is never a
    candidate; its sanitized sender goes to `rejected_senders` (de-duplicated,
    at most 5). The `since_ts` date window is only a backstop — the caller's
    pre-trigger baseline is what excludes old mails. `diag` collects one-line
    reasons for every other skip; the caller prints them, because every
    failure path here is otherwise silent."""
    if allow is None:
        allow = _login_mail_senders()[0]
    ranked: list[tuple[tuple[int, float], str, str]] = []
    seen = looked_like = 0
    for folder in _login_mail_folders():
        envs = _himalaya_list_folder(himalaya, folder, account=account, diag=diag)
        for env in envs or []:
            seen += 1
            if not _looks_like_claude_login_mail(env):
                continue
            looked_like += 1
            sender = _mail_sender(env)
            if not _sender_allowed(sender, allow):
                msg = (
                    f"{folder}: rejected a Claude login-looking mail from "
                    f"{_printable(sender) or '<no single valid sender>'} — not in "
                    f"ANTHROPIC_LOGIN_MAIL_SENDERS ({', '.join(allow)})"
                )
                if (
                    rejected_senders is not None
                    and len(rejected_senders) < _MAX_REJECTED_SENDERS
                ):
                    _diag(rejected_senders, msg)
                continue
            to_state, to = _env_addrs(env, "to")
            if email and to_state == "malformed":
                _diag(diag, f"{folder}: a Claude login mail had an unreadable To:")
                continue
            if email and to_state == "valid" and email.lower() not in to:
                _diag(
                    diag,
                    f"{folder}: a Claude login mail was addressed to "
                    f"{_printable(', '.join(to))}, not {email}",
                )
                continue
            raw_date = _env_str(env, "date")
            ts = _himalaya_date_epoch(raw_date)
            if ts and ts + 180 < since_ts:  # clearly older than our trigger → skip
                continue
            if not ts:
                # Unparsable date: still eligible, but ranked BELOW any dated
                # candidate — a date-format change must not make an arbitrary
                # old mail win.
                _diag(
                    diag,
                    f"{folder}: could not parse mail date {_printable(raw_date)!r}",
                )
            ranked.append(((1 if ts else 0, ts), folder, str(env.get("id"))))
    if not ranked and looked_like == 0:
        _diag(
            diag,
            f"no Anthropic login mail among the {seen} newest envelopes "
            f"(looked for subject ~ {_CLAUDE_SUBJECT_HINTS[0]!r} from "
            f"ANTHROPIC_LOGIN_MAIL_SENDERS: {', '.join(allow) or '<none>'})",
        )
    ranked.sort(key=lambda r: r[0], reverse=True)  # stable: listing order on ties
    return [(folder, msg_id) for _key, folder, msg_id in ranked]


def _himalaya_read_message(
    himalaya: str,
    folder: str,
    msg_id: str,
    account: str | None = None,
    preview: bool = False,
) -> str | None:
    """The rendered message, or None when himalaya failed. `preview` keeps the
    seen flag untouched (`message read --preview`)."""
    argv = [himalaya, "message", "read", msg_id, "--folder", folder]
    if preview:
        argv.append("--preview")
    if account:
        argv += ["-a", account]
    try:
        res = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    return res.stdout or ""


def _himalaya_extract_magic_link(
    himalaya: str,
    folder: str,
    msg_id: str,
    account: str | None = None,
    preview: bool = False,
) -> str | None:
    """Read the mail body and pull out the claude.ai/magic-link#… URL (a bearer
    credential — never printed/logged). `account` must be the one the envelope
    was found in: a message id is only meaningful within its own mailbox."""
    body = _himalaya_read_message(
        himalaya, folder, msg_id, account=account, preview=preview
    )
    m = _MAGIC_LINK_RE.search(body or "")
    return m.group(0) if m else None


def _magic_link_digest(link: str) -> str:
    """sha256 of a magic link — lets us remember a link without keeping it."""
    return hashlib.sha256(link.encode("utf-8")).hexdigest()


def _himalaya_login_link_baseline(
    himalaya: str,
    account: str | None = None,
    diag: list[str] | None = None,
    link_re: re.Pattern[str] = _MAGIC_LINK_RE,
) -> set[str] | None:
    """Digests of every magic link already in the mailbox BEFORE we trigger a
    new one. Sender-independent on purpose, so a pre-planted forged mail is
    excluded as well. Keyed by link (not by folder/id/date), so it survives the
    INBOX→Archive server rule and has no minute-precision collisions.

    None when any folder or login-looking body could not be read: then old and
    new mails cannot be told apart, and the caller must not auto-login."""
    digests: set[str] = set()
    for folder in _login_mail_folders():
        envs = _himalaya_list_folder(himalaya, folder, account=account, diag=diag)
        if envs is None:
            return None
        for env in envs:
            if not _looks_like_claude_login_mail(env):
                continue
            msg_id = str(env.get("id"))
            body = _himalaya_read_message(
                himalaya, folder, msg_id, account=account, preview=True
            )
            if body is None:
                _diag(diag, f"{folder}: could not read login mail id {msg_id}")
                return None
            m = link_re.search(body)
            if m:
                digests.add(_magic_link_digest(m.group(0)))
    return digests


def _magic_link_email(
    link: str, link_re: re.Pattern[str] = _MAGIC_LINK_RE
) -> str | None:
    """The account a magic link names: `#<token>:<base64 email>` → the email,
    lower-cased. Standard or URL-safe base64, padding optional. None when the
    link is not a full `_MAGIC_LINK_RE` match or the part does not decode to
    exactly one address."""
    import binascii

    if not link or not link_re.fullmatch(link):
        return None
    frag = link.partition("#")[2]
    if ":" not in frag:
        return None
    b64 = frag.rsplit(":", 1)[1].rstrip("=").replace("-", "+").replace("_", "/")
    if not b64:
        return None
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
        addr = raw.decode("utf-8").strip().lower()
    except (binascii.Error, ValueError):
        return None
    if addr.count("@") != 1 or not addr.isprintable() or " " in addr:
        return None
    local, _, dom = addr.partition("@")
    return addr if local and dom else None


def _claude_next_magic_link(
    himalaya: str,
    email: str,
    since_ts: float,
    *,
    account: str | None,
    allow: tuple[str, ...],
    baseline: set[str],
    rejected: dict[str, str],
    diag: list[str],
    rejected_senders: list[str],
    link_re: re.Pattern[str] = _MAGIC_LINK_RE,
) -> str | None:
    """One poll round: the newest candidate whose link is new (not in
    `baseline`) and names `email`. Every refused candidate goes to `rejected`
    (envelope key → reason) so it is never re-read and never starves an older,
    valid candidate in the same round."""
    want = email.strip().lower()
    for folder, msg_id in _himalaya_login_mail_candidates(
        himalaya,
        email,
        since_ts,
        account=account,
        diag=diag,
        rejected_senders=rejected_senders,
        allow=allow,
    ):
        key = f"{folder}\0{msg_id}"
        if key in rejected:
            continue
        body = _himalaya_read_message(
            himalaya, folder, msg_id, account=account, preview=True
        )
        if body is None:  # transient read failure → retry next round
            _diag(diag, f"could not read the login mail ({folder} id {msg_id})")
            continue
        m = link_re.search(body)
        if not m:
            rejected[key] = f"found a mail ({folder} id {msg_id}) but no magic link"
            continue
        link = m.group(0)
        if _magic_link_digest(link) in baseline:
            rejected[key] = (
                f"skipped a login mail ({folder} id {msg_id}) that predates "
                "this attempt"
            )
            continue
        if _magic_link_email(link, link_re) != want:
            # Never print the link or the foreign email it names.
            rejected[key] = (
                f"found a login mail ({folder} id {msg_id}) whose link is for a "
                "different account — refusing to open it"
            )
            continue
        return link
    return None


def _claude_auto_login(  # pylint: disable=too-many-locals,too-many-statements
    page,
    email: str,
    himalaya: str,
    *,
    link_re: re.Pattern[str] = _MAGIC_LINK_RE,
    app_host: str = "claude.ai",
    logged_in: Callable[[Any], bool] | None = None,
) -> str:
    """Fully automatic login: trigger the magic-link email, read it via himalaya,
    open the link in the shared browser (the SPA reads the #token and signs in).
    No password, no manual code.

    Returns "ok" (logged in), "submitted" (the email form was submitted — a
    link is on its way — but login did not complete) or "not_submitted"
    (nothing was requested: bad allow-list, no baseline, or the form failed).

    Three guards against opening someone else's link (login CSRF, tp#490):
    the sender allow-list, the pre-trigger baseline, and the link's embedded
    email must equal `email` (defense in depth).

    claude.ai by default; the Claude Console passes its own `link_re`,
    `app_host` and `logged_in` check (tp#1421) — the guards are the same."""
    # One branch per step of the magic-link handshake (baseline → submit email
    # → poll the mailbox → open the link → confirm the session), each with its
    # own operator message before falling back to assisted login.
    # pylint: disable=too-many-branches,too-many-return-statements
    from playwright.sync_api import Error as PlaywrightError

    allow, err = _login_mail_senders()
    if err:
        print(f"  {err} — not auto-logging in.", file=sys.stderr)
        return "not_submitted"
    account = os.environ.get("ANTHROPIC_LOGIN_HIMALAYA_ACCOUNT")
    diag: list[str] = []
    # The link pattern is passed only when it is not claude.ai's, so the
    # claude.ai call keeps its long-standing signature.
    host_kw: dict[str, Any] = {} if link_re is _MAGIC_LINK_RE else {"link_re": link_re}
    baseline = _himalaya_login_link_baseline(
        himalaya, account=account, diag=diag, **host_kw
    )
    if baseline is None:
        print(
            "  Cannot tell old login mails from new ones — not auto-logging in.",
            file=sys.stderr,
        )
        for reason in diag:
            print(f"    · {reason}", file=sys.stderr)
        return "not_submitted"
    trigger_ts = time.time()
    if not _claude_fill_email_and_continue(page, email):
        print(
            "  Could not submit the email on the login form — no link was requested.",
            file=sys.stderr,
        )
        return "not_submitted"
    print(
        f"  Sent a login link to {email}; reading it via himalaya"
        f"{f' (account {account})' if account else ' (default account)'}…",
        file=sys.stderr,
    )
    link = None
    rejected: dict[str, str] = {}  # per attempt: envelope key → why refused
    rejected_senders: list[str] = []  # kept across rounds, printed on failure
    # EPFL Exchange delivery can lag well past a minute; overridable because the
    # right value is a property of the mail path, not of this code.
    try:
        wait_s = max(10, int(os.environ.get("ANTHROPIC_LOGIN_MAIL_TIMEOUT", "180")))
    except ValueError:
        wait_s = 180
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        diag.clear()  # keep only the last round's transient reasons
        link = _claude_next_magic_link(
            himalaya,
            email,
            trigger_ts,
            account=account,
            allow=allow,
            baseline=baseline,
            rejected=rejected,
            diag=diag,
            rejected_senders=rejected_senders,
            **host_kw,
        )
        if link:
            break
        time.sleep(3)
    if not link:
        print(
            f"  No usable magic-link email arrived within {wait_s}s.", file=sys.stderr
        )
        reasons = [*rejected_senders, *dict.fromkeys(rejected.values()), *diag]
        for reason in reasons:
            print(f"    · {reason}", file=sys.stderr)
        return "submitted"
    try:
        page.goto(link, wait_until="domcontentloaded")  # SPA consumes #token → signs in
    except PlaywrightError:
        return "submitted"
    # CRITICAL: let the SPA finish consuming the #token and redirect to the app
    # BEFORE navigating anywhere. Navigating mid-exchange (e.g. straight to billing)
    # aborts sign-in — that race is what made earlier attempts fail.
    # Up to ~25 s for /magic-link → /new, stretched to ~45 s while the SPA still
    # shows its "Loading…" interstitial; a consent banner over it is dismissed
    # (tp#2537 B4) — at most once every ~5 s, each try itself bounded.
    for i in range(45):
        try:
            url = page.url
        except Exception:  # pylint: disable=broad-exception-caught
            url = ""
        if app_host in url and "/magic-link" not in url and "/login" not in url:
            break
        if i % 5 == 0:
            _claude_dismiss_consent(page)
        if i >= 25 and not _claude_page_loading(page):
            break
        page.wait_for_timeout(1000)
    page.wait_for_timeout(1500)  # settle the app shell
    # billing surface (private instance: the session) can be slow to settle
    for _ in range(3):
        if (logged_in or _claude_logged_in)(page):
            return "ok"
        page.wait_for_timeout(2000)
    return "submitted"


def _claude_wait_for_login(page, timeout_s: int = 300) -> bool:
    """PASSIVE poll (per O4): watch the login tab WITHOUT navigating it (so we
    don't interrupt you mid-code-entry). Once the SPA leaves /login for the
    claude.ai app, confirm once with an ACTIVE check (`_claude_logged_in`:
    billing, or the session proof in the private instance). Heartbeats to
    stderr; gives up after timeout_s."""
    start = time.monotonic()
    last_beat = 0.0
    while time.monotonic() - start < timeout_s:
        try:
            url = page.url
        except Exception:  # pylint: disable=broad-exception-caught
            url = ""
        if "claude.ai" in url and "/login" not in url and "/logout" not in url:
            if _claude_logged_in(page):  # one active confirmation
                return True
        elapsed = time.monotonic() - start
        if elapsed - last_beat >= 30:
            print(
                f"  …waiting for you to open the login link claude.ai mailed you "
                f"in the shared browser window ({int(elapsed)}s elapsed)…",
                file=sys.stderr,
            )
            last_beat = elapsed
        try:
            page.wait_for_timeout(2000)
        except Exception:  # pylint: disable=broad-exception-caught
            time.sleep(2)
    return False


def cmd_anthropic_login(port: int, expect: str | None = None) -> int:
    """Ensure claude.ai is logged in. Idempotent (a warm session just returns 0).

    If $ANTHROPIC_LOGIN_EMAIL is set AND himalaya is available, logs in FULLY
    AUTOMATICALLY: triggers the magic-link email, reads it via himalaya, opens the
    link — no password, no manual code. Otherwise (or if that fails) falls back to
    ASSISTED: you complete the email login in the shared window; it auto-detects.

    Everything happens in a fresh background tab this process owns, closed
    again afterwards (tp#845): the warm probe outside the lease, the login
    under the INTERACTION lease — no other tool clicks in the meantime.
    `expect` (``login anthropic -e EMAIL``): see `_anthropic_login_expect`.
    """
    if expect is not None:
        return _anthropic_login_expect(port, expect)
    try:
        with _owned_background_page(port) as page:
            return _anthropic_login_owned(port, page)
    except OwnedTabError as exc:
        return _fail(f"login anthropic: {exc}")


def _anthropic_login_owned(port: int, page) -> int:
    """`cmd_anthropic_login` in its owned tab."""
    # Warm probe FIRST, outside the lease — the same read-only check
    # `logged-in` does lease-free, so an ensure-login call with a warm
    # session never waits behind another tool's interaction.
    if _claude_logged_in(page):
        print("✓ Already logged into Claude (claude.ai).")
        return 0
    with _interaction_lease("login anthropic"):
        from playwright.sync_api import Error as PlaywrightError

        try:
            page.goto(CLAUDE_LOGIN_URL, wait_until="domcontentloaded")
            _bring_to_front(page, "login anthropic", port)
        except PlaywrightError:
            pass

        himalaya = _himalaya_bin()
        auto_attempted = False  # True once auto-login submitted the email
        if ANTHROPIC_LOGIN_EMAIL and himalaya:
            print(
                f"Automatic login for {ANTHROPIC_LOGIN_EMAIL} (magic-link via himalaya)…",
                file=sys.stderr,
            )
            result = _claude_auto_login(page, ANTHROPIC_LOGIN_EMAIL, himalaya)
            if result == "ok":
                print("✓ Logged into Claude (claude.ai).")
                _record_login_event("anthropic", "auto")
                return 0
            auto_attempted = result == "submitted"
            print(
                "  Automatic login didn't complete — falling back to assisted.",
                file=sys.stderr,
            )

        # Assisted fallback — needs a human at a real window (the automatic
        # magic-link path above works fine headless, so it is NOT gated).
        if not _guided_login_allowed(port, "anthropic", "claude.ai"):
            return NEEDS_ALBERT_RC
        # If auto already triggered the email, don't re-send.
        if ANTHROPIC_LOGIN_EMAIL and not auto_attempted:
            _claude_fill_email_and_continue(page, ANTHROPIC_LOGIN_EMAIL)
        hint = (
            "set $ANTHROPIC_LOGIN_EMAIL and install himalaya to fully automate this"
            if not (ANTHROPIC_LOGIN_EMAIL and himalaya)
            else "open the login link Anthropic just emailed you"
        )
        print(
            "\n🔐 Claude (claude.ai) needs a login.\n"
            "   In the shared Chrome window (now in front):\n"
            "     1. Continue with email"
            + (
                f" (pre-filled: {ANTHROPIC_LOGIN_EMAIL})"
                if ANTHROPIC_LOGIN_EMAIL
                else ""
            )
            + ".\n"
            "     2. Open the login link Anthropic emails you (or enter the code).\n"
            "     3. Make sure the org switcher shows 'SDSC · Team plan'.\n"
            f"   I'll detect success automatically. Tip: {hint}.\n",
            file=sys.stderr,
        )
        if not _claude_wait_for_login(page, timeout_s=300):
            return _fail(
                "Claude login not detected within 5 min. Finish the email login in "
                "the shared browser, then re-run: browser.py login anthropic"
            )
        print("✓ Logged into Claude (claude.ai).")
        _record_login_event("anthropic", "assisted")
        return 0


# `login anthropic -e EMAIL`: how long it waits for Albert, and how often it asks
# claude.ai which account the tab is logged into.
EXPECT_ACCOUNT_WAIT_S = 900.0
EXPECT_ACCOUNT_POLL_S = 10.0
_CLAUDE_ACCOUNT_JS = (
    "() => fetch('/api/account').then(r => r.ok ? r.json() : {})"
    ".then(a => (a && a.email_address) || '').catch(() => '')"
)


def _mask_email(email: str) -> str:
    """An email reduced to its domain (``…@example.org``) for output lines."""
    domain = email.rsplit("@", 1)[-1] if "@" in email else ""
    domain = "".join(ch for ch in domain if ch.isprintable())[:80]
    return f"…@{domain}" if domain else "another account"


def _expect_auto_email() -> str:
    """$ANTHROPIC_LOGIN_EMAIL (lower-cased, '' when unset) — read at call time,
    because agent-login.py sets it for the account's guided login only."""
    return (os.environ.get("ANTHROPIC_LOGIN_EMAIL") or "").strip().lower()


def _claude_account(page) -> str:
    """The email of the claude.ai account the owned tab is logged into, or ''."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        email = page.evaluate(_CLAUDE_ACCOUNT_JS)
    except PlaywrightError:
        return ""
    return str(email).strip().lower() if isinstance(email, str) else ""


def _anthropic_login_expect(port: int, expect: str) -> int:
    """`login anthropic -e EMAIL`: guided, until the account is EMAIL.

    The guided login of a claude.ai account in its own browser instance
    (agent-login.py's private account): needs the headed lease
    (`_guided_login_allowed`, else exit 4). An owned tab on the login page,
    brought to the front. When $ANTHROPIC_LOGIN_EMAIL is EMAIL and himalaya
    resolves, the magic link is read from the mailbox first (tp#2717:
    `_claude_auto_login` with its guards, done once it is EMAIL's session);
    otherwise, or when that does not finish, EMAIL is pre-filled (never sent
    twice) and every EXPECT_ACCOUNT_POLL_S ``/api/account`` is asked IN THAT
    TAB, for at most EXPECT_ACCOUNT_WAIT_S. Exit 0 once it is EMAIL, 2 when
    another account logged in (named by its domain only), 1 on timeout.
    """
    want = expect.strip().lower()
    if not _guided_login_allowed(port, "anthropic", "claude.ai"):
        return NEEDS_ALBERT_RC
    try:
        with _owned_background_page(port) as page:
            with _interaction_lease("login anthropic"):
                return _anthropic_expect_owned(port, page, want)
    except OwnedTabError as exc:
        return _fail(f"login anthropic: {exc}")


def _anthropic_expect_owned(port: int, page, want: str) -> int:
    """`_anthropic_login_expect` in its owned tab, under the lease."""
    from playwright.sync_api import Error as PlaywrightError

    with contextlib.suppress(PlaywrightError):
        page.goto(CLAUDE_LOGIN_URL, wait_until="domcontentloaded")
    with contextlib.suppress(PlaywrightError):
        _bring_to_front(page, "login anthropic", port)
    deadline = time.monotonic() + EXPECT_ACCOUNT_WAIT_S
    current = _claude_account(page)
    himalaya = _himalaya_bin()
    if not current and himalaya and _expect_auto_email() == want:
        print(f"Automatic login for {want} (magic-link via himalaya)…", file=sys.stderr)
        result = _claude_auto_login(
            page, want, himalaya, logged_in=lambda p: _claude_account(p) == want
        )
        if result == "ok":
            print(f"✓ Logged into Claude (claude.ai) as {want}.")
            _record_login_event("anthropic", "auto")
            return 0
        current = _claude_account(page)
        if not current and result == "not_submitted":
            _claude_fill_email_and_continue(page, want)
        print("  Automatic login didn't complete — waiting for you.", file=sys.stderr)
    elif not current:
        _claude_fill_email_and_continue(page, want)
    if not current:
        print(
            f"👤 In the Chromium window: log in to claude.ai as {want} (the login "
            f"link claude.ai mails you). Waiting up to "
            f"{int(EXPECT_ACCOUNT_WAIT_S) // 60} min …",
            file=sys.stderr,
        )
    while True:
        if current == want:
            print(f"✓ Logged into Claude (claude.ai) as {want}.")
            _record_login_event("anthropic", "assisted")
            return 0
        if current:
            print(
                f"❌ claude.ai is logged into another account ({_mask_email(current)}), "
                f"not {_mask_email(want)} — log it out first (claude.ai → Log out).",
                file=sys.stderr,
            )
            return 2
        if time.monotonic() >= deadline:
            return _fail(
                f"claude.ai login as {_mask_email(want)} not detected within "
                f"{int(EXPECT_ACCOUNT_WAIT_S) // 60} min."
            )
        try:
            page.wait_for_timeout(EXPECT_ACCOUNT_POLL_S * 1000)
        except PlaywrightError:
            time.sleep(EXPECT_ACCOUNT_POLL_S)
        current = _claude_account(page)


def _logged_in_page_check(port: int, check: Callable[[Any], bool]) -> bool:
    """Run an ACTIVE logged-in `check(page)` (it navigates the page itself).

    ALWAYS in a fresh background tab of its own (tp#845), sized like the
    broker's page (BROKER_PROBE_VIEWPORT) and closed again — never a tab
    picked by URL: that could be another client's tab, or a guided login's
    owned login tab, which the check's navigation would reload under Albert.
    """
    return bool(
        _background_page_run(port, "about:blank", _broker_probe_viewport, check)
    )


def cmd_anthropic_logged_in(port: int) -> int:
    """Exit 0 if claude.ai is logged in, else 2: the Team admin billing surface
    is reachable, or in the ``private`` instance the session proof
    (`_claude_private_session`, tp#2717 B3) holds."""
    if _logged_in_page_check(port, _claude_logged_in):
        print("✓ Logged into Claude (claude.ai).")
        return 0
    print("Not logged into Claude (claude.ai).", file=sys.stderr)
    return 2


# ---------------------------------------------------------------------------
# chatgpt.com (OpenAI / ChatGPT Business) — assisted Google-SSO login, no token
# ---------------------------------------------------------------------------


def _chatgpt_logged_in(page) -> bool:
    """ACTIVE check: chatgpt.com's own session endpoint names a user
    (`_chatgpt_state`)."""
    return _chatgpt_state(page) == "valid"


# chatgpt.com's session endpoint, asked from the page (10 s): a user in the
# answer = valid, ``{}`` (no user) = invalid, anything else (an error page, a
# challenge, a timeout, another shape) = indeterminate. Only the enum leaves.
CHATGPT_SESSION_JS = r"""async () => {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 10000);
  try {
    const r = await fetch("/api/auth/session", { credentials: "include",
      redirect: "manual", signal: ctl.signal });
    if (r.status !== 200) return "indeterminate";
    const j = await r.json();
    if (!j || typeof j !== "object" || Array.isArray(j)) return "indeterminate";
    if (Object.keys(j).length === 0) return "invalid";
    return j.user && typeof j.user === "object" ? "valid" : "indeterminate";
  } catch (err) { return "indeterminate"; } finally { clearTimeout(timer); }
}"""
CHATGPT_HOME_URL = "https://chatgpt.com/"
# A Cloudflare interstitial (headless or a flagged IP): it says nothing about
# the session — "cannot tell", never "logged out".
CHALLENGE_JS = (
    "() => !!document.querySelector('#challenge-form,#cf-challenge-running,"
    'iframe[src*="challenges.cloudflare.com"]\') || '
    "/^just a moment/i.test(document.title)"
)


def _page_challenged(page) -> bool:
    """True when `page` shows a Cloudflare challenge (False if unreadable)."""
    try:
        return page.evaluate(CHALLENGE_JS) is True
    except Exception:  # pylint: disable=broad-exception-caught
        return False


# chatgpt.com serves a non-interactive Cloudflare "Just a moment..." page on
# most loads of the shared (headless) browser; it clears by itself within a
# few seconds. A check waits up to this long for it to go before it says
# "cannot tell" — a challenge that stays is still never "logged out".
CHALLENGE_CLEAR_WAIT_S = 15.0
CHALLENGE_CLEAR_POLL_S = 1.0


def _challenge_persists(page) -> bool:
    """True when `page` still shows a Cloudflare challenge after up to
    ``CHALLENGE_CLEAR_WAIT_S`` of polling (False as soon as it is gone)."""
    deadline = time.monotonic() + CHALLENGE_CLEAR_WAIT_S
    while _page_challenged(page):
        if time.monotonic() >= deadline:
            return True
        try:
            page.wait_for_timeout(CHALLENGE_CLEAR_POLL_S * 1000)
        except Exception:  # pylint: disable=broad-exception-caught
            return True
    return False


def _chatgpt_state(page) -> str:
    """WS1b B1/SF3: valid / invalid / indeterminate from chatgpt.com's own
    session endpoint (``CHATGPT_SESSION_JS``) — the landing URL is not the
    signal. A navigation error or a Cloudflare challenge that does not clear
    within ``CHALLENGE_CLEAR_WAIT_S`` cannot tell."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(CHATGPT_HOME_URL, wait_until="domcontentloaded")
        page.wait_for_timeout(1500)
    except PlaywrightError:
        return "indeterminate"
    if _challenge_persists(page):
        return "indeterminate"
    try:
        got = page.evaluate(CHATGPT_SESSION_JS)
    except PlaywrightError:
        return "indeterminate"
    return got if got in ("valid", "invalid") else "indeterminate"


def _chatgpt_wait_for_login(page, timeout_s: int = 300) -> bool:
    """PASSIVE poll: watch the login tab WITHOUT navigating it (so we don't
    interrupt the SSO mid-flow). Once the tab leaves the auth screens for
    chatgpt.com, confirm with an ACTIVE admin-members check. Heartbeats to
    stderr; gives up after timeout_s."""
    start = time.monotonic()
    last_beat = 0.0
    while time.monotonic() - start < timeout_s:
        try:
            url = page.url
        except Exception:  # pylint: disable=broad-exception-caught
            url = ""
        past_auth = (
            "chatgpt.com" in url
            and "auth.openai.com" not in url
            and "/auth/" not in url
            and "login" not in url
        )
        if past_auth and _chatgpt_logged_in(page):
            return True
        elapsed = time.monotonic() - start
        if elapsed - last_beat >= 30:
            print(
                f"  …waiting for you to finish the ChatGPT SSO login in the shared "
                f"browser window ({int(elapsed)}s elapsed)…",
                file=sys.stderr,
            )
            last_beat = elapsed
        try:
            page.wait_for_timeout(3000)
        except Exception:  # pylint: disable=broad-exception-caught
            time.sleep(3)
    return False


def cmd_openai_login(port: int) -> int:
    """Ensure chatgpt.com (ChatGPT Business admin) is logged in. Idempotent (a
    warm session just returns 0). ChatGPT logs in via Google SSO + 2FA, which
    can't be replayed from stored credentials — a cold session is ASSISTED: you
    complete the SSO once in the shared window; the session then persists. Held
    under the INTERACTION lease — no other tool clicks in the meantime. In a
    fresh background tab this process owns, closed again (tp#845)."""
    try:
        with _owned_background_page(port) as page:
            return _openai_login_owned(port, page)
    except OwnedTabError as exc:
        return _fail(f"login openai: {exc}")


def _openai_login_owned(port: int, page) -> int:
    """`cmd_openai_login` in its owned tab."""
    # Warm probe + guided-login gate FIRST, outside the lease (both are the
    # read-only checks `logged-in` does lease-free); only the assisted
    # interaction below needs the exclusive lease.
    if _chatgpt_logged_in(page):
        print("✓ Already logged into ChatGPT (chatgpt.com).")
        return 0
    # A cold session needs Albert — only inside a guided login (exit 4).
    if not _guided_login_allowed(port, "openai", "chatgpt.com"):
        return NEEDS_ALBERT_RC
    with _interaction_lease("login openai"):
        from playwright.sync_api import Error as PlaywrightError

        try:
            _bring_to_front(page, "login openai", port)
        except PlaywrightError:
            pass
        print(
            "\n🔐 ChatGPT (chatgpt.com) needs a login.\n"
            "   In the shared Chrome window (now in front):\n"
            "     1. Log in on the page that opened (Google SSO + 2FA).\n"
            "        If Google refuses ('this browser may not be secure'), use\n"
            "        the account's email+password login instead of the SSO button.\n"
            "     2. Land anywhere on chatgpt.com — success is auto-detected and\n"
            "        admin access confirmed on chatgpt.com/admin/members.\n",
            file=sys.stderr,
        )
        if not _chatgpt_wait_for_login(page, timeout_s=300):
            return _fail(
                "ChatGPT login not detected within 5 min. Finish the SSO login in "
                "the shared browser, then re-run: browser.py login openai"
            )
        print("✓ Logged into ChatGPT (chatgpt.com).")
        _record_login_event("openai", "assisted")
        return 0


def cmd_openai_logged_in(port: int) -> int:
    """Exit 0 if chatgpt.com admin is logged in ('Invite member' reachable),
    else 2 — the result record says ``logged_out`` (the sign-in surface) or
    ``indeterminate`` (anything that cannot tell)."""
    return _tristate_report(
        "ChatGPT (chatgpt.com)", _logged_in_page_state(port, _chatgpt_state)
    )


def _logged_in_page_state(port: int, check: Callable[[Any], str]) -> str:
    """`_logged_in_page_check` for a tri-state check (a tab that cannot be
    opened is ``indeterminate``)."""
    got = _background_page_run(port, "about:blank", _broker_probe_viewport, check)
    if got is True:  # a boolean check (True = logged in) said yes
        return "valid"
    return got if got in ("valid", "invalid", "indeterminate") else "indeterminate"


def _tristate_report(what: str, state: str) -> int:
    """Exit code + result record of a tri-state built-in check (WS1b B1)."""
    if state == "valid":
        print(f"✓ Logged into {what}.")
        return 0
    if state == "invalid":
        _result_fail("client-proof", "logged_out")
        print(f"Not logged into {what}.", file=sys.stderr)
        return 2
    _result_fail("client-proof", "indeterminate")
    print(f"{what}: could not tell whether it is logged in.", file=sys.stderr)
    return 2


# ---------------------------------------------------------------------------
# Claude Console (platform.claude.com) — the human's own login; read-only checks
# ---------------------------------------------------------------------------

# The Console's own account endpoint, asked from the page (10 s): 200 with an
# e-mail = valid, 401/403 = invalid, anything else = indeterminate. Only the
# enum leaves the page (never the e-mail, ids or cookies).
CONSOLE_ACCOUNT_JS = r"""async () => {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 10000);
  try {
    const r = await fetch("/api/account", { credentials: "include",
      redirect: "manual", signal: ctl.signal });
    if (r.status === 401 || r.status === 403) return "invalid";
    if (r.status !== 200) return "indeterminate";
    const j = await r.json();
    return j && typeof j.email_address === "string" && j.email_address
      ? "valid" : "indeterminate";
  } catch (err) { return "indeterminate"; } finally { clearTimeout(timer); }
}"""


def _console_state(page) -> str:
    """valid / invalid / indeterminate for platform.claude.com, from its own
    account endpoint on the billing page (a Cloudflare challenge that does not
    clear, or a navigation error, cannot tell). A landing on /login is
    ``invalid`` only when the endpoint agrees."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(CONSOLE_BILLING_URL, wait_until="domcontentloaded")
        page.wait_for_timeout(1500)
    except PlaywrightError:
        return "indeterminate"
    if _challenge_persists(page):
        return "indeterminate"
    try:
        got = page.evaluate(CONSOLE_ACCOUNT_JS)
    except PlaywrightError:
        return "indeterminate"
    return got if got in ("valid", "invalid") else "indeterminate"


def cmd_console_logged_in(port: int) -> int:
    """Exit 0 if the Claude Console is logged in, else 2 (result record:
    ``logged_out`` or ``indeterminate``)."""
    return _tristate_report(
        "the Claude Console (platform.claude.com)",
        _logged_in_page_state(port, _console_state),
    )


def cmd_console_login(port: int) -> int:
    """`login console`: the Claude Console's own magic link, like claude.ai's.

    A warm session returns 0. Else, with ``$CONSOLE_LOGIN_EMAIL`` set and
    himalaya present (its account ``$ANTHROPIC_LOGIN_HIMALAYA_ACCOUNT``, folders
    ``$ANTHROPIC_LOGIN_MAIL_FOLDERS``): "Continue with email" on
    platform.claude.com/login, the link read from that mailbox under the same
    three guards as claude.ai (sender allow-list, pre-trigger baseline, the
    link's own e-mail), opened in the owned tab. Never a password, never the
    Google button. Without that, or when it does not complete: exit 4 naming
    the guided login. In a fresh owned background tab, under the interaction
    lease for the login part."""
    try:
        with _owned_background_page(port) as page:
            return _console_login_owned(page)
    except OwnedTabError as exc:
        return _fail(f"login console: {exc}")


def _console_login_owned(page) -> int:
    """`cmd_console_login` in its owned tab."""
    if _console_state(page) == "valid":
        print("✓ Already logged into the Claude Console (platform.claude.com).")
        return 0
    email = os.environ.get("CONSOLE_LOGIN_EMAIL", "").strip().lower()
    himalaya = _himalaya_bin()
    if email and himalaya:
        with _interaction_lease("login console"):
            from playwright.sync_api import Error as PlaywrightError

            try:
                page.goto(CONSOLE_LOGIN_URL, wait_until="domcontentloaded")
            except PlaywrightError:
                return _fail("login console: the login page did not load")
            print(
                f"Automatic Console login for {email} (magic link via himalaya)…",
                file=sys.stderr,
            )
            result = _claude_auto_login(
                page,
                email,
                himalaya,
                link_re=_CONSOLE_MAGIC_LINK_RE,
                app_host="platform.claude.com",
                logged_in=lambda pg: _console_state(pg) == "valid",
            )
        if result == "ok":
            print("✓ Logged into the Claude Console (platform.claude.com).")
            _record_login_event("console", "auto")
            return 0
        print("  Automatic Console login did not complete.", file=sys.stderr)
    print(
        "❌ the Claude Console needs a login: ./agent-login.py -L console[-private] "
        "(magic link) or -g console[-private] (your own login)",
        file=sys.stderr,
    )
    return NEEDS_ALBERT_RC


# ---------------------------------------------------------------------------
# Slack (app.slack.com) — assisted login; extracts session xoxc token + d cookie
# ---------------------------------------------------------------------------


def _slack_session_from_page(ctx, page) -> dict | None:
    """Read the live Slack session creds from a logged-in app.slack.com tab:
    the `xoxc-` token from the active team in ``localStorage.localConfig_v2`` and
    the `d` (`xoxd-`) cookie from the browser context (httpOnly — invisible to
    ``document.cookie``, but ``ctx.cookies()`` returns it). Returns
    ``{token, cookie, team_domain}`` or ``None`` if not logged in / not found."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        info = page.evaluate(
            "() => { try {"
            " const c = JSON.parse(localStorage.getItem('localConfig_v2')||'{}');"
            " const teams = Object.values(c.teams||{});"
            " if(!teams.length) return null;"
            " const active = c.lastActiveTeamId && c.teams[c.lastActiveTeamId];"
            " const t = active || teams.find(x=>x.token) || teams[0];"
            " return t && t.token ? {token:t.token, domain:t.domain||''} : null;"
            "} catch(e){ return null; } }"
        )
    except PlaywrightError:
        return None
    if not info or not info.get("token"):
        return None
    cookie = None
    try:
        for ck in ctx.cookies():
            if ck.get("name") == "d" and "slack.com" in str(ck.get("domain", "")):
                cookie = str(ck.get("value", ""))
                break
    except PlaywrightError:
        return None
    if not cookie:
        return None
    return {
        "token": str(info["token"]),
        "cookie": cookie,
        "team_domain": info.get("domain", ""),
    }


def _slack_logged_in(page) -> bool:
    """ACTIVE check: navigate to the Slack web client and confirm a real session
    (a team with an xoxc token in localStorage), not the workspace-signin page."""
    return _slack_state(page) == "valid"


def _slack_poll_once(page) -> str | None:
    """One look at the Slack client: a verdict, or None (not booted yet)."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        url = page.url
    except PlaywrightError:
        return "indeterminate"
    if any(m in url for m in SLACK_SIGNIN_MARKERS):
        return "invalid"
    if _page_challenged(page):
        return "indeterminate"
    creds = _slack_session_from_page(page.context, page)
    if creds is None:
        return None
    creds.clear()  # never keep the token around
    return "valid"


def _slack_state(page) -> str:
    """WS1b B1/SF3: valid / invalid / indeterminate for the Slack web client.
    invalid ONLY when a sign-in page is reached; a navigation error, a
    challenge or a client that did not write its ``localConfig_v2`` within
    ``SLACK_BOOT_WAIT_S`` (it boots slowly after a cookie import) cannot
    tell."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(SLACK_APP_URL, wait_until="domcontentloaded")
        deadline = time.monotonic() + SLACK_BOOT_WAIT_S
        while (state := _slack_poll_once(page)) is None:
            if time.monotonic() >= deadline:
                return "indeterminate"
            page.wait_for_timeout(SLACK_BOOT_POLL_S * 1000)
    except PlaywrightError:
        return "indeterminate"
    return state


# The Slack client writes its token store some seconds after the page loads
# (longer right after a cookie import): poll it, up to this long.
SLACK_BOOT_WAIT_S = 20.0
SLACK_BOOT_POLL_S = 1.0


def _slack_prefill_email(page) -> None:
    """Best-effort: type SLACK_LOGIN_EMAIL into the sign-in email field so you
    only complete the code/SSO step. Silent no-op if the field isn't present
    (SSO screen, already past email, DOM changed) — never blocks the login."""
    if not SLACK_LOGIN_EMAIL:
        return
    from playwright.sync_api import Error as PlaywrightError

    for sel in (
        'input[data-qa="signin_domain_email"]',
        'input[type="email"]',
        "#email",
    ):
        try:
            field = page.query_selector(sel)
            if field:
                field.fill(SLACK_LOGIN_EMAIL)
                return
        except PlaywrightError:
            continue


def _slack_wait_for_login(page, timeout_s: int = 600) -> bool:
    """PASSIVE poll: watch the login tab WITHOUT navigating it — navigating would
    reload the page and wipe whatever you're typing (the bug that made login
    'refresh too quickly'). Reading ``page.url`` + localStorage does NOT navigate,
    so it never interrupts you. Returns True once a live session (xoxc token)
    appears. Heartbeats to stderr; gives up after ``timeout_s``."""
    start = time.monotonic()
    last_beat = 0.0
    while time.monotonic() - start < timeout_s:
        try:
            url = page.url
        except Exception:  # pylint: disable=broad-exception-caught
            url = ""
        # Once we're on a workspace surface (past the signin/get-started pages),
        # look for the session token — a read, never a navigation.
        if url and not any(m in url for m in SLACK_SIGNIN_MARKERS):
            try:
                if _slack_session_from_page(page.context, page):
                    return True
            except Exception:  # pylint: disable=broad-exception-caught
                pass
        elapsed = time.monotonic() - start
        if elapsed - last_beat >= 30:
            print(
                f"  …waiting for you to finish the Slack login in the shared "
                f"browser window ({int(elapsed)}s elapsed, timeout {timeout_s}s)…",
                file=sys.stderr,
            )
            last_beat = elapsed
        try:
            page.wait_for_timeout(3000)
        except Exception:  # pylint: disable=broad-exception-caught
            time.sleep(3)
    return False


def cmd_slack_login(port: int) -> int:
    """Ensure Slack is logged in. Idempotent (a warm session returns 0).

    Slack web logs in via email-code / SSO, which can't be replayed from a stored
    secret — a cold session is ASSISTED: complete it once in the shared window;
    the session then persists in the profile (so this is a ONE-TIME step).
    `slack_api.py` reuses it via `browser.py slack-session`. The wait is PASSIVE
    (10 min) — the page is NOT reloaded while you type, and $SLACK_LOGIN_EMAIL is
    pre-filled when set. Held under the INTERACTION lease throughout, so no other
    tool clicks in the shared window while you sign in. In a fresh background
    tab this process owns, closed again (tp#845)."""
    try:
        with _owned_background_page(port) as page:
            return _slack_login_owned(port, page)
    except OwnedTabError as exc:
        return _fail(f"login slack: {exc}")


def _slack_login_owned(port: int, page) -> int:
    """`cmd_slack_login` in its owned tab."""
    # Warm probe + guided-login gate FIRST, outside the lease (read-only, the
    # same checks `logged-in` does lease-free).
    if _slack_logged_in(page):
        print("✓ Already logged into Slack — session persists; nothing to do.")
        return 0
    # A cold session needs Albert — only inside a guided login (exit 4).
    if not _guided_login_allowed(port, "slack", "Slack"):
        return NEEDS_ALBERT_RC
    with _interaction_lease("login slack"):
        from playwright.sync_api import Error as PlaywrightError

        # Land straight on the SDSC workspace sign-in (skips the workspace picker).
        try:
            page.goto(SLACK_WORKSPACE_URL, wait_until="domcontentloaded")
            _bring_to_front(page, "login slack", port)
            page.wait_for_timeout(1500)
            _slack_prefill_email(page)
        except PlaywrightError:
            pass
        email_note = (
            f" (email pre-filled: {SLACK_LOGIN_EMAIL})"
            if SLACK_LOGIN_EMAIL
            else " (tip: export SLACK_LOGIN_EMAIL=albert.glensk@epfl.ch to pre-fill it)"
        )
        print(
            "\n🔐 Slack needs a ONE-TIME login (the session then persists).\n"
            f"   In the shared Chrome window (now in front){email_note}:\n"
            f"     1. Workspace: swiss-data-science ({SLACK_WORKSPACE_URL}).\n"
            "     2. Sign in (email code or SSO) as an Owner/Admin.\n"
            "     3. Land in the workspace — I detect success automatically.\n"
            "   Take your time — the page is NOT reloaded while you type.\n",
            file=sys.stderr,
        )
        if not _slack_wait_for_login(page, timeout_s=600):
            return _fail(
                "Slack login not detected within 10 min. Finish it in the shared "
                "browser, then re-run: browser.py login slack"
            )
        print("✓ Logged into Slack — session saved in the shared profile.")
        _record_login_event("slack", "assisted")
        return 0


def cmd_slack_logged_in(port: int) -> int:
    """Exit 0 if app.slack.com is logged in, else 2 — the result record says
    ``logged_out`` (a sign-in page) or ``indeterminate``."""
    return _tristate_report(
        "Slack (app.slack.com)", _logged_in_page_state(port, _slack_state)
    )


def _slack_session_in_page(page) -> tuple[str, dict | None]:
    """`cmd_slack_session`'s check + read, in its own fresh tab."""
    if not _slack_logged_in(page):
        return "logged-out", None
    creds = _slack_session_from_page(page.context, page)
    return ("ok", creds) if creds else ("no-creds", None)


def cmd_slack_session(port: int) -> int:
    """Print the live Slack session creds as JSON `{token, cookie, team_domain}`
    for a consumer (slack_api.py) to make admin API calls. These are BEARER
    credentials — emitted to stdout only (like `token` for CSCS), never cached to
    disk (xoxc rotates) or logged. Exits 2 (with a hint) when not logged in.
    Read in a fresh background tab of its own, closed again (tp#845), under
    its own LoginDeadline."""
    with _login_deadline(port, "slack-session", "slack", LOGGED_IN_TIMEOUT_S):
        res = _background_page_run(
            port, "about:blank", _broker_probe_viewport, _slack_session_in_page
        )
    if res is None:
        return _fail("could not read Slack in a fresh background tab — retry.")
    state, creds = res
    if state == "logged-out":
        print("Not logged into Slack. Run: browser.py login slack", file=sys.stderr)
        return 2
    if creds is None:
        return _fail("Logged in, but no xoxc token / d cookie found in the Slack tab.")
    print(json.dumps(creds))
    return 0


# ---------------------------------------------------------------------------
# EPFL Microsoft 365 / Teams (teams.cloud.microsoft) — tp#2144. EPFL's SSO is
# Entra ID (login.microsoftonline.com); with "Stay signed in" it holds a
# persistent SSO cookie (ESTSAUTHPERSISTENT) that silently signs Teams in, so a
# check that loads Teams keeps the session rolling. A cold session is
# ASSISTED (Albert's EPFL password + MFA; nothing here types a password). No
# token is extracted: the account proof reads only the MSAL cache's KEY names.
# ---------------------------------------------------------------------------
M365_TEAMS_URL = "https://teams.cloud.microsoft/"
M365_TEAMS_HOST = "teams.cloud.microsoft"
M365_LOGIN_HOST = "login.microsoftonline.com"
# The account avatar in Teams' title bar (L2-verified 2026-11-16 in the
# logged-in shared Chromium); the sign-in pages never render it.
M365_SENTINEL = '[data-tid="me-control-avatar-trigger"]'
# Teams boots slowly, and the SSO round trip through Entra comes first.
M365_BOOT_WAIT_S = 45.0
# A settled Entra sign-in page: the e-mail / password field or the account
# picker ("Pick an account"). Booleans only leave the page.
M365_SIGNIN_JS = r"""() => {
  const vis = (e) => !!e && e.getClientRects().length > 0 &&
    getComputedStyle(e).visibility !== "hidden";
  const sel = 'input[type="password"],input[type="email"],input[name="loginfmt"],' +
    '#tilesHolder,[data-test-id="accountList"],div.table[role="button"]';
  try { return [...document.querySelectorAll(sel)].some(vis); }
  catch (err) { return false; }
}"""
# The account proof: an MSAL cache key `msal.2|<oid>.<tid>|<env>|…` whose
# second segment is the expected `<user id>.<tenant id>`. Key names only —
# never a value or a token; only the enum leaves the page.
M365_IDENTITY_JS = r"""(want) => {
  try {
    if (location.hostname === "login.microsoftonline.com") return "logged_out";
    const mine = (String(want.user) + "." + String(want.tenant)).toLowerCase();
    let seen = false;
    for (let i = 0; i < localStorage.length; i++) {
      const parts = String(localStorage.key(i) || "").split("|");
      if (parts.length < 3 || !/^msal\./.test(parts[0])) continue;
      if (!/^[0-9a-f-]+\.[0-9a-f-]+$/i.test(parts[1])) continue;
      if (parts[1].toLowerCase() === mine) return "match";
      seen = true;
    }
    return seen ? "mismatch" : "indeterminate";
  } catch (err) { return "indeterminate"; }
}"""


def _m365_host(page) -> str:
    """The host of `page`'s URL ('' when unreadable)."""
    try:
        return (urllib.parse.urlsplit(str(page.url)).hostname or "").lower()
    except Exception:  # pylint: disable=broad-exception-caught
        return ""


def _m365_on_signin(page) -> bool:
    """True on a settled Entra sign-in page (form, password or account picker)."""
    if _m365_host(page) != M365_LOGIN_HOST:
        return False
    try:
        return page.evaluate(M365_SIGNIN_JS) is True
    except Exception:  # pylint: disable=broad-exception-caught
        return False


def _m365_await(page) -> str:
    """Poll the (already loaded) page up to ``M365_BOOT_WAIT_S``: valid (the
    sentinel on Teams), invalid (a settled Entra sign-in page), else
    indeterminate."""
    shown = _broker_await_sentinel(
        page,
        M365_SENTINEL,
        M365_BOOT_WAIT_S,
        where=lambda p: _m365_host(p) == M365_TEAMS_HOST,
        give_up=_m365_on_signin,
    )
    if shown:
        return "valid"
    return "invalid" if _m365_on_signin(page) else "indeterminate"


def _m365_state(page) -> str:
    """valid / invalid / indeterminate for EPFL Teams: loads Teams (the SSO
    round trip keeps the Entra session rolling) and waits for the avatar.
    invalid ONLY on a settled sign-in page; a navigation error or a Teams
    that did not boot in time cannot tell."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(M365_TEAMS_URL, wait_until="domcontentloaded")
    except PlaywrightError:
        return "indeterminate"
    return _m365_await(page)


def _m365_logged_in(page) -> bool:
    """True when `_m365_state` says valid."""
    return _m365_state(page) == "valid"


def _m365_wait_for_login(page, timeout_s: int = 600) -> bool:
    """PASSIVE poll: watch the login tab WITHOUT navigating it (a reload would
    wipe what Albert types). True once the Teams avatar shows on Teams."""
    start = time.monotonic()
    last_beat = 0.0
    while time.monotonic() - start < timeout_s:
        if _m365_host(page) == M365_TEAMS_HOST and _sentinel_shown(page, M365_SENTINEL):
            return True
        elapsed = time.monotonic() - start
        if elapsed - last_beat >= 30:
            print(
                f"  …waiting for you to finish the Microsoft sign-in in the shared "
                f"browser window ({int(elapsed)}s elapsed, timeout {timeout_s}s)…",
                file=sys.stderr,
            )
            last_beat = elapsed
        try:
            page.wait_for_timeout(3000)
        except Exception:  # pylint: disable=broad-exception-caught
            time.sleep(3)
    return False


def cmd_m365_login(port: int) -> int:
    """Ensure EPFL Microsoft 365 (Teams) is logged in. Idempotent: a warm
    session (or a silent Entra SSO) returns 0. A cold session is ASSISTED —
    Albert's EPFL password + MFA, never typed by this tool — and runs only
    inside a guided login (exit 4 elsewhere). In a fresh background tab this
    process owns, closed again (tp#845)."""
    try:
        with _owned_background_page(port) as page:
            return _m365_login_owned(port, page)
    except OwnedTabError as exc:
        return _fail(f"login m365: {exc}")


def _m365_login_owned(port: int, page) -> int:
    """`cmd_m365_login` in its owned tab."""
    # Warm probe + guided-login gate FIRST, outside the lease (read-only).
    if _m365_logged_in(page):
        print("✓ Already logged into EPFL Microsoft 365 (Teams).")
        return 0
    # A cold session needs Albert — only inside a guided login (exit 4).
    if not _guided_login_allowed(port, "m365", M365_LOGIN_HOST):
        return NEEDS_ALBERT_RC
    with _interaction_lease("login m365"):
        from playwright.sync_api import Error as PlaywrightError

        try:
            if _m365_host(page) not in (M365_TEAMS_HOST, M365_LOGIN_HOST):
                page.goto(M365_TEAMS_URL, wait_until="domcontentloaded")
            _bring_to_front(page, "login m365", port)
        except PlaywrightError:
            pass
        print(
            "\n🔐 EPFL Microsoft 365 (Teams) needs a login.\n"
            "   In the shared Chrome window (now in front):\n"
            "     1. Sign in with your EPFL account.\n"
            '     2. Tick "Stay signed in" (keeps the SSO alive for months).\n'
            "     3. Approve the MFA request on your phone.\n"
            "     4. Land in Teams — success is auto-detected (your avatar).\n"
            "   Take your time — the page is NOT reloaded while you type.\n",
            file=sys.stderr,
        )
        if not _m365_wait_for_login(page, timeout_s=600):
            return _fail(
                "Microsoft 365 login not detected within 10 min. Finish it in the "
                "shared browser, then re-run: browser.py login m365"
            )
        print("✓ Logged into EPFL Microsoft 365 (Teams).")
        _record_login_event("m365", "assisted")
        return 0


def cmd_m365_logged_in(port: int) -> int:
    """Exit 0 if EPFL Teams is logged in (the avatar shows), else 2 — the
    result record says ``logged_out`` (a settled Entra sign-in page) or
    ``indeterminate``."""
    return _tristate_report(
        "EPFL Microsoft 365 (teams.cloud.microsoft)",
        _logged_in_page_state(port, _m365_state),
    )


def _biopolwifi_logged_in(page) -> bool:
    """True on the settled, logged-in Cloudpath portal (the properties surface).

    Sentinel is a DOM/text signal, NOT "the URL isn't the login form": the
    logged-in portal renders the property name 'SDSC - Biopole' and a 'Properties'
    breadcrumb, while the login form page (input[placeholder="Email Address"]) has
    neither. Returns False on any Playwright error (page mid-navigation) so the
    caller treats it as 'not confirmed yet'."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        return bool(
            page.evaluate(
                "() => { const t = document.body ? document.body.innerText : '';"
                " return /SDSC - Biopole/.test(t) || /\\bProperties\\b/.test(t); }"
            )
        )
    except PlaywrightError:
        return False


def cmd_biopolwifi_login(port: int) -> int:
    """Ensure the Cloudpath MDU portal (cloudpath.edificom.cloud) is logged in.

    The portal login is a plain email+password Vue form, so we fill it from the
    env vars BIOPOLWIFI_EMAIL / BIOPOLWIFI_PASSWORD (injected by
    `env-profile-run.py biopol-wifi -- …`; never the macOS keychain) and
    submit — no SSO for this site. Idempotent: a warm
    session (the 'SDSC - Biopole' / 'Properties' sentinel already present) just
    returns 0. No token is extracted; this only keeps the GUI logged in. Held
    under the INTERACTION lease — no other tool clicks in the meantime. In a
    fresh background tab this process owns, navigated only under that lease and
    closed again (tp#845)."""
    try:
        with _owned_background_page(port) as page:
            return _biopolwifi_login_owned(page)
    except OwnedTabError as exc:
        return _fail(f"login biopolwifi: {exc}")


def _biopolwifi_login_owned(page) -> int:
    """`cmd_biopolwifi_login` in its owned tab."""
    with _interaction_lease("login biopolwifi"):
        from playwright.sync_api import Error as PlaywrightError

        try:
            page.goto(BIOPOLWIFI_PORTAL_URL, wait_until="domcontentloaded")
            page.wait_for_timeout(2000)  # let the Vue SPA render
        except PlaywrightError:
            pass
        # The Vue login form can render a beat after domcontentloaded — WAIT for
        # the email field before deciding which state we're in (query_selector
        # right away races the render and returns None). Skip the wait entirely
        # when the logged-in sentinel is already present (warm session).
        email_sel = 'input[placeholder="Email Address"]'
        pass_sel = 'input[placeholder="Password"]'
        form_ready = False
        if not _biopolwifi_logged_in(page):
            try:
                page.wait_for_selector(email_sel, timeout=15000, state="visible")
                form_ready = True
            except PlaywrightError:
                form_ready = False
        if not form_ready:
            # No login form — either already logged in (sentinel) or a stray page.
            if _biopolwifi_logged_in(page):
                print("✓ Already logged into the Cloudpath MDU portal (edificom).")
                return 0
            return _fail(
                "Cloudpath portal showed neither the login form nor the logged-in "
                f"sentinel — unexpected page ({_tab_hint(page.url)})."
            )
        creds = _biopolwifi_env_creds()
        if creds is None:
            return 1
        email, password = creds
        try:
            page.fill(email_sel, email)
            page.fill(pass_sel, password)
            page.click('button:has-text("Login")')
        except PlaywrightError as exc:
            return _fail(f"Could not submit the Cloudpath login form: {exc}")
        # Poll up to ~20s for the logged-in sentinel.
        for _ in range(40):
            if _biopolwifi_logged_in(page):
                print(
                    "✓ Logged into the Cloudpath MDU portal (edificom) — the "
                    "credential works. This session ends with this tab: "
                    f"{BIOPOLWIFI_PER_TAB_NOTE}."
                )
                _record_login_event("biopolwifi", "env")
                return 0
            page.wait_for_timeout(500)
        return _fail(
            "Cloudpath login did not reach the properties page — wrong "
            f"email/password, or an unexpected page ({_tab_hint(page.url)})."
        )


# The portal page state the check settles on: "in" (sentinel), "form" (the
# login form), anything else = an unexpected page. Evaluated as ONE expression
# so a page mid-render cannot yield "form" and "in" from two different DOMs.
BIOPOLWIFI_STATE_JS = (
    "() => { const t = document.body ? document.body.innerText : '';"
    " if (/SDSC - Biopole/.test(t) || /\\bProperties\\b/.test(t)) return 'in';"
    " return document.querySelector('input[placeholder=\"Email Address\"]')"
    " ? 'form' : 'other'; }"
)
# Why a fresh tab can never be logged in (tp#1059):
# the Cloudpath SPA keeps its login token in the tab's sessionStorage (vuex
# `authentication`), sets no session cookie (its REST API answers 401 to the
# browser's cookies right after a login) and the token lives ~5 min. So the
# session ends with the tab `login biopolwifi` closes again (tp#845).
BIOPOLWIFI_PER_TAB_NOTE = (
    "the Cloudpath portal keeps its login only in the tab that signed in "
    "(sessionStorage token, ~5 min, no session cookie), so no session outlives "
    "`login biopolwifi` — that login is the credential check; for portal work "
    "use sdsc/biopol-wifi/biopol-wifi.py"
)


def _biopolwifi_state(page) -> str:
    """'in' / 'form' / 'other' for the page now (`BIOPOLWIFI_STATE_JS`)."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        return str(page.evaluate(BIOPOLWIFI_STATE_JS))
    except PlaywrightError:
        return "other"


def _biopolwifi_check_state(page) -> str:
    """`logged-in biopolwifi`'s ACTIVE check: load the portal, then poll (up to
    ~15 s) until the SPA settles on the sentinel or the login form."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(BIOPOLWIFI_PORTAL_URL, wait_until="domcontentloaded")
    except PlaywrightError:
        pass
    state = "other"
    for _ in range(30):
        state = _biopolwifi_state(page)
        if state != "other":
            break
        page.wait_for_timeout(500)
    return state


def cmd_biopolwifi_logged_in(port: int) -> int:
    """Exit 0 if the Cloudpath MDU portal is logged in, 2 if not (no login).

    ACTIVE check in a fresh background tab of its own (`_logged_in_page_check`,
    tp#845): navigate to the portal, settle, and confirm the 'SDSC - Biopole' /
    'Properties' sentinel on the properties surface (never merely 'the URL
    isn't the login form'). The portal's session is per tab
    (`BIOPOLWIFI_PER_TAB_NOTE`), so after a `login` this answers 2 — truthfully:
    no tab of the browser holds a session — and says why."""
    seen: list[str] = []

    def check(page) -> bool:
        seen.append(_biopolwifi_check_state(page))
        return seen[-1] == "in"

    if _logged_in_page_check(port, check):
        print("✓ Logged into the Cloudpath MDU portal (edificom).")
        return 0
    if seen and seen[-1] == "form":
        print(
            "Not logged into the Cloudpath MDU portal (edificom): a fresh tab "
            f"shows its login form — {BIOPOLWIFI_PER_TAB_NOTE}.",
            file=sys.stderr,
        )
    else:
        print(
            "Not logged into the Cloudpath MDU portal (edificom): neither the "
            "logged-in sentinel nor the login form appeared.",
            file=sys.stderr,
        )
    return 2


def _biopolwifi_env_hint() -> str:
    """The re-run line that injects the Cloudpath portal credentials."""
    return f"env-profile-run.py {BIOPOLWIFI_ENV_PROFILE} -- browser.py login biopolwifi"


def _biopolwifi_env_creds() -> tuple[str, str] | None:
    """(email, password) from the env, or None after printing what is missing."""
    email = os.environ.get(BIOPOLWIFI_ENV_EMAIL, "")
    password = os.environ.get(BIOPOLWIFI_ENV_PASSWORD, "")
    if email and password:
        return email, password
    missing = [
        name
        for name, value in (
            (BIOPOLWIFI_ENV_EMAIL, email),
            (BIOPOLWIFI_ENV_PASSWORD, password),
        )
        if not value
    ]
    _fail(
        f"No Cloudpath portal credentials: {' and '.join(missing)} not set. "
        f"Re-run with the vault credentials injected: {_biopolwifi_env_hint()}"
    )
    return None


def cmd_biopolwifi_creds_retired() -> int:
    """`store-creds` / `forget-creds biopolwifi`: no keychain copy is kept any more."""
    return _fail(
        "biopolwifi keeps no credentials in the macOS keychain: they come from "
        f"{BIOPOLWIFI_ENV_EMAIL} / {BIOPOLWIFI_ENV_PASSWORD}, injected by "
        f"{_biopolwifi_env_hint()}"
    )


# ---------------------------------------------------------------------------
# Switch Cloud Portal (cloud.switch.ch) — edu-ID SSO click, assisted fallback, no token
# ---------------------------------------------------------------------------
# SDSC's tenant of the SWITCH Cloud Portal authenticates through SWITCH edu-ID
# (OpenID Connect). Its /auth/login page carries exactly ONE control: a button
# that POSTs to /auth/openid_connect_eduid_ch. While the browser's edu-ID IdP
# session is alive, that click IS the whole login (no password, no 2-step code);
# otherwise it lands on login.eduid.ch and a human finishes it once (ASSISTED).
# No token is extracted — the consumer (switch-cloud's `-P` saga) drives the
# portal itself and only needs the session to exist.
#
# The portal's session cookie is a BROWSER-SESSION cookie, so every restart of
# the shared Chromium logs it out again; `logged-in switch` is therefore polled
# (every 30 min by the infra/status check `switch-portal-login`) and must stay
# strictly read-only: no interaction lease, no focus, no navigating a tab the
# user owns.
SWITCH_ORIGIN = "https://cloud.switch.ch"
SWITCH_LOGIN_PATH = "/auth/login"
SWITCH_SIGN_IN_FORM_ACTION = "/auth/openid_connect_eduid_ch"
SWITCH_SIGN_IN_FORM_SELECTOR = f'form[action="{SWITCH_SIGN_IN_FORM_ACTION}"]'
SWITCH_SIGN_IN_BUTTON_SELECTOR = SWITCH_SIGN_IN_FORM_SELECTOR + " button[type=submit]"
# The edu-ID identity provider the SSO button leads to. While its session lives
# the authorize request there only redirects back; otherwise it renders its
# login form (email / password step), which only a human can finish. Its email
# step renders ``input#username[name=j_username][type=email]`` about 2 s after
# the click, at /idp/profile/oidc/authorize.
SWITCH_IDP_HOST = "login.eduid.ch"
SWITCH_IDP_LOGIN_INPUT_SELECTOR = (
    "input[type=password], input[type=email], input[name=j_username], input#username"
)
# A broker-free background click that SETTLES this long on the edu-ID login
# form has no live IdP session behind it: give up instead of waiting out the
# full timeout, so the broker path that follows does not double the cost.
SWITCH_IDP_FORM_SETTLE_S = 1.5


@dataclass(frozen=True)
class EduidPortal:
    """One SWITCH web portal behind the same edu-ID sign-in page (tp#1957).

    The Switch Cloud Portal and the SWITCHengines AdminUI are the same Rails
    app family: ``/auth/login`` carries the single SWITCH edu-ID button that
    POSTs to ``/auth/openid_connect_eduid_ch``. Every ``_switch_*`` helper
    below takes one of these, so a second portal reuses the whole flow (probe,
    background SSO click, broker edu-ID session, guided gate) instead of a copy.
    `sentinel` is an optional POSITIVE logged-in proof (CSS) on top of "no
    sign-in form"; None keeps the form-absence proof alone. `proof_origins`
    are further origins whose pages may carry that proof (where the OIDC
    callback lands, sharing the portal's session cookie).
    """

    site: str
    label: str
    origin: str
    sentinel: str | None = None
    proof_origins: tuple[str, ...] = ()

    @property
    def host(self) -> str:
        """The portal's host name, for messages."""
        return urllib.parse.urlsplit(self.origin).hostname or self.origin


SWITCH_PORTAL = EduidPortal("switch", "Switch Cloud Portal", SWITCH_ORIGIN)
# SWITCHengines AdminUI (tp#1957). An anonymous request for any page answers
# 302 to /auth/login (verified 2026-11-09 with curl), whose card holds the same
# edu-ID form as cloud.switch.ch. Positive sentinel (verified 2026-11-09 in the
# shared Chromium): the signed-in navbar's user dropdown holds a "Log out" item
# ``a.dropdown-item[href$="/auth/logout"]``; the anonymous navbar renders an
# empty ``.dropdown``. The OIDC callback lands on the parent AdminUI
# (https://admin.switch.ch/, same navbar), and the session cookie is scoped to
# ``.admin.switch.ch``, so that page proves the engines session too.
SWITCH_ENGINES_ORIGIN = "https://engines.admin.switch.ch"
SWITCH_ADMIN_ORIGIN = "https://admin.switch.ch"
SWITCH_ENGINES_SENTINEL = 'a.dropdown-item[href$="/auth/logout"]'
SWITCH_ENGINES_PORTAL = EduidPortal(
    "switch-engines",
    "SWITCHengines AdminUI",
    SWITCH_ENGINES_ORIGIN,
    SWITCH_ENGINES_SENTINEL,
    (SWITCH_ADMIN_ORIGIN,),
)


def _switch_verdict(
    url: str,
    has_sign_in_form: bool,
    portal: EduidPortal = SWITCH_PORTAL,
    has_sentinel: bool = True,
) -> str:
    """Classify a portal page as ``login`` / ``logged-in`` / ``unknown`` (pure).

    The FORM is the primary evidence, the URL only secondary: an anonymous
    ``GET /`` answers 200 **at** ``/`` and renders the edu-ID sign-in page right
    there (verified 2026-09-14 with curl), so "the tab is on cloud.switch.ch" is
    never evidence of a session — the absence of that form is. A portal with a
    positive `sentinel` also needs `has_sentinel` for ``logged-in``; without it
    the page is ``unknown``.

    Everything that is not positively one of the two — an off-origin IdP page
    (login.eduid.ch), ``about:blank``, a ``chrome-error://`` page, an empty URL,
    an OIDC callback still under ``/auth/`` — is ``unknown``. This fails CLOSED:
    callers treat ``unknown`` exactly as "not logged in".
    """
    if has_sign_in_form or SWITCH_LOGIN_PATH in url:
        return "login"
    for origin in (portal.origin, *portal.proof_origins):
        if url == origin or url.startswith(origin + "/"):
            if not url[len(origin) :].startswith("/auth/"):
                if portal.sentinel is None or has_sentinel:
                    return "logged-in"
    return "unknown"


def _switch_has_sign_in_form(page) -> bool | None:
    """True/False whether the edu-ID sign-in form is in the DOM; None if unknown.

    None (the page navigated away mid-query, the target died, CDP hiccuped) is
    deliberately NOT False: "we could not read the DOM" must never be promoted
    into "there is no login form", i.e. into evidence of a session.
    """
    try:
        return page.query_selector(SWITCH_SIGN_IN_FORM_SELECTOR) is not None
    except Exception:  # pylint: disable=broad-exception-caught
        return None


def _switch_has_sentinel(page, portal: EduidPortal) -> bool | None:
    """True/False whether the portal's positive sentinel is in the DOM (True
    for a portal without one); None when the DOM could not be read."""
    if portal.sentinel is None:
        return True
    try:
        return page.query_selector(portal.sentinel) is not None
    except Exception:  # pylint: disable=broad-exception-caught
        return None


def _switch_page_verdict(page, portal: EduidPortal = SWITCH_PORTAL) -> str:
    """`_switch_verdict` for a live page, with the fail-closed rule applied: a
    DOM we could not read never yields ``logged-in``."""
    try:
        url = page.url
    except Exception:  # pylint: disable=broad-exception-caught
        return "unknown"
    has_form = _switch_has_sign_in_form(page)
    has_sentinel = _switch_has_sentinel(page, portal)
    verdict = _switch_verdict(url, bool(has_form), portal, bool(has_sentinel))
    if (has_form is None or has_sentinel is None) and verdict == "logged-in":
        return "unknown"
    return verdict


def _switch_on_idp_login_form(page) -> bool:
    """True when the tab shows the edu-ID IdP's own login form (email or
    password step) — the click found no live IdP session. False on any other
    page, and when the page cannot be read (the caller then keeps waiting)."""
    try:
        host = urllib.parse.urlsplit(page.url).hostname or ""
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    if host != SWITCH_IDP_HOST:
        return False
    try:
        return page.query_selector(SWITCH_IDP_LOGIN_INPUT_SELECTOR) is not None
    except Exception:  # pylint: disable=broad-exception-caught
        return False


def _page_by_target(browser, tid: str):
    """The Playwright page whose CDP target id is `tid`, or None.

    `doctor` finds its probe tab by URL; that is NOT acceptable here — a stale,
    logged-out portal tab the user left open would answer for our probe and be
    read as the session's state. The target id is the only identity a real tab
    cannot accidentally impersonate.
    """
    from playwright.sync_api import Error as PlaywrightError

    for ctx in browser.contexts:
        for pg in ctx.pages:
            session = None
            try:
                session = ctx.new_cdp_session(pg)
                info = session.send("Target.getTargetInfo")
                if str(info.get("targetInfo", {}).get("targetId") or "") == tid:
                    return pg
            except PlaywrightError:
                continue
            finally:
                if session is not None:
                    with contextlib.suppress(PlaywrightError):
                        session.detach()
    return None


# The pre-tp#845 name (kept for callers outside this file).
_switch_page_by_target = _page_by_target


def _switch_probe(port: int, portal: EduidPortal = SWITCH_PORTAL) -> tuple[str, str]:
    """READ-ONLY portal probe; returns (verdict, observed url). Never focuses.

    Takes NO interaction lease and touches no tab of the user's: the probe runs
    in a fresh owned BACKGROUND tab (`_background_page_run`, tp#864) — ledgered,
    created and closed by target id over raw CDP, under the step deadline —
    navigated to the portal root and read once a Turbo redirect could land.

    Anything that goes wrong is ``unknown``, never ``logged-in``.
    """
    seen = {"url": ""}

    def probe(page) -> tuple[str, str]:
        page.wait_for_timeout(500)  # let a Turbo redirect land
        seen["url"] = page.url
        return (_switch_page_verdict(page, portal), seen["url"])

    got = _background_page_run(port, portal.origin + "/", _broker_probe_viewport, probe)
    return got if got is not None else ("unknown", seen["url"])


def _switch_wait_for_login(  # pylint: disable=too-many-arguments
    page,
    timeout_s: float,
    poll_s: float = 0.5,
    heartbeat: bool = False,
    idp_give_up_s: float | None = None,
    *,
    portal: EduidPortal = SWITCH_PORTAL,
) -> bool:
    """PASSIVE poll of the login tab: True as soon as it settles logged in.

    Never navigates the tab — a `goto` mid-flight would abort the edu-ID
    redirect chain the human is completing. `heartbeat` prints a progress line
    to stderr every 30 s (the long assisted wait), exactly like
    `_chatgpt_wait_for_login`. With `idp_give_up_s`, the wait ends False as
    soon as the tab has shown the edu-ID login form for that long
    (`_switch_on_idp_login_form`) — nobody is there to fill it in. A redirect
    that only passes through login.eduid.ch renders no form and is waited out.
    """
    start = time.monotonic()
    last_beat = 0.0
    idp_since: float | None = None
    while time.monotonic() - start < timeout_s:
        if _switch_page_verdict(page, portal) == "logged-in":
            return True
        if idp_give_up_s is not None:
            if not _switch_on_idp_login_form(page):
                idp_since = None
            elif idp_since is None:
                idp_since = time.monotonic()
            elif time.monotonic() - idp_since >= idp_give_up_s:
                return False
        elapsed = time.monotonic() - start
        if heartbeat and elapsed - last_beat >= 30:
            print(
                f"  …waiting for you to finish the SWITCH edu-ID login in the "
                f"shared browser window ({int(elapsed)}s elapsed)…",
                file=sys.stderr,
            )
            last_beat = elapsed
        try:
            page.wait_for_timeout(poll_s * 1000)
        except Exception:  # pylint: disable=broad-exception-caught
            time.sleep(poll_s)
    return False


def cmd_switch_logged_in(port: int, portal: EduidPortal = SWITCH_PORTAL) -> int:
    """Exit 0 if the Switch Cloud Portal (or `portal`) is logged in, 2 if not —
    and 2 when it cannot be told (fail CLOSED; a monitoring check treats 2 as
    red).

    READ-ONLY by contract: no interaction lease, no `bring_to_front`, no
    `new_page` — it opens one background tab and closes it again.
    """
    verdict, url = _switch_probe(port, portal)
    if verdict == "logged-in":
        print(f"✓ Logged into {portal.label} ({portal.host}).")
        return 0
    if verdict == "login":
        print(f"Not logged into {portal.label} ({portal.host}).", file=sys.stderr)
        return 2
    print(
        f"Cannot tell whether {portal.label} is logged in — the probe "
        f"landed on {_tab_hint(url)!r}.",
        file=sys.stderr,
    )
    return 2


def cmd_switch_engines_logged_in(port: int) -> int:
    """`cmd_switch_logged_in` for the SWITCHengines AdminUI (tp#1957)."""
    return cmd_switch_logged_in(port, SWITCH_ENGINES_PORTAL)


def _switch_eduid_broker_listed() -> bool:
    """True when the login broker lists a usable (not refused) ``eduid`` item.

    Read-only (the broker's ``sites`` list); an unreachable broker is False —
    the caller then takes the window-based flow as before.
    """
    try:
        entry = _broker_site("eduid")
    except BrokerUnavailable:
        return False
    return entry is not None and not entry.get("refused")


def _switch_sso_click_background(
    port: int, *, idp_give_up: bool = False, portal: EduidPortal = SWITCH_PORTAL
) -> str:
    """The edu-ID SSO click in a BACKGROUND tab; its outcome.

    ``logged-in`` (proof: `_switch_page_verdict` on that same tab, polled by
    `_switch_wait_for_login`), ``eduid-login`` (the tab ended on the edu-ID
    login form — no live IdP session) or ``not-logged-in`` (anything else,
    the background tab failing included). Needs no visible window: while the
    IdP session lives in the profile the click completes without typing.
    `idp_give_up` stops the wait once the edu-ID login form has settled
    (SWITCH_IDP_FORM_SETTLE_S) instead of after the full 20 s. Held under the
    interaction lease like the window flow, so no other tool clicks meanwhile.
    """
    from playwright.sync_api import Error as PlaywrightError

    def click(page) -> str:
        # No form = already logged in or mid-flow: the verdict decides.
        with contextlib.suppress(PlaywrightError):
            page.click(SWITCH_SIGN_IN_BUTTON_SELECTOR, timeout=10_000)
        if _switch_wait_for_login(
            page,
            timeout_s=20,
            idp_give_up_s=SWITCH_IDP_FORM_SETTLE_S if idp_give_up else None,
            portal=portal,
        ):
            return "logged-in"
        return "eduid-login" if _switch_on_idp_login_form(page) else "not-logged-in"

    with _interaction_lease(f"login {portal.site}"):
        got = _with_background_page(port, portal.origin + SWITCH_LOGIN_PATH, click)
    return got if isinstance(got, str) else "not-logged-in"


def _switch_login_via_sso_click(port: int, portal: EduidPortal = SWITCH_PORTAL) -> bool:
    """The SSO click alone, on the profile's OWN edu-ID session (no broker).

    Returns True when the portal ends logged in (event ``sso-background``
    recorded); False — after a ⚠️ line saying why — otherwise. Gives up early
    when the click lands on the edu-ID login form, so a dead IdP session costs
    seconds, not the full wait, before the broker path runs.
    """
    _deadline_step(f"{portal.site}:sso-click")
    print("▶ SSO click on the browser's own edu-ID session (background).")
    outcome = _switch_sso_click_background(port, idp_give_up=True, portal=portal)
    if outcome == "logged-in":
        print(f"✅ Logged into {portal.label} (live edu-ID session + SSO click).")
        _record_login_event(portal.site, "sso-background")
        return True
    why = (
        "landed on the edu-ID login form (no live edu-ID session)"
        if outcome == "eduid-login"
        else "did not log in"
    )
    print(f"⚠️ SSO click without the broker {why}.", file=sys.stderr)
    return False


def _switch_login_via_eduid_broker(
    port: int, portal: EduidPortal = SWITCH_PORTAL
) -> bool:
    """Chain the broker's ``eduid`` login into the portal's SSO click.

    Returns True when the portal ends logged in (event ``broker-sso`` recorded);
    False — after a ⚠️ line saying why — when the broker has no ``eduid``, its
    login fails, or the click does not complete; the caller then falls back to
    the window-based flow.
    """
    if not _switch_eduid_broker_listed():
        return False
    _deadline_step(f"{portal.site}:broker")
    print("▶ edu-ID session from the login broker, then the SSO click (background).")
    rc = _broker_login(port, "eduid")
    if rc != 0:
        print(
            f"⚠️ broker login eduid failed (exit {rc}) — falling back to the "
            "window flow.",
            file=sys.stderr,
        )
        return False
    _deadline_step(f"{portal.site}:broker-sso-click")
    if _switch_sso_click_background(port, portal=portal) == "logged-in":
        print(f"✅ Logged into {portal.label} (broker edu-ID session + SSO click).")
        _record_login_event(portal.site, "broker-sso")
        return True
    print(
        "⚠️ SSO click with the broker's edu-ID session did not log in — falling "
        "back to the window flow.",
        file=sys.stderr,
    )
    return False


def _switch_warm_or_via_broker(port: int, portal: EduidPortal = SWITCH_PORTAL) -> bool:
    """True when the portal is already logged in, or gets logged in without a
    window — the ways `cmd_switch_login` tries before the guided gate, in order:
    the warm probe, the SSO click on the profile's own edu-ID session
    (`_switch_login_via_sso_click`), then the broker's edu-ID session plus the
    click (`_switch_login_via_eduid_broker`)."""
    _deadline_step(f"{portal.site}:probe")
    if _switch_probe(port, portal)[0] == "logged-in":
        print(f"✓ Already logged into {portal.label} ({portal.host}).")
        return True
    if _switch_login_via_sso_click(port, portal):
        return True
    return _switch_login_via_eduid_broker(port, portal)


def _switch_broker_wait_hint() -> str:
    """``or wait: …`` when this run's broker ``eduid`` login was refused as
    rate limited (its detail names the cooldown), else ''."""
    detail = _broker_rate_limit_detail("eduid")
    if detail is None:
        return ""
    return f"or wait: the broker rate-limits eduid — {detail or 'no detail given'}"


def cmd_switch_login(port: int, portal: EduidPortal = SWITCH_PORTAL) -> int:
    """Ensure the Switch Cloud Portal (or `portal`) is logged in. Idempotent (a
    warm session just returns 0).

    A cold session is one click: the /auth/login page's single edu-ID button
    completes the login with NO password while the browser's edu-ID IdP session
    is alive. That click runs FIRST, alone, in a BACKGROUND tab (mode
    ``sso-background``, `_switch_login_via_sso_click`); it gives up as soon as
    it lands on the edu-ID login form. Then, when the login broker lists
    ``eduid``, that IdP session is obtained from the broker and the click runs
    again in a background tab (mode ``broker-sso``,
    `_switch_login_via_eduid_broker`). Neither needs a window, so both work
    headless. Only then the guided gate: inside a guided login the click runs
    in the shared window (mode ``sso``), and when it lands on login.eduid.ch the
    run becomes ASSISTED — you finish the edu-ID login once there; outside one
    it exits NEEDS_ALBERT_RC, naming the broker's cooldown when that was why
    the broker path failed. The interactive part is held under the
    INTERACTION lease, so no other tool clicks in the meantime. The window flow
    runs in a fresh tab this process owns (brought to the front only under the
    headed lease), closed again afterwards (tp#845).
    """
    # The window-free ways first; the guided gate only after all of them failed.
    if _switch_warm_or_via_broker(port, portal):
        return 0
    _deadline_step(f"{portal.site}:guided-gate")
    if not _guided_login_allowed(
        port, portal.site, portal.label, _switch_broker_wait_hint()
    ):
        return NEEDS_ALBERT_RC
    try:
        with _owned_background_page(port) as page:
            with _interaction_lease(f"login {portal.site}"):
                return _switch_login_owned(port, page, portal)
    except OwnedTabError as exc:
        return _fail(f"login {portal.site}: {exc}")


def cmd_switch_engines_login(port: int) -> int:
    """`cmd_switch_login` for the SWITCHengines AdminUI (tp#1957)."""
    return cmd_switch_login(port, SWITCH_ENGINES_PORTAL)


def _switch_login_owned(port: int, page, portal: EduidPortal = SWITCH_PORTAL) -> int:
    """`cmd_switch_login`'s window flow in its owned tab, under the lease."""
    from playwright.sync_api import Error as PlaywrightError

    login_url = portal.origin + SWITCH_LOGIN_PATH
    try:
        page.goto(login_url, wait_until="domcontentloaded")
    except PlaywrightError as exc:
        return _fail(f"could not open {login_url} in the shared browser: {exc}")
    with contextlib.suppress(PlaywrightError):
        _bring_to_front(page, f"login {portal.site}", port)
    # A failed click is not fatal: it just means no sign-in form was
    # there (already mid-flow, or already logged in) — fall through to
    # the wait, which decides on evidence.
    with contextlib.suppress(PlaywrightError):
        page.click(SWITCH_SIGN_IN_BUTTON_SELECTOR, timeout=10_000)
    if _switch_wait_for_login(page, timeout_s=15, portal=portal):
        print(f"✓ Logged into {portal.label} (SSO, no password needed).")
        _record_login_event(portal.site, "sso")
        return 0
    print(
        f"\n🔐 {portal.label} ({portal.host}) needs a login.\n"
        "   In the shared Chrome window (now in front):\n"
        "     1. Sign in with your SWITCH edu-ID on the page that opened (email,\n"
        "        password, and the 2-step code unless this browser is remembered).\n"
        f"     2. Land back on {portal.host} — success is auto-detected.\n",
        file=sys.stderr,
    )
    if not _switch_wait_for_login(
        page, timeout_s=300, poll_s=2.0, heartbeat=True, portal=portal
    ):
        return _fail(
            f"{portal.label} login not detected within 5 min. Finish the "
            "edu-ID login in the shared browser, then re-run: "
            f"browser.py login {portal.site}"
        )
    print(f"✓ Logged into {portal.label} ({portal.host}).")
    _record_login_event(portal.site, "assisted")
    return 0


def _record_login_event(site_name: str, mode: str) -> None:
    """Append one real-login record to the site's log. Best-effort: never raises
    (a logging failure must not break a successful login)."""
    try:
        LOGIN_LOG_DIR.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts": round(time.time(), 3),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "mode": mode,
        }
        with (LOGIN_LOG_DIR / f"{site_name}.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except OSError:
        pass


# Modes where a HUMAN had to act (vs. fully unattended re-auth). The aggregate
# view highlights the assisted count — that's "how often we had to sign in".
# `sso` (an edu-ID click that completed without a password) is AUTOMATED.
ASSISTED_MODES = {"assisted", "1password", "guided"}
# A COPY of a session that already existed elsewhere (Safari's cookies into
# the shared browser): logged, but not a login (WS1b). `safari-agent` (an
# agent logged Safari in, then imported) IS one.
COPY_MODES = {"safari-import"}


def _load_login_events(site_name: str) -> list[dict]:
    """All recorded real-login events for one site, each tagged with `site`.
    Empty list when nothing's recorded yet. Lines that are not a JSON object
    with a numeric `ts` (torn writes, hand edits) are skipped, not fatal."""
    path = LOGIN_LOG_DIR / f"{site_name}.jsonl"
    if not path.is_file():
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    events: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        ts = e.get("ts") if isinstance(e, dict) else None
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            continue
        e.setdefault("site", site_name)
        events.append(e)
    return events


def _print_login_stats(label: str, events: list[dict]) -> None:
    """Shared header: total (+assisted), first/last, average interval."""
    events.sort(key=lambda e: e.get("ts", 0))
    copies = sum(1 for e in events if e.get("mode") in COPY_MODES)
    n = len(events) - copies
    assisted = sum(1 for e in events if e.get("mode") in ASSISTED_MODES)
    extra = f"; {copies} session cop(ies) from Safari" if copies else ""
    print(
        f"Login frequency — {label}: {n} real login(s)  "
        f"[{assisted} you had to sign in{extra}]."
    )
    print(f"  first: {events[0].get('iso', '?')}")
    print(f"  last:  {events[-1].get('iso', '?')}")
    if n >= 2:
        span_days = (events[-1]["ts"] - events[0]["ts"]) / 86400
        avg = span_days / (n - 1)
        print(f"  span:  {span_days:.1f} days  →  every ~{avg:.1f} days on average")


def cmd_login_log(site_name: str | None) -> int:
    """How often a *real* login was actually needed. With a SITE, that one site;
    with no SITE, a LIVE aggregate across EVERY registered site (total, the count
    where you had to sign in, per-site breakdown, and recent events)."""
    if site_name:
        site = _resolve_site(site_name)
        events = _load_login_events(site.name)
        if not events:
            print(
                f"No real logins recorded yet for '{site.name}'. "
                f"(Each time `login {site.name}` actually had to sign in is logged.)"
            )
            return 0
        _print_login_stats(f"'{site.name}'", events)
        print("  recent:")
        for e in sorted(events, key=lambda e: e.get("ts", 0))[-10:]:
            print(f"    {e.get('iso', '?')}  ({e.get('mode', '?')})")
        return 0

    # Aggregate across all sites (the live "how often did we sign in" view).
    per_site = {s.name: _load_login_events(s.name) for s in _sites()}
    events = [e for evs in per_site.values() for e in evs]
    if not events:
        print(
            "No real logins recorded on any site yet. Each time `browser.py login "
            "<site>` actually has to sign in is logged under "
            f"{LOGIN_LOG_DIR}/<site>.jsonl."
        )
        return 0
    _print_login_stats("all sites", events)
    print("  by site:")
    for name in sorted(per_site, key=lambda k: -len(per_site[k])):
        evs = sorted(per_site[name], key=lambda e: e.get("ts", 0))
        if not evs:
            continue
        last = evs[-1]
        print(
            f"    {name:<11} {len(evs):>3}   last {last.get('iso', '?')}  "
            f"({last.get('mode', '?')})"
        )
    print("  recent (all sites):")
    for e in sorted(events, key=lambda e: e.get("ts", 0))[-12:]:
        print(
            f"    {e.get('iso', '?')}  {e.get('site', '?')!s:<11} "
            f"({e.get('mode', '?')})"
        )
    return 0


# ---------------------------------------------------------------------------
# Login broker client (PLAN_login-broker.md) — sessions without credentials
# ---------------------------------------------------------------------------
#
# A root-installed broker (`broker/daemon.py`, its own uid) logs into sites Albert
# whitelisted in Bitwarden `agent-logins` and hands this process a SESSION BUNDLE
# (allowlisted cookies + named localStorage keys) — never a password or TOTP seed.
# We inject the bundle into the shared browser. Exit codes of the broker paths:
# 0 logged in · 2 not logged in / not whitelisted · 3 broker unavailable ·
# 4 the site needs a human (captcha / second factor) · 124/125 the command's
# LoginDeadline fired (tabs closed / cleanup unconfirmed — LOGIN_TIMEOUT_RC).

BROKER_SOCKET_DEFAULT = "/var/db/login-broker-run/broker.sock"
# Longer than the broker's own run deadline (daemon.RUN_DEADLINE_S, 255 s), so
# the reply of a slow login still arrives (see LOGIN_TIMEOUT_S for the order).
BROKER_TIMEOUT_S = 285.0
BROKER_MAX_RESPONSE = 16 * 1024 * 1024
# How long the cscs check polls the portal while its app lands (broker/recipes.py
# ``cscs_token_proof``, the broker's own server proof, uses the same 8 s).
CSCS_PROBE_WAIT_S = 8.0
# The portal origin and the page a CSCS session is written and read back on:
# /profile/, never `/` (the portal's boot-redirect.js sends a session it thinks
# expired to the IdP there before the app runs).
CSCS_PORTAL_ORIGIN = "https://portal.cscs.ch"
STORAGE_PAGE_PATHS = {CSCS_PORTAL_ORIGIN: "/profile/"}
# Keys a site's bundle MUST carry before anything in the shared browser is
# touched (a CSCS session without its token logs nobody in).
REQUIRED_STORAGE_KEYS = {"cscs": {CSCS_PORTAL_ORIGIN: [BROKER_CSCS_TOKEN_KEY]}}
# Keys the APP rewrites on its own after the injection (the portal records the
# expiry /users/me/ reports): written, but never compared on read-back.
VOLATILE_STORAGE_KEYS = {CSCS_PORTAL_ORIGIN: frozenset({BROKER_CSCS_EXPIRES_KEY})}
BROKER_ERRORS = {
    "needs_human": "the site wants a human (captcha / bot check / second factor)",
    "origin_violation": "the login page left the item's agent_fill_origins — "
    "the broker refused to type there",
    "rate_limited": "rate limited by the broker",
    "login_failed": "the broker's login did not reach a logged-in state",
    "unknown_site": "not whitelisted in Bitwarden agent-logins",
    "refused": "the agent-logins item is refused",
    "vault_error": "the broker cannot read Bitwarden",
    "no_password": "the Bitwarden item has no password",
    "no_username": "the username-only Bitwarden item has no username",
    "forbidden": "the broker does not serve this uid",
    "bad_request": "the broker rejected the request",
    "internal": "internal broker error",
    "timeout": "the broker run did not finish within its deadline",
    "bundle_export": "the broker could not export the site's required session token",
    "bundle_rejected": "the site's API rejects the broker's session",
    "submit_disabled": "the broker never submits a password for this site — "
    "Albert's session only (agent-login.py -g SITE, or his Safari session)",
    "idp_invalid_credentials": "the identity provider answered: invalid credentials",
    "idp_unknown": "the identity provider refused the password without a reason "
    "(often its bot check)",
    "captcha_required": "the identity provider wants a captcha",
    "held": "a credential rotation holds this site — skip, re-check later",
    "fill_only": "a fill-only item: the broker never logs in with it — agents "
    "fill it into Albert's Safari (safari.py -L)",
}
# Broker refusals that need Albert (exit NEEDS_ALBERT_RC, 4).
BROKER_NEEDS_ALBERT = frozenset({"needs_human", "captcha_required", "submit_disabled"})
_BROKER_SITES_CACHE: list[list[dict]] = []
# The broker's refusal of this process's latest `login` per site: (error code,
# detail) — read by callers that need the structured reason behind the exit code
# (`_broker_rate_limit_detail`). Cleared when a new `_broker_login` starts.
_BROKER_REFUSALS: dict[str, tuple[str, str]] = {}


class BrokerUnavailable(Exception):
    """No (working) login broker answers on the socket."""


# --- WS1a: the result file of `login`/`logged-in -R PATH` -------------------
# One record per command: WHERE it stopped (broker/phases.py), why (a fixed
# code + a redacted detail), the broker's screenshot and limiter state. The
# exit code alone hid all of it (agent-login.py discards stderr). Written by
# `_result_write` in the commands' finally, and by a firing LoginDeadline.
PROOF_V = 1  # the strict proof (status + origin + sentinel): agent-login's -p needs it
_RESULT: dict[str, Any] = {}
_RESULT_FILE: list[str] = []
# `login -s` (scheduled) / `-x CSS` (one-shot candidate sentinel), per process.
_LOGIN_OPTS: dict[str, Any] = {
    "scheduled": False,
    "candidate": None,
    "refresh_only": False,
    "diag": False,  # `login -G`: value-free cookie diagnostics
    "mail_code": False,  # `login notion -M`: the headless e-mail-code login
}
# The breadcrumb a deadline fired in -> the phase it stopped at.
_STEP_PHASE = {
    "resolve": "precheck",
    "broker:precheck": "precheck",
    "broker:request": "unknown",
    # a refresh_only request never reaches a password: never quarantined
    "broker:refresh": "profile-proof",
    "broker:cookies": "cookie-inject",
    "broker:storage": "storage-inject",
    "broker:verify": "client-proof",
    "broker:after": "consumer-followup",
}


def _result_begin(cmd: str, site: str, path: str | None) -> None:
    """Start this command's result record (`path` None = no result file)."""
    _RESULT.clear()
    # `instance`: the browser instance the command ran in (agent-login records
    # it; a check from another instance is stale for a moved item, WS5).
    _RESULT.update({"cmd": cmd, "site": site, "instance": INSTANCE})
    _RESULT_FILE[:] = [path] if path else []


def _result_set(**fields: Any) -> None:
    """Set fields of the result record (the latest phase wins)."""
    _RESULT.update(fields)


def _result_fail(phase: str, code: str, detail: object = "", **fields: Any) -> None:
    """Record where and why the command failed (detail redacted, capped)."""
    _RESULT.update(
        {"phase": phase, "code": code, "detail": _phases.redact(detail), **fields}
    )


def _result_browser_stop(verdict: str) -> None:
    """`_require_up` stops the command on a ``down``/``unresponsive`` browser:
    record it ONCE (tp#3206 B2). Before the broker ``login`` request was sent
    (``request_sent`` False — or a command that never submits) the stop is
    phase ``precheck``, code ``browser_<verdict>``, ``submitted`` False —
    overwriting an earlier free check's ``client-proof/indeterminate``, so the
    promotion trial is refunded. After it (or unknown: a builtin login) the
    breadcrumb's phase stays with the browser code and ``submitted`` None.
    Never during `cmd_login`'s closing Access sweep."""
    if "cmd" not in _RESULT or _RESULT.get("_browser_stop") or _RESULT.get("_sweep"):
        return
    code = f"browser_{verdict}"
    detail = (
        "the shared browser is down"
        if verdict == "down"
        else "the shared browser did not answer CDP (busy or overloaded)"
    )
    sent = _RESULT.get("request_sent")
    never_submits = _RESULT.get("cmd") in ("logged-in", "import-safari")
    if sent is False or (sent is None and never_submits):
        _result_fail("precheck", code, detail, submitted=False)
    else:
        hint = _RESULT.get("phase_hint")
        if hint == NOTION_MAIL_CODE_HINT:
            phase = "submit"
        else:
            phase = str(hint or _RESULT.get("phase") or "unknown")
        _result_fail(phase, code, detail, submitted=None)
    _RESULT["_browser_stop"] = True


def _result_write(rc: int) -> None:
    """Write the result file (0600, atomic); never raises."""
    if not _RESULT_FILE:
        return
    rec = {k: v for k, v in _RESULT.items() if not k.startswith("_")}
    rec.pop("phase_hint", None)
    if rc == 0:  # exit 0 IS logged in, whatever an earlier step noted
        rec.update(phase="ok", code="ok")
        rec.pop("detail", None)
    elif "phase" not in rec:
        rec["phase"], rec["code"] = {
            3: ("precheck", "broker_unavailable"),
            4: ("submit", "needs_human"),
            BUSY_RC: ("precheck", "busy"),
        }.get(rc, ("unknown", "internal"))
    # proof_v: 1 only when the deciding check used the STRICT proof (a DOM
    # sentinel); the old proof of a sentinel-less item is 0 (never promotable).
    rec.setdefault("proof_v", 0)
    rec.update({"v": _phases.PHASE_V, "rc": rc, "ok": rc == 0})
    path = Path(_RESULT_FILE[0])
    tmp = ""
    try:
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
        os.replace(tmp, path)
    except Exception:  # pylint: disable=broad-exception-caught
        if tmp:
            with contextlib.suppress(Exception):
                Path(tmp).unlink(missing_ok=True)


def _result_timeout(step: str) -> None:
    """A LoginDeadline fired: record where (from the last broker breadcrumb),
    and quarantine a login that was inside the broker request — or past the
    code submit of `login notion -M` (phase hint, tp#1633). A recorded
    browser stop (`_result_browser_stop`) stays as it is (tp#3206 B2)."""
    if _RESULT.get("_browser_stop"):
        return
    if (
        _RESULT.get("phase_hint") == NOTION_MAIL_CODE_HINT
        and _RESULT.get("site") == "notion"
        and _RESULT.get("cmd") == "login"
    ):
        _result_fail("submit", "timeout", f"no progress in step {step}")
        _RESULT["submitted"] = True
        _nmc_quarantine("timeout")
        return
    phase = str(_RESULT.get("phase_hint") or _STEP_PHASE.get(step, "unknown"))
    _result_fail(phase, "timeout", f"no progress in step {step}")
    if phase == "unknown":
        _RESULT["submitted"] = None
        site = str(_RESULT.get("broker_site") or "")
        if _RESULT.get("cmd") == "login" and site:
            with contextlib.suppress(Exception):
                _als.quarantine(site, "unknown", "timeout")


def _broker_rate_limit_detail(site: str) -> str | None:
    """The broker's detail (e.g. ``cooldown after a failed login: retry in
    1487s``) when this process's latest `_broker_login` of `site` was refused
    with the error code ``rate_limited``; None for any other outcome."""
    code, detail = _BROKER_REFUSALS.get(site, ("", ""))
    return detail if code == "rate_limited" else None


def _broker_socket() -> str:
    """The broker socket: $LOGIN_BROKER_SOCKET or the installed default."""
    return os.environ.get("LOGIN_BROKER_SOCKET") or BROKER_SOCKET_DEFAULT


def _print_broker_diag(diag: object) -> None:
    """Print the broker's secret-free failure report (where the login stopped)."""
    if not isinstance(diag, dict):
        return
    print("  broker stopped at:", diag.get("url", "?"), f"— {diag.get('title', '')!r}")
    seen = diag.get("challenge_at_detection")
    if isinstance(seen, dict) and seen:
        # Where the bot check showed — the page above may be a later one.
        print(
            f"  bot check seen at: {seen.get('url', '?')} ({seen.get('frame', '?')})"
            f" — {str(seen.get('title') or '')!r}"
        )
    for key, label in (
        ("challenge", "bot check"),
        ("idp_reason", "identity provider answered"),
        ("messages", "page says"),
        ("inputs", "visible fields"),
        ("buttons", "buttons"),
        ("frames", "frames"),
        ("screenshot", "screenshot"),
        ("screenshot_withheld", "no screenshot"),
        ("before_check", "page before the final check"),
        ("proof_reason", "logged-in proof"),
    ):
        value = diag.get(key)
        if value:
            shown = "; ".join(map(str, value)) if isinstance(value, list) else value
            print(f"  {label}: {shown}")


def _broker_request(op: str, *, timeout: float = BROKER_TIMEOUT_S, **kw: Any) -> dict:
    """One JSON request over the broker's Unix socket; the decoded reply.

    Raises ``BrokerUnavailable`` when nothing answers, the reply is cut off, or
    it is not a JSON object. A broker-side error is a normal reply
    (``{"ok": false, "error": …}``) — the caller maps it.
    """
    payload = json.dumps({"op": op, **kw}).encode() + b"\n"
    path = _broker_socket()
    buf = bytearray()
    # ONE deadline for connect + send + the whole reply: a per-recv timeout
    # would let a broker that dribbles bytes stretch the call without limit.
    deadline = time.monotonic() + timeout
    late = f"login broker did not answer within {timeout:g}s"

    def left() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BrokerUnavailable(late)
        return max(0.01, remaining)

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(left())
        try:
            sock.connect(path)
        except OSError as exc:
            raise BrokerUnavailable(
                f"no login broker at {path} ({exc.strerror or exc})"
            ) from None
        try:
            sock.settimeout(left())
            sock.sendall(payload)
            while not buf.endswith(b"\n"):
                sock.settimeout(left())
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > BROKER_MAX_RESPONSE:
                    raise BrokerUnavailable("login broker reply too large")
        except TimeoutError:  # socket.timeout
            raise BrokerUnavailable(late) from None
        except OSError as exc:
            raise BrokerUnavailable(f"login broker did not answer ({exc})") from None
    try:
        resp = json.loads(bytes(buf))
    except ValueError:
        raise BrokerUnavailable("login broker sent no JSON") from None
    if not isinstance(resp, dict):
        raise BrokerUnavailable("login broker sent no JSON object")
    return resp


def _broker_sites(timeout: float = 60.0) -> list[dict]:
    """The broker's ``sites`` list (cached per process)."""
    if _BROKER_SITES_CACHE:
        return _BROKER_SITES_CACHE[0]
    resp = _broker_request("sites", timeout=timeout)
    if not resp.get("ok"):
        code = str(resp.get("error"))
        raise BrokerUnavailable(
            f"login broker: {BROKER_ERRORS.get(code, code)}"
            + (f" ({resp['detail']})" if resp.get("detail") else "")
        )
    sites = [s for s in resp.get("sites") or [] if isinstance(s, dict)]
    _BROKER_SITES_CACHE[:] = [sites]
    return sites


def _broker_site(site: str) -> dict | None:
    """The broker's entry for `site` (refused ones included), or None."""
    for entry in _broker_sites():
        if entry.get("site") == site:
            return entry
    return None


def _broker_alias_target(key: str) -> str | None:
    """The site id whose `alias` is `key` (WS5: a conflict group's default
    member answers to the group's name, e.g. ``gitlab-sdsc``), or None: no
    item, a refused one, or more than one claims it (the broker refuses
    duplicates; the client does not guess). Callers try static names and
    broker site ids first — an alias never shadows either."""
    try:
        hits = [
            str(e.get("site"))
            for e in _broker_sites()
            if e.get("alias") == key and not e.get("refused") and e.get("site")
        ]
    except BrokerUnavailable:
        return None
    return hits[0] if len(hits) == 1 else None


def _note_alias(alias: str, site: str) -> None:
    """Say (stderr) and record that `alias` resolved to `site`."""
    _result_set(site=site, alias=alias)
    print(f"↪ {alias} = {site} (the group's default account)", file=sys.stderr)


# A vault item name shown in a `safari.py -L "<name>"` hint; anything else
# (quotes, `$`, backticks, control characters) is shown as the site id.
_HINT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@()+,'-]{0,63}$")


def _is_fill_only(entry: Mapping[str, Any] | None) -> bool:
    """A broker `sites` row of a fill-only item (tp#1082 D5): never a Site."""
    return entry is not None and entry.get("fill_only") is True


def _fill_only_hint(key: str, entry: Mapping[str, Any]) -> str:
    """`safari.py -L "<item name>" -u <host>` for a fill-only row."""
    name = str(entry.get("name") or "")
    shown = name if _HINT_NAME_RE.match(name) else str(entry.get("site") or key)
    origins = entry.get("fill_origins")
    first = str(origins[0]) if isinstance(origins, list) and origins else ""
    host = urllib.parse.urlsplit(first).hostname or "<host>"
    return f'safari.py -L "{shown}" -u {host}'


def _fill_only_exit(key: str, entry: Mapping[str, Any]) -> NoReturn:
    """Exit 2: `key` names a fill-only broker item — the broker never logs
    in with it, so it is never loginable, checkable or logged out here."""
    _result_fail(
        "precheck",
        "fill_only",
        "a fill-only item: the broker never logs in with it",
        submitted=False,
    )
    print(
        f"❌ {key}: a fill-only login broker item — the broker never logs in "
        f"with it; fill it into Albert's Safari: {_fill_only_hint(key, entry)}",
        file=sys.stderr,
    )
    sys.exit(2)


def _alias_fill_only_gate(key: str, target: str) -> None:
    """Exit 2 when alias `key` names a fill-only item `target` (a broker
    never publishes an alias for one; an older or odd listing still must not
    turn it into a loginable Site)."""
    try:
        entry = _broker_site(target)
    except BrokerUnavailable:
        return
    if _is_fill_only(entry):
        _fill_only_exit(key, entry or {})


def _is_static_site(key: str) -> bool:
    """`key` names a built-in site (or a test-hook one): never a broker item."""
    return key in _test_sites() or any(
        key == s.name or key in s.aliases for s in _sites()
    )


def _broker_canonical_site(key: str) -> str:
    """`key`, or the site id its alias names (static and broker ids first)."""
    if _is_static_site(key):
        return key
    try:
        if _broker_site(key) is not None:
            return key
    except BrokerUnavailable:
        return key
    target = _broker_alias_target(key)
    if target is None:
        return key
    _note_alias(key, target)
    return target


# Client gate codes: the item cannot be checked or logged in from here.
IDENTITY_GATE_CODES = frozenset({"identity_unproven", "wrong_instance"})
# Verdicts of the client identity proof that end a `login` before any broker
# request (`_broker_already`): a login cannot fix them, or cannot be proven.
# (`wrong_account` is not one: a foreign session is replaced.)
IDENTITY_STOP_CODES = frozenset(
    {
        "privilege_mismatch",
        "identity_indeterminate",
        "identity_unproven",
        "identity_blocked",
        "wrong_instance",
        "rate_limited",
    }
)


def _instance_gate(
    site: str, entry: dict, port: int | None = None, cmd: str | None = None
) -> int | None:
    """Exit 2 (phase ``precheck``, code ``wrong_instance``) when the broker
    puts `site` into another browser instance than this process's
    (``CLAUDE_BROWSER_INSTANCE``) — or `port` is not that instance's CDP port
    (an explicit `--cdp-port` must never point an item's session at another
    browser) — naming the exact command; else None. Its session lives only
    there: a check here proves nothing, and a login here would put a second
    account of the site into this instance."""
    inst = _identity.instance_of(entry)
    # The port half: a run aimed at ANOTHER known instance's browser (e.g.
    # `--cdp-port 9222` with the admin instance) is refused; a port no
    # instance owns is a disposable browser (doctor, tests) and passes.
    port_ok = (
        port is None
        or inst not in INSTANCE_PORTS
        or port == INSTANCE_PORTS[inst]
        or port not in INSTANCE_PORTS.values()
    )
    if inst == INSTANCE and port_ok:
        return None
    if inst not in INSTANCE_PORTS:
        _result_fail("precheck", "wrong_instance", "unknown browser instance")
        return _broker_fail(
            2,
            f"{site}: the broker puts it into a browser instance this browser.py "
            "does not know — update browser-login.",
        )
    cmd = cmd or str(_RESULT.get("cmd") or "logged-in")
    prefix = _instance_prefix(inst) or "env -u CLAUDE_BROWSER_INSTANCE "
    _result_fail(
        "precheck",
        "wrong_instance",
        f"lives in instance {inst or 'default'}",
        instance_wanted=inst,
    )
    here = INSTANCE or "the default one"
    if inst == INSTANCE:
        here = f"CDP port {port}"
    return _broker_fail(
        2,
        f"{site}: lives in the {inst or 'default (shared, 9222)'} browser "
        f"instance (CDP {INSTANCE_PORTS[inst]}), not in {here} — run: "
        f"{prefix}browser.py {cmd} {site}",
    )


def _broker_identity_gate(site: str, port: int | None = None) -> int | None:
    """WS5 (tp#833): exit 2 when `site` cannot be checked or logged in from
    this process, else None. Broker unreachable or `site` unlisted: None
    (the caller's own lookup reports it).

    - its broker item lives in another browser instance → ``wrong_instance``
      (`_instance_gate`);
    - it shares its cookie scope with a broker item of another account
      (``broker.identity.scope_conflicts``, or the broker's own
      ``multi_account``) and the client cannot prove WHICH account the
      browser holds (`identity.proof_ready`: a broker speaking
      ``identity_v >= 1``, a usable recipe, a privilege) → phase
      ``client-proof``, ``identity_unproven`` — fail closed, also against a
      rolled-back broker. A proof-ready item passes here; its check runs
      the server identity proof (`_client_identity_proof`)."""
    try:
        sites = _broker_sites()
    except BrokerUnavailable:
        return None
    entry = next((e for e in sites if e.get("site") == site), None)
    if entry is None:
        return None
    wrong = _instance_gate(site, entry, port)
    if wrong is not None:
        return wrong
    siblings = _identity.scope_conflicts(sites).get(site, ())
    if not siblings and entry.get("multi_account") is not True:
        return None
    _result_set(multi_account=True, shares_login_with=list(siblings))
    if _identity.proof_ready(entry):
        return None
    names = ", ".join(siblings) or "another item"
    _result_fail("client-proof", "identity_unproven", f"shares its login with {names}")
    return _broker_fail(
        2,
        f"{site}: account unproven: shares its login with {names} — the check "
        "cannot tell which account the shared browser holds (nothing checked, "
        "nothing logged in).",
    )


def _identity_needed(site: str) -> bool:
    """Does a logged-in claim for `site` need the server identity proof? A
    multi-account item does; so does any item when the broker listing is
    unreadable (the proof then fails closed)."""
    try:
        sites = _broker_sites()
    except BrokerUnavailable:
        return True
    entry = next((e for e in sites if e.get("site") == site), None)
    if entry is None:
        return False
    return bool(
        _identity.scope_conflicts(sites).get(site) or entry.get("multi_account") is True
    )


def _broker_cookie_in_scope(
    domain: str,
    name: str,
    hosts: Sequence[str],
    names: Sequence[str] | None,
    *,
    path: str = "/",
    scopes: Sequence[Any] | None = None,
    delete: bool = False,
) -> bool:
    """Client copy of broker/bundle.py ``cookie_in_scope``: host (or subdomain)
    allowlist — with `scopes` (WS5 S4c, ``identity.CookieScope``) also the
    cookie's `path` inside the scope's path —, identity-provider hosts only
    when named exactly, name allowlist. Without `scopes`: every host of
    `hosts` at path "/" (as before). `delete`: the rule of a DELETE
    (``CookieScope.clears``) — also a cookie on the host or a subdomain
    whose path is an ancestor of the scope path (``/``, ``/realms/``: sent
    into the realm, it may carry a foreign session's state); never a parent
    domain, never a sibling path. Injection stays exact."""
    d = (domain or "").strip().lstrip(".").lower()
    if scopes is None:
        scopes = [
            _identity.CookieScope(h) for h in hosts if isinstance(h, str) and h.strip()
        ]
    rule = _identity.scopes_clear if delete else _identity.scopes_hold
    if not d or not rule(scopes, d, path):
        return False
    if _access_team.is_team_host(d):
        return False  # tp#1466: never inject an Access team session
    # (the delete side: `_drop_access_team_cookies` removes them all).
    idp = d in BROKER_IDP_HOSTS or d.split(".", 1)[0] in BROKER_IDP_LABELS
    if idp and d not in {s.host for s in scopes}:
        return False
    return names is None or name in names


def _cookie_scopes_of(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    """The cookie scopes of a ``sites`` entry or a session bundle
    (``identity.entry_cookie_scopes``: its versioned ``cookie_scopes``, else
    its ``cookie_hosts`` at path "/" — host-wide, the fail-closed reading of
    a pre-S4c broker or a malformed entry)."""
    return tuple(_identity.entry_cookie_scopes(entry))


def _url_origin(url: str) -> str:
    """``scheme://host[:port]`` of `url` (default ports dropped), '' if unparsable."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    default = {"https": 443, "http": 80}.get(parts.scheme)
    suffix = "" if port in (None, default) else f":{port}"
    return f"{parts.scheme}://{host.lower()}{suffix}"


# ---------------------------------------------------------------------------
# Login deadline (tp#843) — an unattended login/logged-in can never hang
# ---------------------------------------------------------------------------
# Sync Playwright calls (`evaluate`, `page.close`, `CDPSession.send`,
# `browser.close`, `pw.stop`) take no timeout and cannot be cancelled from
# another thread: a SPA that never settles would hold the login — with its
# interaction lease and gate — forever. `LoginDeadline` bounds the whole
# command instead: one daemon watcher thread compares the clock with the
# overall deadline and every nested step deadline; when one passes, it closes
# the tabs the command owns over raw CDP (bounded, confirmed by a re-list),
# journals where the command was stuck, and hard-exits 124 (tabs closed) or
# 125 (cleanup unconfirmed). Every flock (gate, registration, lease) dies with
# the process; `_registry_live_clients` reaps the leftover registration file.
#
# Armed by `cmd_login`/`cmd_logged_in` unless THIS process owns the live
# guided-login maintenance record (`_maint_owner`): a guided login waits for a
# human and is never bounded. Helpers deep in the call stack reach the active
# instance through `_active_deadline()` (no instance = their calls are no-ops).


class LoginDeadline:  # pylint: disable=too-many-instance-attributes
    """The command-scoped deadline of one `login`/`logged-in` (see above)."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        port: int,
        cmd: str,
        site: str,
        timeout_s: float,
        *,
        end_event: str | None = None,
    ) -> None:
        self.lock = threading.Lock()
        self.armed = False
        self.generation = 0
        self.firing = False
        self.port = port
        self.cmd = cmd
        self.site = site
        self.timeout_s = timeout_s
        self.end_event = end_event
        self.t0 = time.monotonic()
        self.owned: set[str] = set()
        self.step = "start"
        # (absolute monotonic deadline, scope, seconds) — the overall one first.
        self.deadlines: list[tuple[float, str, float]] = []
        self._done = threading.Event()

    # -- lifecycle --
    def arm(self) -> None:
        """Start the clock (overall deadline = now + timeout_s) and the watcher."""
        with self.lock:
            self.armed = True
            self.generation += 1
            gen = self.generation
            self.t0 = time.monotonic()
            self.deadlines = [(self.t0 + self.timeout_s, "overall", self.timeout_s)]
        threading.Thread(
            target=self._watch, args=(gen,), name="login-deadline", daemon=True
        ).start()

    def disarm(self) -> bool:
        """Stop the clock; True when the deadline had already fired.

        Once this returns, no hard exit can follow. A fire that decided first
        (``firing`` set under the lock) is waited for: it exits the process,
        so this call only returns when the exit was stubbed out (tests).
        """
        with self.lock:
            fired = self.firing
            self.armed = False
            self.generation += 1
        if fired:
            self._done.wait()
        return fired

    # -- bookkeeping, callable from any depth of the command --
    def step_to(self, label: str) -> None:
        """Record the step the command enters (journaled as a breadcrumb)."""
        with self.lock:
            self.step = label
            elapsed_ms = int((time.monotonic() - self.t0) * 1000)
        _journal(
            "login_step",
            command=self.cmd,
            site=self.site,
            step=label,
            elapsed_ms=elapsed_ms,
        )

    def add_owned(self, tid: str) -> None:
        """A target this command created and must close (journaled first)."""
        if not tid:
            return
        with self.lock:
            self.owned.add(tid)
        _journal("owned_target", op="add", tid=tid, command=self.cmd, site=self.site)

    def drop_owned(self, tid: str) -> None:
        """A target confirmed gone (it leaves this process's tab ledger too)."""
        with self.lock:
            if tid not in self.owned:
                return
            self.owned.discard(tid)
        _ledger_forget([tid])
        _journal("owned_target", op="close", tid=tid, command=self.cmd, site=self.site)

    def owned_ids(self) -> list[str]:
        """A snapshot of the owned target ids."""
        with self.lock:
            return sorted(self.owned)

    @contextlib.contextmanager
    def push(self, seconds: float, scope: str) -> Iterator[None]:
        """A nested step deadline (now + `seconds`) for the duration of the block."""
        entry = (time.monotonic() + seconds, scope, seconds)
        with self.lock:
            self.deadlines.append(entry)
        try:
            yield
        finally:
            with self.lock, contextlib.suppress(ValueError):
                self.deadlines.remove(entry)

    # -- the watcher --
    def _watch(self, gen: int) -> None:
        while True:
            time.sleep(DEADLINE_POLL_S)
            with self.lock:
                if not self.armed or self.generation != gen:
                    return
                if not self.deadlines:
                    continue
                due = min(self.deadlines)
                if time.monotonic() < due[0]:
                    continue
                self.firing = True
                snapshot = sorted(self.owned)
                step = self.step
            self._fire(due, snapshot, step)
            return

    def _fire(
        self, due: tuple[float, str, float], snapshot: list[str], step: str
    ) -> None:
        """Clean up, journal and hard-exit (runs on the watcher; never raises)."""
        _deadline_at, scope, seconds = due
        rc = LOGIN_TIMEOUT_DIRTY_RC
        try:
            sys.stderr.write(
                f"❌ {self.cmd} {self.site}: no progress after {seconds:g}s in step "
                f"{step} (a Playwright call never returned)\n"
            )
            sys.stderr.flush()
            if snapshot:  # popups of the owned tabs go too, leaves first (tp#845)
                infos = _target_snapshot(self.port) or []
                for kid, _parent, _depth in _page_descendants(infos, snapshot):
                    self.add_owned(kid)
                snapshot = _leaves_first(infos, snapshot)
            gone, confirmed = _close_owned_targets(
                self.port,
                snapshot,
                budget_s=DEADLINE_CLEANUP_S,
                journal_event="watchdog",
            )
            for tid in gone:
                self.drop_owned(tid)
            rc = LOGIN_TIMEOUT_RC if confirmed else LOGIN_TIMEOUT_DIRTY_RC
            if self.cmd == "login":
                # tp#1466: the hard exit skips `cmd_login`'s finally — sweep
                # the Access team cookies here, over raw CDP (bounded).
                _access_team_sweep_cdp(self.port, f"login {self.site} (timeout)")
            duration_ms = int((time.monotonic() - self.t0) * 1000)
            _journal(
                "watchdog",
                command=self.cmd,
                site=self.site,
                scope=scope,
                step=step,
                timeout_s=seconds,
                elapsed_ms=duration_ms,
                owned=",".join(snapshot),
                closed=",".join(gone),
                confirmed=confirmed,
            )
            if self.end_event is not None:
                # `_journaled_dispatch`'s finally never runs after os._exit.
                _journal(
                    self.end_event,
                    phase="end",
                    **{
                        "site": self.site,
                        **_JOURNAL_NOTES,
                        "result": rc,
                        "reason": "timeout",
                        "duration_ms": duration_ms,
                    },
                )
            if not confirmed:
                sys.stderr.write(
                    f"❌ {self.cmd} {self.site}: could not confirm that its tab(s) "
                    "closed — see `browser.py journal -e owned_target`\n"
                )
        except Exception:  # pylint: disable=broad-exception-caught
            rc = LOGIN_TIMEOUT_DIRTY_RC
        finally:
            with contextlib.suppress(Exception):
                _result_timeout(step)
                _result_write(rc)
            with contextlib.suppress(Exception):
                sys.stdout.flush()
                sys.stderr.flush()
            _hard_exit(rc)
            self._done.set()  # reached only when the exit is stubbed (tests)


# The active deadline of this process (at most one; set by `_login_deadline`).
_ACTIVE_DEADLINE: list[LoginDeadline] = []


def _hard_exit(rc: int) -> None:
    """``os._exit`` — the main thread is stuck inside Playwright (tests patch it)."""
    os._exit(rc)  # pylint: disable=protected-access


def _active_deadline() -> LoginDeadline | None:
    """The armed `LoginDeadline` of this command, or None."""
    return _ACTIVE_DEADLINE[0] if _ACTIVE_DEADLINE else None


def _deadline_step(label: str) -> None:
    """Breadcrumb for the active deadline (no-op without one); a broker step
    also becomes the result record's phase hint (`_result_timeout`)."""
    if label in _STEP_PHASE:
        _RESULT["phase_hint"] = _STEP_PHASE[label]
        # A new step: an earlier step's verdict no longer describes the run.
        for key in ("phase", "code", "detail"):
            _RESULT.pop(key, None)
    dl = _active_deadline()
    if dl is not None:
        dl.step_to(label)


def _deadline_push(
    seconds: float, scope: str
) -> contextlib.AbstractContextManager[None]:
    """A nested step deadline on the active deadline (no-op without one)."""
    dl = _active_deadline()
    return dl.push(seconds, scope) if dl is not None else contextlib.nullcontext()


@contextlib.contextmanager
def _login_deadline(  # pylint: disable=too-many-arguments
    port: int,
    cmd: str,
    site: str,
    timeout_s: float,
    *,
    end_event: str | None = None,
    always: bool = False,
) -> Iterator[LoginDeadline | None]:
    """Arm a `LoginDeadline` for the block — unless one is already active, or
    this process owns the live guided-login record (a human-waiting flow is
    never bounded) and the caller did not ask for `always` (`eval-fresh`: its
    -t is a promise). On every exit: disarm, then close whatever the command
    still owns (bounded by DEADLINE_CLEANUP_S; ⚠ when unconfirmed)."""
    if _active_deadline() is not None or (_maint_owner() and not always):
        yield _active_deadline()
        return
    dl = LoginDeadline(port, cmd, site, timeout_s, end_event=end_event)
    _ACTIVE_DEADLINE[:] = [dl]
    dl.arm()
    try:
        yield dl
    finally:
        dl.disarm()
        _ACTIVE_DEADLINE.clear()
        leftover = dl.owned_ids()
        if leftover:
            gone, confirmed = _close_owned_targets(
                port, leftover, budget_s=DEADLINE_CLEANUP_S, journal_event="login"
            )
            for tid in gone:
                dl.drop_owned(tid)
            if not confirmed:
                print(
                    f"⚠ {cmd} {site}: {len(leftover) - len(gone)} tab(s) it opened "
                    "may still be open — see `browser.py journal -e owned_target`",
                    file=sys.stderr,
                )


def _with_background_page(port: int, url: str, fn: Callable[[Any], Any]) -> Any:
    """Open `url` in a BACKGROUND tab (never focused), run ``fn(page)``, close it.

    The `_switch_probe` dance: create the target over CDP with
    ``background: true``, reconnect so Playwright adopts it, find it by target
    id, call `fn`, close. Returns ``fn``'s result, or None when anything fails.
    """
    return _background_page_run(port, url, None, fn)


def _with_prepared_background_page(
    port: int,
    url: str,
    prepare: Callable[[Any], object],
    fn: Callable[[Any], Any],
) -> Any:
    """`_with_background_page`, but ``prepare(page)`` runs BEFORE `url` loads.

    The tab is created on ``about:blank``; `prepare` gets the adopted page (e.g.
    to ``add_init_script``), only then the tab navigates to `url`. For state a
    site must find at its very first script — a SPA that redirects a session
    without it away before any post-load ``evaluate`` could run.
    """
    return _background_page_run(port, url, prepare, fn)


# The main-document HTTP status of a background page's `goto`, by id(page):
# the broker probe's proof needs it (`_probe_status`).
_BG_STATUS: dict[int, object] = {}


def _probe_status(page: Any) -> object:
    """The status `_background_page_run`'s goto got for `page` (None: unknown)."""
    return _BG_STATUS.get(id(page))


def _background_page_run(
    port: int,
    url: str,
    prepare: Callable[[Any], object] | None,
    fn: Callable[[Any], Any],
) -> Any:
    """Shared body of the background-page helpers (None on any failure).

    One owned tab (`_owned_background_page`, tp#845) under one step deadline
    (BG_PAGE_STEP_S, the tab's close included) whose breadcrumbs ``bg:*`` name
    the call that hung: ``prepare(page)`` runs on the blank marker tab, then
    the tab loads `url` (``about:blank`` = stay blank: `fn` navigates itself)
    and ``fn(page)`` decides. Returns ``fn``'s result, or None on any
    `Exception` — never on `SystemExit` (75: a guided login owns the browser;
    1 / 76: `_require_up` found the browser down / unresponsive) and never
    on `BrowserAttachTimeout` (a wedged tab is "cannot tell", which
    `main` reports, not "logged out").
    """
    from playwright.sync_api import Error as PlaywrightError

    with _deadline_push(BG_PAGE_STEP_S, "background_page"):
        _deadline_step("bg:create")
        try:
            with _owned_background_page(port, prepare=prepare) as page:
                try:
                    if url != "about:blank":
                        _deadline_step("bg:goto")
                        resp = page.goto(
                            url, wait_until="domcontentloaded", timeout=15_000
                        )
                        _BG_STATUS[id(page)] = getattr(resp, "status", None)
                        _deadline_step("bg:load")
                        with contextlib.suppress(PlaywrightError):
                            page.wait_for_load_state("load", timeout=10_000)
                    _deadline_step("bg:fn")
                    return fn(page)
                finally:
                    # tp#1466: a navigation to an Access-gated app can sign the
                    # shared browser in through Access (a logged-in IdP) and
                    # leave a team session — it goes before the tab closes.
                    owner = getattr(getattr(page, "context", None), "browser", None)
                    if owner is not None:
                        _drop_access_team_cookies(owner, "background page", quiet=True)
                    else:  # tp#1468: no owning browser is a failed sweep
                        _access_sweep_report(
                            "background page",
                            [],
                            [],
                            "the page has no owning browser",
                            quiet=True,
                        )
                        _journal(
                            "access_sweep",
                            by="background page",
                            status="failed",
                            error="the page has no owning browser",
                        )
                    _BG_STATUS.pop(id(page), None)
                    _BG_NOCACHE.pop(id(page), None)
                    trail = _BG_TRAIL.pop(id(page), None)
                    if trail is not None:
                        trail.stop()
        except BrowserAttachTimeout:
            raise
        except Exception:  # pylint: disable=broad-exception-caught
            return None


# ---------------------------------------------------------------------------
# Owned tabs (tp#845): a check or a login drives only a tab it created itself
# ---------------------------------------------------------------------------
# Three kinds of target, three owners:
#
#   1. MAINTENANCE-owned — a guided login's `tx.owned` (its `open -N` login tab
#      and the relay's popups); closed by the transaction and its watchdog.
#   2. IN-PROCESS EPHEMERAL — `_owned_background_page`: created, driven and
#      closed inside ONE process. Recorded in that process's OWNED-TAB LEDGER
#      (`<cache>/owned/<pid>-<rand>.json`) so a crash cannot leak it.
#   3. PUBLIC `open -N` HANDOFFS — the creator exits and the CALLER owns the
#      target id. Never ledgered: a pid ledger would reap a live handed-off tab.
#
# The ledger is TWO-PHASE: the entry is written with a random MARKER before
# ``Target.createTarget`` is sent (the tab is created on
# ``about:blank#owned-<marker>``), and bound to the target id the moment the
# reply arrives. A crash between the two is still recoverable: the reaper finds
# the tab by its exact marker URL. The tab is navigated only after the bind.
#
# Liveness of a ledger is TRI-STATE (`_owner_state`): ``live`` (the owner's
# flock on ``<stem>.lock`` is held, or its pid runs with the recorded start
# time), ``dead`` (flock free and the pid gone or reused), ``unknown``
# (anything unreadable — never reaped). Only `reap-owned`, the guided-login
# transaction's start, `_guided_a`'s finally and the maintenance watchdog reap,
# each under exclusive coordination — never `_preflight`, never `status`.
#
# The ledger data is written atomically (tmp + rename, which swaps the inode),
# so the owner's lifetime flock lives on a sidecar ``<stem>.lock`` that is never
# replaced. A ledger whose entries are all gone is deleted at once; the next
# owned tab of the process starts a new stem (a reaper that claimed the old
# stem can never touch the new one).

OWNED_MARKER_PREFIX = "about:blank#owned-"
# The ledger directory and the global reaper lock, relative to CACHE_DIR (read
# at call time, so a disposable instance and the tests get their own).
OWNED_DIR_NAME = "owned"
OWNED_REAPER_LOCK_NAME = "owned-reaper.lock"
# `reap-owned`: one budget for closing a dead owner's tabs.
REAP_CLOSE_BUDGET_S = 30.0
# Orphan markers (tp#1759): a marker tab no ledger names. A legacy one (no
# owner in its URL) is closed once tabs.json saw it this long — its pending
# entry is always written before `createTarget`, so a ledger-less marker that
# old has no owner. All orphan closes of one pass share one budget.
ORPHAN_MARKER_GRACE_S = 600.0
ORPHAN_CLOSE_BUDGET_S = 10.0
# The raw URLs of a blank page (an owned marker is never one).
BLANK_PAGE_URLS = ("about:blank", "chrome://newtab/")
# How long a gate-exclusive caller (the watchdog) waits for the gate to reap.
REAP_GATE_WAIT_S = 5.0
# How long the deadline watcher thread waits for the ledger's in-process lock.
LEDGER_LOCK_WAIT_S = 2.0


class OwnedTabError(Exception):
    """An owned background tab could not be recorded, created or adopted."""


def _owned_dir() -> Path:
    """Where the owned-tab ledgers live (`<cache>/owned`)."""
    return CACHE_DIR / OWNED_DIR_NAME


def _owned_marker_url(marker: str) -> str:
    """The exact URL an owned tab is created on (``about:blank#owned-<marker>``)."""
    return f"{OWNED_MARKER_PREFIX}{marker}"


def _is_owned_marker(url: object) -> bool:
    """True for a tab still on an owned-tab marker URL (somebody else's tab)."""
    return isinstance(url, str) and url.startswith(OWNED_MARKER_PREFIX)


# Marker v2 (tp#1759): ``p<pid>-<h12>-<hex16>`` — `h12` = the first 12 hex
# digits of sha256 over the owner's RAW `_proc_lstart` string (the value its
# ledger stores as ``pid_start_time``; never an epoch). It proves the owner
# from the URL alone, even when no ledger names the tab. The legacy form (32
# hex digits, no owner) stays recognised; it is also the fallback when the
# owner's own start time cannot be read.
OWNED_MARKER_V2_RE = re.compile(r"p([1-9][0-9]{0,9})-([0-9a-f]{12})-[0-9a-f]{16}")
OWNED_MARKER_LEGACY_RE = re.compile(r"[0-9a-f]{32}")
# `_create_owned_target`: the createTarget reply budget, then how long a lost
# reply's tab is looked for by its marker before the entry is dropped. A
# headless tab gets its own window (`_cdp_create_background_target`), and a
# window brings its WebUI toolbar targets: measured 11-25 s under a load
# average of ~30 (2026-11-30), so 5 s failed every `open -N` and owned tab.
OWNED_CREATE_BUDGET_S = 30.0
OWNED_CREATE_POLL_S = 5.0
# This process's own start time, per pid (a forked child reads its own).
_SELF_LSTART: dict[int, str | None] = {}


def _lstart_hash(lstart: str) -> str:
    """The marker's 12-hex owner start-time hash of a RAW ``ps`` lstart string."""
    return hashlib.sha256(lstart.encode("utf-8", "replace")).hexdigest()[:12]


def _new_owned_marker() -> str:
    """A fresh marker: v2 (owner pid + start-time hash), or the legacy
    32-hex form when this process's start time cannot be read."""
    pid = os.getpid()
    if pid not in _SELF_LSTART:
        _SELF_LSTART[pid] = _proc_lstart(pid)
    lstart = _SELF_LSTART[pid]
    if not lstart:
        return secrets.token_hex(16)
    return f"p{pid}-{_lstart_hash(lstart)}-{secrets.token_hex(8)}"


def _marker_of_url(url: object) -> str | None:
    """The marker of a tab on EXACTLY a recognised marker URL (v2 or legacy)."""
    if not _is_owned_marker(url):
        return None
    marker = str(url)[len(OWNED_MARKER_PREFIX) :]
    if OWNED_MARKER_V2_RE.fullmatch(marker) or OWNED_MARKER_LEGACY_RE.fullmatch(marker):
        return marker
    return None


def _marker_owner(marker: str) -> tuple[int, str] | None:
    """``(pid, lstart hash)`` a v2 marker names; None for any other marker."""
    m = OWNED_MARKER_V2_RE.fullmatch(marker)
    return (int(m.group(1)), m.group(2)) if m else None


def _marker_owner_state(marker: str) -> str:
    """``live`` / ``dead`` / ``unknown`` for the owner a v2 marker names.

    Dead: the pid is gone, or it runs with another start time (reused).
    Unknown: a legacy marker (no owner in it) or ``ps`` could not tell —
    never closed on that."""
    owner = _marker_owner(marker)
    if owner is None:
        return "unknown"
    pid, want = owner
    if not _pid_alive(pid):
        return "dead"
    current = _proc_lstart(pid)
    if current is None:
        return "unknown"
    return "live" if _lstart_hash(current) == want else "dead"


class OwnedLedger:
    """This process's owned-tab ledger (see the section comment above).

    Every write runs under an in-process lock (the deadline's watcher thread
    drops entries too) and, by construction, under the file flock the owner
    holds from the ledger's creation until it is deleted.
    """

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.lock = threading.Lock()
        self.pid = os.getpid()
        self.stem: str | None = None
        self.fd: int | None = None
        self.lstart: str | None = None
        self.entries: list[dict[str, object]] = []

    # -- file plumbing (callers hold self.lock) --
    def _open(self) -> None:
        """Create ``<stem>.lock`` (O_EXCL) and flock it BEFORE any data exists."""
        self.dir.mkdir(parents=True, exist_ok=True)
        while True:
            stem = f"{self.pid}-{secrets.token_hex(4)}"
            try:
                fd = os.open(
                    str(self.dir / f"{stem}.lock"),
                    os.O_CREAT | os.O_EXCL | os.O_RDWR,
                    0o600,
                )
                break
            except FileExistsError:
                continue
        # Blocking on purpose: only a reaper probing the brand-new stem (it
        # reads `unknown` — no data yet, live pid — and lets go) can hold it.
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.stem, self.fd = stem, fd
        self.lstart = _proc_lstart(self.pid)

    def _write(self) -> None:
        assert self.stem is not None
        _json_write_atomic(
            self.dir / f"{self.stem}.json",
            {
                "pid": self.pid,
                "pid_start_time": self.lstart,
                "entries": self.entries,
            },
        )

    def _close_if_empty(self) -> None:
        """No entry left: delete the ledger (data first, then its lock)."""
        if self.entries or self.stem is None:
            return
        for suffix in (".json", ".lock"):
            with contextlib.suppress(OSError):
                (self.dir / f"{self.stem}{suffix}").unlink(missing_ok=True)
        if self.fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.fd)  # drops the flock
        self.stem, self.fd = None, None

    @contextlib.contextmanager
    def _locked(self, wait_s: float | None = None) -> Iterator[bool]:
        got = self.lock.acquire(timeout=-1 if wait_s is None else wait_s)
        try:
            yield got
        finally:
            if got:
                self.lock.release()

    # -- the API --
    def pending(self, marker: str) -> None:
        """Phase 1: record `marker` (no target id yet). OSError propagates."""
        with self._locked():
            if self.stem is None:
                self._open()
            self.entries.append(
                {
                    "marker": marker,
                    "tid": None,
                    "parent": None,
                    "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                }
            )
            try:
                self._write()
            except OSError:
                self.entries.pop()
                self._close_if_empty()
                raise

    def bind(self, marker: str, tid: str) -> None:
        """Phase 2: the target id `marker`'s ``createTarget`` answered."""
        with self._locked():
            for entry in self.entries:
                if entry.get("marker") == marker:
                    entry["tid"] = tid
            self._write()

    def add_children(self, parent: str, tids: Sequence[str]) -> None:
        """Record popups (page descendants) of `parent` before they are closed."""
        with self._locked():
            if self.stem is None:
                return
            known = {e.get("tid") for e in self.entries}
            for tid in tids:
                if tid not in known:
                    self.entries.append(
                        {
                            "marker": None,
                            "tid": tid,
                            "parent": parent,
                            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                        }
                    )
            with contextlib.suppress(OSError):
                self._write()

    def drop(self, tids: Sequence[str], markers: Sequence[str] = ()) -> None:
        """Forget targets confirmed gone (and markers that never became one).

        Never raises: the deadline's watcher thread calls it too, so it waits
        at most LEDGER_LOCK_WAIT_S for the lock (a missed drop only leaves
        an entry a reaper re-checks).
        """
        gone, marks = set(tids), set(markers)
        with self._locked(LEDGER_LOCK_WAIT_S) as got:
            if not got or self.stem is None:
                return
            keep = [
                e
                for e in self.entries
                if e.get("tid") not in gone
                and not (e.get("tid") is None and e.get("marker") in marks)
            ]
            if len(keep) == len(self.entries):
                return
            self.entries = keep
            if keep:
                with contextlib.suppress(OSError):
                    self._write()
            else:
                self._close_if_empty()

    def tids(self) -> list[str]:
        """The target ids recorded right now."""
        with self._locked(LEDGER_LOCK_WAIT_S):
            return [str(e["tid"]) for e in self.entries if e.get("tid")]


# One ledger per (process, cache dir): a forked child or a test that moves
# CACHE_DIR gets its own, never its parent's.
_LEDGERS: dict[tuple[int, str], OwnedLedger] = {}
_LEDGERS_LOCK = threading.Lock()


def _owned_ledger(create: bool = True) -> OwnedLedger | None:
    """This process's owned-tab ledger (lazily created); None if absent and
    not `create`."""
    directory = _owned_dir()
    key = (os.getpid(), str(directory))
    with _LEDGERS_LOCK:
        ledger = _LEDGERS.get(key)
        if ledger is None and create:
            ledger = _LEDGERS[key] = OwnedLedger(directory)
        return ledger


def _ledger_forget(tids: Sequence[str]) -> None:
    """Drop `tids` from this process's ledger, if it has one (never raises)."""
    ledger = _owned_ledger(create=False)
    if ledger is not None and tids:
        ledger.drop(tids)


def _ledger_stems(directory: Path) -> list[str]:
    """Every ledger stem in `directory`: from data, lock and orphaned tmp files."""
    stems: set[str] = set()
    try:
        names = [p.name for p in directory.iterdir()]
    except OSError:
        return []
    for name in names:
        if name.startswith(".") and name.endswith(".tmp") and ".json." in name:
            stems.add(name[1:].split(".json.", 1)[0])
        elif name.endswith(".json") or name.endswith(".lock"):
            stems.add(name.rsplit(".", 1)[0])
    return sorted(s for s in stems if s and not s.startswith("."))


def _stem_pid(stem: str) -> int | None:
    head = stem.split("-", 1)[0]
    return int(head) if head.isdigit() and int(head) > 0 else None


def _ledger_pid_state(path: Path) -> str:
    """The pid half of `_owner_state` for the ledger data at `path`."""
    rec: dict | None = {}
    if path.exists():
        rec = _read_json_dict(path)
        if rec is None:
            return "unknown"
    pid = rec.get("pid") if rec else _stem_pid(path.name[: -len(".json")])
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return "unknown"
    if not _pid_alive(pid):
        return "dead"
    current = _proc_lstart(pid)
    want = rec.get("pid_start_time") if rec else None
    if current is None or not want:
        return "unknown"  # `ps` failed, or the start time was never known
    return "live" if current == want else "dead"


def _owner_state(path: Path) -> str:
    """``live`` / ``dead`` / ``unknown`` for the ledger whose data is `path`.

    Live: the owner's flock on the sidecar ``.lock`` is held — whatever `ps`
    says — or its pid runs with the recorded start time. Dead: the flock is
    free and the pid is gone or reused. Unknown: anything unreadable (``ps``
    failed, garbage data) — never reaped. Read-only: a probe lock is dropped
    again at once.
    """
    lock = path.with_suffix(".lock")
    try:
        fd = os.open(str(lock), os.O_RDONLY)
    except FileNotFoundError:
        fd = None
    except OSError:
        return "unknown"
    if fd is not None:
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError:
                return "live"
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    return _ledger_pid_state(path)


def _target_snapshot(port: int, budget_s: float = 3.0) -> list[dict] | None:
    """One snapshot of the browser's targets: ``[{targetId, type, url,
    openerId}]`` from ``Target.getTargets`` (raw CDP) — or, when that cannot be
    read, from ``/json/list`` without opener ids. None when neither answers."""
    ws_url = _browser_ws_url(port, timeout=min(2.0, budget_s))
    if ws_url is not None:
        res = _cdp_ws_call(ws_url, "Target.getTargets", {}, budget_s)
        infos = (res.result or {}).get("targetInfos") if res.status == "ok" else None
        if isinstance(infos, list) and not res.error:
            return [i for i in infos if isinstance(i, dict)]
    listing = _cdp_get(port, "/json/list", timeout=min(2.0, budget_s))
    if not isinstance(listing, list):
        return None
    return [
        {"targetId": t.get("id"), "type": t.get("type"), "url": t.get("url")}
        for t in listing
        if isinstance(t, dict)
    ]


def _page_descendants(
    infos: Sequence[dict], roots: Sequence[str]
) -> list[tuple[str, str, int]]:
    """``(tid, parent, depth)`` of every PAGE target opened, transitively, by
    one of `roots` (``openerId``); iframes/workers are never part of it."""
    depth = {r: 0 for r in roots}
    found: list[tuple[str, str, int]] = []
    changed = True
    while changed:
        changed = False
        for info in infos:
            tid, opener = info.get("targetId"), info.get("openerId")
            if info.get("type") != "page" or not isinstance(tid, str) or not tid:
                continue
            if tid in depth or not isinstance(opener, str) or opener not in depth:
                continue
            depth[tid] = depth[opener] + 1
            found.append((tid, opener, depth[tid]))
            changed = True
    return found


def _leaves_first(infos: Sequence[dict], tids: Sequence[str]) -> list[str]:
    """Close order for `tids` and their page descendants: deepest first.

    The depth is the length of the ``openerId`` chain WITHIN the set, so the
    order holds also when popups are already recorded next to their opener
    (a reaper's second pass). Ties keep their order; roots go last.
    """
    members = list(
        dict.fromkeys([*tids, *(k for k, _p, _d in _page_descendants(infos, tids))])
    )
    inside = set(members)
    opener = {
        i.get("targetId"): i.get("openerId") for i in infos if isinstance(i, dict)
    }

    def depth(tid: str) -> int:
        seen: set[str] = set()
        while opener.get(tid) in inside and tid not in seen:
            seen.add(tid)
            tid = str(opener[tid])
        return len(seen)

    return sorted(members, key=lambda t: -depth(t))


def _marker_target(port: int, marker: str) -> str | None:
    """The target id listed on exactly `marker`'s URL, or None."""
    url = _owned_marker_url(marker)
    for info in _target_snapshot(port) or []:
        if info.get("url") == url and isinstance(info.get("targetId"), str):
            return str(info["targetId"])
    return None


@contextlib.contextmanager
def _owned_background_page(
    port: int, *, prepare: Callable[[Any], object] | None = None
) -> Iterator[Any]:
    """A fresh BACKGROUND tab this process owns, adopted by Playwright (tp#845).

    In order: register (a guided login's record refuses with SystemExit 75
    here — before anything is sent to the browser) → ledger entry with a
    random marker → raw ``Target.createTarget {url: about:blank#owned-<marker>,
    background: true}`` in the DEFAULT browser context (so the tab sees the
    profile's cookies and storage) → bind the target id → attach and adopt
    the tab by id → ``prepare(page)`` → yield the page, still on its marker
    URL (callers navigate only after this). No body deadline: a human login
    may wait in it. On every exit: one ``Target.getTargets`` snapshot, its
    page descendants (popups, via ``openerId``) recorded, then everything
    closed leaves-first over raw CDP (`_close_owned_targets`, never
    ``page.close()``); only confirmed-gone ids leave the ledger. Raises
    `OwnedTabError` when the tab cannot be recorded, created or adopted.
    """
    _require_up(port)  # exit 1 down / 76 unresponsive (tp#3206)
    release = _registry_register("browser.py", _purpose(), port)
    tid: str | None = None
    marker = _new_owned_marker()
    ledger = _owned_ledger()
    assert ledger is not None
    dl = _active_deadline()
    pw: Any = None
    browser: Any = None
    try:
        _ensure_page_target(port)  # zero tabs: createTarget may open a window
        tid, lost_reply = _create_owned_target(port, marker, ledger)
        if dl is not None:
            dl.add_owned(tid)
        try:
            ledger.bind(marker, tid)
        except OSError as exc:  # the finally still closes it (by its id)
            raise OwnedTabError(f"cannot record the owned tab: {exc}") from None
        if lost_reply:  # bound, so the finally closes it — never used
            raise OwnedTabError("Target.createTarget did not answer in time")
        _deadline_step("bg:adopt")
        pw, browser = _connect(port)
        page = _page_by_target(browser, tid)
        if page is None:
            raise OwnedTabError("could not adopt the new background tab")
        if prepare is not None:
            _deadline_step("bg:prepare")
            prepare(page)
        yield page
    finally:
        _deadline_step("bg:close")
        with contextlib.suppress(Exception):
            _close_owned_tab(port, tid, marker, ledger, dl)
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()  # detaches CDP; the real browser keeps running
        if pw is not None:
            with contextlib.suppress(Exception):
                pw.stop()
        release()


def _create_owned_target(
    port: int, marker: str, ledger: OwnedLedger
) -> tuple[str, bool]:
    """Phase 1 + create: the ledger entry, then ``Target.createTarget`` on the
    marker URL → ``(tid, lost_reply)``. A lost reply is recovered by the marker
    — looked for up to OWNED_CREATE_POLL_S, a slow browser lists it late —
    (``lost_reply`` True: the caller binds and closes that tab, never uses it);
    no tab by then → the entry is dropped and `OwnedTabError` raised. A tab
    that appears even later carries a v2 marker naming this process, so the
    orphan-marker rule of `_reap_owned` closes it once this process is gone
    (tp#1759; no entry is kept pending)."""
    _deadline_step("bg:ledger")
    try:
        ledger.pending(marker)
    except OSError as exc:
        raise OwnedTabError(f"cannot record the owned tab: {exc}") from None
    _deadline_step("bg:create")
    ws_url = _browser_ws_url(port)
    url = _owned_marker_url(marker)
    tid = (
        _cdp_create_background_target(ws_url, url, OWNED_CREATE_BUDGET_S)
        if ws_url
        else None
    )
    if tid is not None:
        return tid, False
    # Created after all, reply lost? (No websocket: nothing was ever sent.)
    stop = time.monotonic() + (OWNED_CREATE_POLL_S if ws_url else 0.0)
    while True:
        tid = _marker_target(port, marker)
        if tid is not None or time.monotonic() >= stop:
            break
        time.sleep(0.25)
    if tid is None:
        ledger.drop([], markers=[marker])
        if not ws_url:
            # No browser websocket: carry the liveness verdict (tp#3206 B2) —
            # down / unresponsive exit here (SystemExit passes
            # `_background_page_run`; the caller's finally still cleans up).
            _require_up(port)
        raise OwnedTabError("could not create a background tab")
    return tid, True


def _close_owned_tab(
    port: int,
    tid: str | None,
    marker: str,
    ledger: OwnedLedger,
    dl: "LoginDeadline | None",
) -> None:
    """`_owned_background_page`'s cleanup: popups recorded, all closed
    leaves-first, confirmed-gone ids dropped (the rest stay owned)."""
    if tid is None:
        return
    infos = _target_snapshot(port) or []
    for kid, parent, _depth in _page_descendants(infos, [tid]):
        ledger.add_children(parent, [kid])
        if dl is not None:
            dl.add_owned(kid)
    gone, _confirmed = _close_owned_targets(
        port,
        _leaves_first(infos, [tid]),
        budget_s=DEADLINE_CLEANUP_S,
        journal_event="owned_tab",
    )
    ledger.drop(gone, markers=[marker] if tid in gone else [])
    if dl is not None:
        for gid in gone:
            dl.drop_owned(gid)  # else the command's final cleanup retries


# --- reaping the tabs of dead owners -------------------------------------------


@dataclass
class OrphanReport:
    """What the orphan-marker rule of one `_reap_owned` pass did (tp#1759).

    ``closed`` / ``would`` / ``failed`` hold `_orphan_label` strings; ``error``
    = why the rule stopped (fail closed); ``warnings`` = what it could not
    record (the pass went on)."""

    closed: list[str] = dataclasses.field(default_factory=list)
    would: list[str] = dataclasses.field(default_factory=list)
    failed: list[str] = dataclasses.field(default_factory=list)
    error: str | None = None
    warnings: list[str] = dataclasses.field(default_factory=list)


@dataclass
class ReapReport:
    """What one `_reap_owned` pass did (or, dry run, would do)."""

    busy: bool = False
    owners: list[str] = dataclasses.field(default_factory=list)
    closed: list[str] = dataclasses.field(default_factory=list)
    left: list[str] = dataclasses.field(default_factory=list)
    would_close: list[str] = dataclasses.field(default_factory=list)
    skipped: dict[str, str] = dataclasses.field(default_factory=dict)
    orphans: OrphanReport = dataclasses.field(default_factory=OrphanReport)


@dataclass
class _Claim:
    """A dead owner's ledger, claimed by this reaper (its lock fd held)."""

    stem: str
    fd: int
    rec: dict


def _claim_ledger(directory: Path, stem: str) -> "_Claim | str":
    """Claim `stem` iff its owner is proven dead; else its state (or "gone").

    The claim is a non-blocking flock on the ledger's ``.lock``, KEPT until
    the reaper is done — a second reaper (or a killed one's successor) can
    claim the ledger only once this one let go.
    """
    lock = directory / f"{stem}.lock"
    created = False
    try:
        fd = os.open(str(lock), os.O_RDWR)
    except FileNotFoundError:
        # Only a reaper deletes a lock (data first): what is left (data or
        # temp files) belongs to a dead owner's ledger — claim it by a new lock.
        try:
            fd = os.open(str(lock), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
        except OSError:
            return "gone"
    except OSError:
        return "unknown"
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return "live"
    try:
        here, held = os.stat(str(lock)), os.fstat(fd)
        same = (here.st_dev, here.st_ino) == (held.st_dev, held.st_ino)
    except OSError:
        same = False
    state = _ledger_pid_state(directory / f"{stem}.json") if same else "gone"
    if state != "dead":
        if created:
            with contextlib.suppress(OSError):
                lock.unlink()
        os.close(fd)  # drops the probe lock
        return state
    rec = _read_json_dict(directory / f"{stem}.json") or {}
    return _Claim(stem, fd, rec)


def _claim_entries(claim: _Claim) -> list[dict]:
    return _ledger_entries(claim.rec)


def _ledger_entries(rec: dict) -> list[dict]:
    """The dict entries of a ledger record (anything else ignored)."""
    entries = rec.get("entries")
    return (
        [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
    )


def _claim_write(directory: Path, claim: _Claim, entries: list[dict]) -> None:
    """Persist a claimed ledger's entries — or delete it when none are left."""
    if entries:
        _json_write_atomic(
            directory / f"{claim.stem}.json", {**claim.rec, "entries": entries}
        )
        return
    for path in directory.glob(f".{claim.stem}.json.*.tmp"):
        with contextlib.suppress(OSError):
            path.unlink()
    for suffix in (".json", ".lock"):
        with contextlib.suppress(OSError):
            (directory / f"{claim.stem}{suffix}").unlink(missing_ok=True)


def _owned_targets(
    port: int,
    stem: str,
    entries: list[dict],
    snapshot: list[dict] | None,
    *,
    report: ReapReport,
) -> tuple[list[dict], list[str]] | None:
    """A dead owner's ledger `entries` → ``(entries, order)``: phase-1 markers
    resolved to their tab, its pages' descendants appended, and the ids to
    close, leaves first. Shared by the real pass and the dry-run preview.

    None when the tabs cannot be seen (no `snapshot` while the port still
    answers): every entry then goes to ``report.left`` — touch nothing. A
    refusing port means the browser is down: every tab of it is gone.
    """
    if snapshot is None:
        if not _port_refuses(port, 1.0):  # cannot see the tabs: touch nothing
            report.left += [
                f"{stem}:{e.get('tid') or e.get('marker')}" for e in entries
            ]
            return None
        snapshot = []  # the browser is down: every tab of it is gone
    by_url = {str(i.get("url")): i.get("targetId") for i in snapshot}
    for entry in entries:  # phase-1 entries: resolve by their exact marker URL
        if not entry.get("tid") and entry.get("marker"):
            tid = by_url.get(_owned_marker_url(str(entry["marker"])))
            if isinstance(tid, str) and tid:
                entry["tid"] = tid
    listed = {i.get("targetId") for i in snapshot}
    roots = [str(e["tid"]) for e in entries if e.get("tid") in listed]
    kids = _page_descendants(snapshot, roots)
    known = {e.get("tid") for e in entries}
    entries += [
        {"marker": None, "tid": kid, "parent": parent, "created": None}
        for kid, parent, _d in kids
        if kid not in known
    ]
    return entries, _leaves_first(snapshot, roots)


def _reap_claim(
    port: int,
    directory: Path,
    claim: _Claim,
    snapshot: list[dict] | None,
    *,
    report: ReapReport,
) -> None:
    """Close one dead owner's tabs (descendants first), keep what stays open."""
    targets = _owned_targets(
        port, claim.stem, _claim_entries(claim), snapshot, report=report
    )
    if targets is None:
        return
    entries, order = targets
    if order:
        _claim_write(directory, claim, entries)  # descendants on record first
        gone, _confirmed = _close_owned_targets(
            port, order, budget_s=REAP_CLOSE_BUDGET_S, journal_event=None
        )
    else:
        gone = []
    remaining = [
        e for e in entries if e.get("tid") in order and e.get("tid") not in gone
    ]
    _claim_write(directory, claim, remaining)
    report.closed += gone
    report.left += [str(e["tid"]) for e in remaining]
    _journal(
        "reap_owned",
        owner=claim.stem,
        closed=len(gone),
        left=len(remaining),
    )


def _is_blank_page_url(url: object) -> bool:
    """True for a RAW URL that is exactly a blank page (`BLANK_PAGE_URLS`)."""
    return isinstance(url, str) and url in BLANK_PAGE_URLS and not _is_owned_marker(url)


def _ledger_refs(directory: Path) -> tuple[set[str], set[str]] | None:
    """``(markers, tids)`` every ledger file in `directory` names — data and
    ``.<stem>.json.*.tmp`` files, whatever the owner's state; None when the
    directory or a file cannot be read (the orphan rule then stops)."""
    if not directory.exists():
        return set(), set()
    try:
        names = sorted(p.name for p in directory.iterdir())  # tmp files first
    except OSError:
        return None
    markers: set[str] = set()
    tids: set[str] = set()
    for name in names:
        tmp = name.startswith(".") and name.endswith(".tmp") and ".json." in name
        if not tmp and not (name.endswith(".json") and not name.startswith(".")):
            continue
        path = directory / name
        rec = _read_json_dict(path)
        if rec is None:
            if not path.exists():
                continue  # renamed or deleted meanwhile (read in its new place)
            return None
        entries = rec.get("entries") or []
        if not isinstance(entries, list):
            return None
        for entry in entries:
            if not isinstance(entry, dict):
                return None
            marker, tid = entry.get("marker"), entry.get("tid")
            if isinstance(marker, str) and marker:
                markers.add(marker)
            if isinstance(tid, str) and tid:
                tids.add(tid)
    return markers, tids


def _tabstate_observe_reapable(state: dict, pages: Sequence[dict], now: float) -> bool:
    """Record ``first_seen`` / ``url_h`` of every marker and blank page in
    `state` (in place): ``setdefault`` only — no pruning, never ``opener`` /
    ``created`` / ``via``. True when something was added."""
    changed = False
    for info in pages:
        tid, url = info.get("targetId"), info.get("url")
        if not isinstance(tid, str) or not tid:
            continue
        if not (_is_owned_marker(url) or _is_blank_page_url(url)):
            continue
        entry = state["targets"].setdefault(tid, {})
        for key, value in (("first_seen", now), ("url_h", _url_hash(url))):
            if key not in entry:
                entry[key] = value
                changed = True
    return changed


def _reap_observe(
    snapshot: Sequence[dict], orphans: OrphanReport, *, dry_run: bool
) -> dict:
    """The observation pass (tp#1759): marker and blank pages age in tabs.json
    whatever the gate or the unknown clients say (so they age even while
    `reap-idle` is skipped). Dry run: on a copy, nothing written. The state
    it read (empty when unusable: then no legacy marker is old enough)."""
    pages = [i for i in snapshot if i.get("type") == "page"]
    now = time.time()
    try:
        if dry_run:
            state = copy.deepcopy(_tabstate_read())
            _tabstate_observe_reapable(state, pages, now)
            return state
        with _tabstate_locked():
            state = _tabstate_read()
            if _tabstate_observe_reapable(state, pages, now):
                _json_write_atomic(_tabstate_path(), state)
            return state
    except (TabStateError, OSError) as exc:
        orphans.warnings.append(f"tab state not updated: {exc}")
        return _tabstate_empty()


def _orphan_markers(
    snapshot: Sequence[dict],
    ledger_refs: tuple[set[str], set[str]],
    observed: dict,
    now: float,
    pid_state: Callable[[str], str],
) -> list[tuple[dict, str]]:
    """The orphan marker pages to close → ``[(info, kind)]`` (pure).

    A page exactly on a recognised marker URL that no ledger names (by marker
    or tid). ``v2``: its owner (`pid_state`) is ``dead``. ``legacy``: tabs.json
    (`observed`: its ``targets``) first saw it ≥ ORPHAN_MARKER_GRACE_S ago.
    Never so many that no page is left (tp#317)."""
    markers, tids = ledger_refs
    raw = observed.get("targets")
    targets: dict = raw if isinstance(raw, dict) else {}
    pages = [i for i in snapshot if i.get("type") == "page"]
    found: list[tuple[dict, str]] = []
    for info in pages:
        tid, marker = info.get("targetId"), _marker_of_url(info.get("url"))
        if not isinstance(tid, str) or not tid or marker is None:
            continue
        if marker in markers or tid in tids:
            continue
        if _marker_owner(marker) is not None:
            if pid_state(marker) == "dead":
                found.append((info, "v2"))
            continue
        seen = (targets.get(tid) or {}).get("first_seen")
        if (
            isinstance(seen, (int, float))
            and not isinstance(seen, bool)
            and now - seen >= ORPHAN_MARKER_GRACE_S
        ):
            found.append((info, "legacy"))
    return found[: max(0, len(pages) - 1)]


def _tabstate_forget(tid: str, state: dict) -> None:
    """Drop `tid`'s tabs.json entry (in place)."""
    state["targets"].pop(tid, None)


def _orphan_label(info: dict, kind: str) -> str:
    return f"orphan marker ({kind}) {_id8(info.get('targetId'))}"


def _reap_orphan_markers(
    port: int,
    snapshot: Sequence[dict],
    refs: tuple[set[str], set[str]] | None,
    orphans: OrphanReport,
    dry_run: bool,
) -> None:
    """The observation pass, then: close the orphan marker pages
    (`_orphan_markers`), each after a fresh snapshot shows it still on its
    exact marker URL and more than one page; all within
    ORPHAN_CLOSE_BUDGET_S. Journal: ``orphan_marker``."""
    observed = _reap_observe(snapshot, orphans, dry_run=dry_run)
    if refs is None:
        orphans.error = "an owned-tab ledger is unreadable — closed no orphan marker"
        return
    states: dict[str, str] = {}

    def pid_state(marker: str) -> str:
        if marker not in states:
            states[marker] = _marker_owner_state(marker)
        return states[marker]

    cands = _orphan_markers(snapshot, refs, observed, time.time(), pid_state)
    if dry_run:
        orphans.would += [_orphan_label(info, kind) for info, kind in cands]
        return
    deadline = time.monotonic() + ORPHAN_CLOSE_BUDGET_S
    for info, kind in cands:
        tid, label = str(info.get("targetId")), _orphan_label(info, kind)
        left = deadline - time.monotonic()
        fresh = _target_snapshot(port, budget_s=min(3.0, left)) if left > 0 else None
        if fresh is None:
            orphans.failed.append(label)
            continue
        pages = [i for i in fresh if i.get("type") == "page"]
        cur = next((p for p in pages if p.get("targetId") == tid), None)
        if cur is None or cur.get("url") != info.get("url") or len(pages) <= 1:
            continue  # gone, navigated, or the last page: leave it
        if not _cdp_close_target(
            port, tid, max(0.1, min(2.0, deadline - time.monotonic()))
        ):
            orphans.failed.append(label)
            continue
        orphans.closed.append(label)
        owner = _marker_owner(str(_marker_of_url(info.get("url"))))
        _journal(
            "orphan_marker",
            target=_id8(tid),
            kind=kind,
            owner_pid=owner[0] if owner else None,
        )
        _tabstate_try(functools.partial(_tabstate_forget, tid), "orphan marker closed")


# --- blank trim (tp#1759) ----------------------------------------------------------

# Blank pages beyond one are closed once idle this long; one budget per pass.
BLANK_GRACE_S = 1800.0
BLANK_CLOSE_BUDGET_S = 5.0
NTP_URL = "chrome://newtab/"


@dataclass
class BlankTrimRun:
    """What one `_blank_trim_pass` decided and did (labels, origins only)."""

    closed: list[str] = dataclasses.field(default_factory=list)
    would: list[str] = dataclasses.field(default_factory=list)
    failed: list[str] = dataclasses.field(default_factory=list)
    error: str | None = None
    restricted: bool = False
    warnings: list[str] = dataclasses.field(default_factory=list)


def _blank_extras(
    pages: Sequence[dict],
    state: dict,
    owned: set[str],
    restricted: bool,
    now: float,
) -> list[dict]:
    """The blank pages to close (pure): all blanks beyond ONE, idle ≥
    BLANK_GRACE_S. Never a tab a ledger names (`owned`), a pinned one, the
    last page. `restricted` (unknown CDP clients, or lsof missing or failed): only the NTP
    and the startup blank (``via: "startup"``) may go. The survivor is a
    blank that stays anyway, else ``about:blank`` before the NTP, the oldest."""
    targets = state["targets"]
    pool: list[tuple[dict, dict, bool, float]] = []
    for info in pages:
        tid, url = str(info.get("targetId") or ""), info.get("url")
        if not tid or not _is_blank_page_url(url) or tid in owned:
            continue
        entry = targets.get(tid) or {}
        closable = not _tab_pinned(state, tid, url) and (
            not restricted or url == NTP_URL or entry.get("via") == "startup"
        )
        borns = [
            v
            for k in ("created", "first_seen")
            if isinstance(v := entry.get(k), (int, float)) and not isinstance(v, bool)
        ]
        pool.append((info, entry, closable, min(borns) if borns else now))
    pool.sort(key=lambda p: (p[2], p[0].get("url") != "about:blank", p[3]))
    out = []
    for info, entry, closable, _born in pool[1:]:
        idle = _tab_idle_s(entry, now)
        if closable and idle is not None and idle >= BLANK_GRACE_S:
            out.append(info)
    return out[: max(0, len(pages) - 1)]


def _blank_close_one(port: int, info: dict, left: float) -> bool | None:
    """Close `info` after a fresh re-check under the state lock: True closed,
    None spared (gone, navigated, the last page), False failed."""
    tid = str(info.get("targetId"))
    with _tabstate_locked():
        fresh = _target_infos(port, budget_s=max(0.1, min(3.0, left)))
        if fresh is None:
            return False
        pages = [i for i in fresh if i.get("type") == "page"]
        cur = next((p for p in pages if p.get("targetId") == tid), None)
        if cur is None or cur.get("url") != info.get("url") or len(pages) <= 1:
            return None
        if not _cdp_close_target(port, tid, max(0.1, min(2.0, left))):
            return False
        state = _tabstate_read()
        state["targets"].pop(tid, None)
        _json_write_atomic(_tabstate_path(), state)
    return True


def _blank_trim_pass(port: int, *, dry_run: bool) -> BlankTrimRun:
    """One blank-trim pass over this instance (the caller coordinates)."""
    run = BlankTrimRun()
    infos = _target_infos(port)
    if infos is None:
        run.error = "could not read the target list — trimmed nothing"
        return run
    owned = _owned_ledger_tids(infos)
    if owned is None:
        run.error = "an owned-tab ledger is unreadable — trimmed nothing"
        return run
    unknown = _unknown_cdp_clients(port, prune_stale=not dry_run)
    run.restricted = unknown is None or bool(unknown)
    observed = OrphanReport()
    state = _reap_observe(infos, observed, dry_run=dry_run)
    run.warnings += observed.warnings
    pages = [i for i in infos if i.get("type") == "page"]
    extras = _blank_extras(pages, state, owned, run.restricted, time.time())
    labels = {
        str(i.get("targetId")): _target_label(
            i.get("url"), i.get("title"), i.get("targetId")
        )
        for i in extras
    }
    if dry_run:
        run.would += labels.values()
        return run
    deadline = time.monotonic() + BLANK_CLOSE_BUDGET_S
    for info in extras:
        tid = str(info.get("targetId"))
        left = deadline - time.monotonic()
        try:
            done = _blank_close_one(port, info, left) if left > 0 else False
        except (TabStateError, OSError):
            done = False
        if done is False:
            run.failed.append(labels[tid])
        elif done:
            run.closed.append(labels[tid])
            _journal("blank_trimmed", target=_id8(tid), restricted=run.restricted)
    return run


def _tabstate_record_startup(port: int, wait_s: float = 2.0) -> None:
    """Best effort, right after a launch: the start page(s) — blank — go into
    tabs.json as ``via: "startup"`` (proves no ownership: `_opened_by_caller`
    wants ``via == "open"``), so a restricted blank trim may close them."""
    stop = time.monotonic() + wait_s
    while True:
        infos = _target_infos(port, budget_s=1.0) or []
        pages = [
            i
            for i in infos
            if i.get("type") == "page"
            and _is_blank_page_url(i.get("url"))
            and isinstance(i.get("targetId"), str)
        ]
        if pages or time.monotonic() >= stop:
            break
        time.sleep(0.2)
    if not pages:
        return
    now = time.time()

    def edit(state: dict) -> None:
        for info in pages:
            entry = state["targets"].setdefault(str(info["targetId"]), {})
            if entry.get("via"):
                continue
            entry.update(
                created=now,
                via="startup",
                first_seen=entry.get("first_seen", now),
                url_h=_url_hash(info.get("url")),
            )

    _tabstate_try(edit, "startup page")


# --- MCP orphans (tp#1759) ---------------------------------------------------------

# A Playwright MCP server on THIS instance's CDP port whose parent died (its top
# npm/node process re-parented to launchd, ppid 1) is killed: SIGTERM, up to
# MCP_TERM_WAIT_S, then SIGKILL — all within MCP_REAP_BUDGET_S. From the timer
# (`reap`) only, never from the `reap -o` after `up`.
MCP_REAP_BUDGET_S = 5.0
MCP_TERM_WAIT_S = 3.0
MCP_PS_TIMEOUT_S = 3.0
_MCP_NAME_RE = re.compile(r"@playwright/mcp|playwright-mcp")
_MCP_ENDPOINT_RE = re.compile(
    r"--cdp-endpoint(?:=|\s+)(?:https?|wss?)://(?:localhost|127\.0\.0\.1):(\d+)"
    r"(?=[/\s]|$)"
)
_MCP_LAUNCHERS = frozenset({"npm", "npx", "node"})


class PsRow(NamedTuple):
    """One process of a ``ps -axo pid,ppid,lstart,command`` snapshot."""

    pid: int
    ppid: int
    lstart: str
    command: str


@dataclass
class McpReapRun:
    """What one `_mcp_reap_pass` decided and did (pids only — an MCP's command
    line can carry its environment, so it is never printed)."""

    killed: list[str] = dataclasses.field(default_factory=list)
    would: list[str] = dataclasses.field(default_factory=list)
    failed: list[str] = dataclasses.field(default_factory=list)
    error: str | None = None


def _ws_norm(text: str) -> str:
    """`text` with every whitespace run collapsed (``lstart`` pads the day)."""
    return " ".join(text.split())


def _ps_rows() -> list[PsRow] | None:
    """ONE ``ps -axo pid,ppid,lstart,command`` snapshot (``LC_ALL=C``,
    MCP_PS_TIMEOUT_S), or None when ``ps`` fails."""
    try:
        r = subprocess.run(
            [
                "ps",
                "-axww",
                "-o",
                "pid=",
                "-o",
                "ppid=",
                "-o",
                "lstart=",
                "-o",
                "command=",
            ],
            capture_output=True,
            text=True,
            timeout=MCP_PS_TIMEOUT_S,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    rows: list[PsRow] = []
    for line in str(r.stdout or "").splitlines():
        parts = line.split(None, 7)
        if len(parts) == 8 and parts[0].isdigit() and parts[1].isdigit():
            rows.append(
                PsRow(int(parts[0]), int(parts[1]), " ".join(parts[2:7]), parts[7])
            )
    return rows


def _is_mcp_for_port(command: str, port: int) -> bool:
    """True when `command` is a npm/npx/node Playwright MCP process whose
    ``--cdp-endpoint`` is this instance's port on ``localhost``/``127.0.0.1``."""
    words = command.split(None, 1)
    if not words or os.path.basename(words[0]) not in _MCP_LAUNCHERS:
        return False
    if not _MCP_NAME_RE.search(command):
        return False
    return any(int(p) == port for p in _MCP_ENDPOINT_RE.findall(command))


def _mcp_orphans(ps_rows: Sequence[PsRow], port: int) -> list[list[PsRow]]:
    """The orphaned Playwright MCP groups on `port` (pure): ``[[top, *descendants]]``.

    Only processes `_is_mcp_for_port` matches take part; each is grouped under
    its top matching ancestor. The ONLY orphan criterion: that top process has
    ppid 1 — a live parent of any name spares the whole group."""
    mcp = {r.pid: r for r in ps_rows if _is_mcp_for_port(r.command, port)}

    def top_of(row: PsRow) -> PsRow:
        seen = {row.pid}
        while row.ppid in mcp and row.ppid not in seen:
            row = mcp[row.ppid]
            seen.add(row.pid)
        return row

    def depth(row: PsRow) -> int:
        n, seen = 0, {row.pid}
        while row.ppid in mcp and row.ppid not in seen:
            row = mcp[row.ppid]
            seen.add(row.pid)
            n += 1
        return n

    groups: dict[int, list[PsRow]] = {}
    for row in mcp.values():
        groups.setdefault(top_of(row).pid, []).append(row)
    out = []
    for top_pid in sorted(groups):
        top = mcp[top_pid]
        if top.ppid != 1:
            continue
        rest = sorted((r for r in groups[top_pid] if r.pid != top_pid), key=depth)
        out.append([top, *rest])
    return out


def _mcp_label(group: Sequence[PsRow]) -> str:
    extra = f" (+{len(group) - 1} child)" if len(group) > 1 else ""
    return f"orphaned playwright-mcp pid {group[0].pid}{extra}"


def _same_process(row: PsRow) -> bool:
    """`row`'s pid still runs the process the snapshot saw (same raw lstart)."""
    cur = _proc_lstart(row.pid)
    return cur is not None and _ws_norm(cur) == _ws_norm(row.lstart)


def _signal_same(row: PsRow, sig: int) -> bool | None:
    """Send `sig` to `row` after the pid + lstart re-check: True sent, None
    gone (or the pid now names another process), False refused."""
    if not _same_process(row):
        return None
    try:
        os.kill(row.pid, sig)
    except ProcessLookupError:
        return None
    except OSError:
        return False
    return True


def _mcp_kill_groups(groups: Sequence[Sequence[PsRow]], run: McpReapRun) -> None:
    """SIGTERM every process of `groups`, wait up to MCP_TERM_WAIT_S, SIGKILL
    the survivors — each signal after a pid + lstart re-check; all within
    MCP_REAP_BUDGET_S. Journal: ``mcp_orphan_killed``."""
    deadline = time.monotonic() + MCP_REAP_BUDGET_S
    refused: set[int] = set()
    for group in groups:
        for row in group:
            if _signal_same(row, signal.SIGTERM) is False:
                refused.add(row.pid)
    alive = [r for g in groups for r in g if r.pid not in refused]
    term_stop = min(deadline, time.monotonic() + MCP_TERM_WAIT_S)
    while alive and time.monotonic() < term_stop:
        time.sleep(0.1)
        alive = [r for r in alive if _same_process(r)]
    killed: set[int] = set()
    for row in alive:
        if _signal_same(row, signal.SIGKILL):
            killed.add(row.pid)
    while alive and time.monotonic() < deadline:
        alive = [r for r in alive if _same_process(r)]
        if alive:
            time.sleep(0.1)
    left = refused | {r.pid for r in alive}
    for group in groups:
        label = _mcp_label(group)
        if any(r.pid in left for r in group):
            run.failed.append(label)
            continue
        run.killed.append(label)
        _journal(
            "mcp_orphan_killed",
            pids=",".join(str(r.pid) for r in group),
            sigkill=any(r.pid in killed for r in group),
        )


def _mcp_reap_pass(port: int, *, dry_run: bool) -> McpReapRun:
    """Kill this instance's orphaned Playwright MCP servers (`_mcp_orphans`);
    dry run: only the ``would`` list."""
    run = McpReapRun()
    rows = _ps_rows()
    if rows is None:
        run.error = "the process list is unreadable (ps) — killed nothing"
        return run
    groups = _mcp_orphans(rows, port)
    if dry_run:
        run.would += [_mcp_label(g) for g in groups]
        return run
    if groups:
        _mcp_kill_groups(groups, run)
    return run


def _reap_owned(
    port: int, *, dry_run: bool = False, coordinated: bool = True
) -> ReapReport:
    """Close the tabs of proven-DEAD owners' ledgers, then the orphan marker
    tabs no ledger names (tp#1759); the report.

    `coordinated` = the caller already holds the coordination this needs (the
    guided-login transaction: record + interaction lease; the watchdog: the
    gate exclusively). Otherwise (`reap-owned`) it registers first — a foreign
    guided login refuses with 75 — and takes the interaction lease. Either way
    a global non-blocking reaper lock makes a concurrent pass a no-op
    (``busy``). A dry run needs no coordination: it
    is a pure read (`_reap_owned_preview`) that creates, keeps and deletes no
    lock, ledger or registry file. Never called from `_preflight` or `status`.
    """
    if dry_run:
        return _reap_owned_preview(port)
    if not coordinated:
        release = _registry_register("browser.py", _purpose(), port)
        try:
            with _interaction_lease("reap-owned"):
                return _reap_owned(port, coordinated=True)
        finally:
            release()
    report = ReapReport()
    directory = _owned_dir()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = CACHE_DIR / OWNED_REAPER_LOCK_NAME
    gate = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            report.busy = True
            return report
        claims: list[_Claim] = []
        try:
            for stem in _ledger_stems(directory) if directory.is_dir() else []:
                got = _claim_ledger(directory, stem)
                if isinstance(got, _Claim):
                    claims.append(got)
                    report.owners.append(stem)
                elif got != "gone":
                    report.skipped[stem] = got
            # One snapshot, THEN the ledger references (tp#1759): a marker tab
            # it lists had its pending entry on disk before it was created.
            snapshot = _target_snapshot(port)
            # (A dead owner's tabs are named by its ledger: never an orphan.)
            if snapshot is not None:
                refs = _ledger_refs(directory)
                _reap_orphan_markers(port, snapshot, refs, report.orphans, False)
            for claim in claims:
                _reap_claim(port, directory, claim, snapshot, report=report)
        finally:
            for claim in claims:
                with contextlib.suppress(OSError):
                    os.close(claim.fd)
    finally:
        os.close(gate)
    return report


def _reaper_gate_probe_free() -> bool:
    """True when no reaper holds the global ``owned-reaper.lock`` right now:
    one non-blocking SHARED try, released at once (a missing lock = free);
    creates and keeps nothing, never collides with another read-only probe."""
    try:
        fd = os.open(str(CACHE_DIR / OWNED_REAPER_LOCK_NAME), os.O_RDONLY)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError:
        return False
    else:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


def _reap_owned_preview(port: int) -> ReapReport:
    """`_reap_owned`'s dry run, a pure read (tp#3020): the reaper gate is only
    probed (`_reaper_gate_probe_free`; held → ``busy``), each ledger's state
    comes from `_owner_state` (a shared probe dropped at once, no claim), and
    the targets from the real pass's `_owned_targets`. Same order as the real
    pass: snapshot → ledger refs → orphan markers. Advisory: a real reaper
    may act meanwhile."""
    report = ReapReport()
    if not _reaper_gate_probe_free():
        report.busy = True
        return report
    directory = _owned_dir()
    dead: list[tuple[str, dict]] = []
    for stem in _ledger_stems(directory) if directory.is_dir() else []:
        state = _owner_state(directory / f"{stem}.json")
        if state == "dead":
            dead.append((stem, _read_json_dict(directory / f"{stem}.json") or {}))
            report.owners.append(stem)
        else:
            report.skipped[stem] = state
    snapshot = _target_snapshot(port)
    if snapshot is not None:
        refs = _ledger_refs(directory)
        _reap_orphan_markers(port, snapshot, refs, report.orphans, True)
    for stem, rec in dead:
        targets = _owned_targets(
            port, stem, _ledger_entries(rec), snapshot, report=report
        )
        if targets is not None:
            report.would_close += targets[1]
    return report


def _reap_quietly(port: int, why: str) -> None:
    """`_reap_owned` (coordinated) for the guided login and its watchdog: never
    raises (SystemExit included — a coordinated pass does not register), one
    line when it closed or left something."""
    try:
        report = _reap_owned(port, coordinated=True)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        print(f"⚠ reaping dead owners' tabs failed ({why}): {exc}", file=sys.stderr)
        return
    if report.closed or report.left or report.orphans.closed:
        print(
            f"ℹ️  closed {len(report.closed)} tab(s) of dead owner(s) ({why})"
            + (f"; {len(report.left)} still open" if report.left else "")
            + (
                f"; {len(report.orphans.closed)} orphan marker(s)"
                if report.orphans.closed
                else ""
            ),
            file=sys.stderr,
        )


def _reap_orphans_print(orphans: OrphanReport, *, dry_run: bool) -> bool:
    """`reap-owned`'s orphan-marker lines; True when the rule failed (exit 1)."""
    for warning in orphans.warnings:
        print(f"⚠ {warning}", file=sys.stderr)
    for label in orphans.would if dry_run else orphans.closed:
        print(f"would close: {label}" if dry_run else f"✓ closed {label}")
    for label in orphans.failed:
        print(f"❌ failed: {label}", file=sys.stderr)
    if orphans.error:
        print(f"❌ {orphans.error}", file=sys.stderr)
    return bool(orphans.error or orphans.failed)


def cmd_reap_owned(port: int, dry_run: bool = False) -> int:
    """`reap-owned`: close the tabs that crashed `browser.py` processes left.

    Also the orphan marker tabs no ledger names (tp#1759). Exit 0 when
    nothing of a dead owner is left open (also: another reaper is running,
    nothing to reap), 1 when a tab could not be closed (its ledger stays, to
    be reaped again) or a ledger is unreadable, 75 while a guided login owns
    the browser. Live and unknown owners are never touched. A dry run is a
    pure read (no registration, no lease, no file written); it still exits 75
    while a foreign guided login owns the browser, journaling nothing.
    """
    if dry_run:
        maint = _maint_live()
        if maint is not None and not _maint_owner():
            print(_maint_refusal(maint), file=sys.stderr)
            return BUSY_RC
    report = _reap_owned(port, dry_run=dry_run, coordinated=dry_run)
    if report.busy:
        print("✅ another reaper is running — nothing to do")
        return 0
    for stem, state in report.skipped.items():
        print(f"   {stem}: owner {state} — left alone")
    if dry_run:
        for tid in report.would_close:
            print(f"would close: {_id8(tid)}")
        failed = _reap_orphans_print(report.orphans, dry_run=True)
        print(
            f"✅ dry run: {len(report.owners)} dead owner(s), "
            f"{len(report.would_close)} tab(s) would be closed, "
            f"{len(report.orphans.would)} orphan marker(s)"
        )
        return 1 if failed else 0
    failed = _reap_orphans_print(report.orphans, dry_run=False)
    if report.left:
        print(
            f"❌ {len(report.left)} tab(s) of dead owners still open — retry "
            "`browser.py reap-owned` (journal: reap_owned)",
            file=sys.stderr,
        )
        return 1
    print(
        f"{'❌' if failed else '✅'} reaped {len(report.owners)} dead owner(s), "
        f"closed {len(report.closed)} tab(s) and "
        f"{len(report.orphans.closed)} orphan marker(s)"
    )
    return 1 if failed else 0


def _doctor_owned_ledgers(log: list[str]) -> None:
    """Doctor's read-only ledger line: dead/unknown owners are ⚠ (never closed)."""
    directory = _owned_dir()
    stems = _ledger_stems(directory) if directory.is_dir() else []
    states = {s: _owner_state(directory / f"{s}.json") for s in stems}
    bad = {s: st for s, st in states.items() if st != "live"}
    if not bad:
        _doctor_add(
            log,
            "ok",
            "owned-tab ledgers",
            f"{len(states)} live" if states else "none",
        )
        return
    listing = ", ".join(f"{s} ({st})" for s, st in sorted(bad.items()))
    _doctor_add(
        log,
        "warn",
        "owned-tab ledgers",
        f"{len(bad)} not live: {listing} — run `browser.py reap-owned`",
    )


def _doctor_reap_idle_stamp(log: list[str]) -> None:
    """Doctor's starved-reaper line (tp#3013 B3): the `reap` alarm as ⚠."""
    alarm = _reap_idle_starved()
    if alarm is None:
        _doctor_add(
            log,
            "ok",
            "reap-idle",
            "not starved (a pass or the browser start within 24 h)",
        )
    else:
        _doctor_add(log, "warn", "reap-idle", alarm)


def _doctor_access_team(log: list[str], port: int) -> None:
    """Doctor's Cloudflare Access line (tp#1466): a team-domain cookie in the
    shared jar is ❌ (it can open decide as Albert) — names and hosts only,
    read over raw CDP (``Storage.getCookies``, never a value printed); an
    unreadable jar is ⚠. The team domain's source is shown either way."""
    team, src = _access_team.configured_team_domain()
    where = (
        f"team domain {team} ({src})" if team else f"team domain not configured: {src}"
    )
    rule = f"*.{_access_team.ACCESS_TEAM_PARENT} always dropped; {where}"
    ws_url = _browser_ws_url(port)
    res = _cdp_ws_call(ws_url, "Storage.getCookies", {}, 5.0) if ws_url else None
    if res is None or res.status != "ok" or res.error:
        why = "no browser websocket" if res is None else res.error or res.status
        _doctor_add(
            log, "warn", "access team cookies", f"jar unreadable ({why}); {rule}"
        )
        return
    raw = res.result.get("cookies") if isinstance(res.result, dict) else None
    labels = _access_team.team_cookie_labels(
        [c for c in raw or [] if isinstance(c, dict)], team
    )
    if not labels:
        _doctor_add(log, "ok", "access team cookies", f"none ({rule})")
        return
    _doctor_add(
        log,
        "fail",
        "access team cookies",
        f"{len(labels)} present: {', '.join(labels)} — a Cloudflare Access team "
        "session can open decide; `browser.py sweep-access` drops it now (the "
        "LaunchAgent within 60 s; a failure names the cause)",
    )


# Cookie canary (tp#2537 B2). A Chromium build that cannot read its Keychain
# cookie key keeps every cookie in memory only: logins work until the next
# restart, then all are gone. The canary compares the persistent cookies the
# running browser holds (CDP ``Storage.getCookies``, ``session`` false) with
# the rows of the profile's Cookies db on disk, read with SQLite's read-only
# immutable open (no lock, no journal, never a write to a live profile).
# Chromium flushes cookies lazily, so a browser younger than
# COOKIE_CANARY_MIN_UPTIME_S is not judged. Counts only — never a value.
# Hardened in B2c: memory 0 with disk > 0 fails too (the jar on disk is
# unreadable), and `_launch_and_record` records the db's row count right
# before each spawn (`_cookie_baseline_file`); a drop of more than
# COOKIE_CANARY_DROP_FRACTION and more than COOKIE_CANARY_DROP_MIN_ROWS rows
# against it fails (a build that wipes the jar at startup reads 0/0, which
# alone would look green).
COOKIE_CANARY_MIN_UPTIME_S = 60.0
COOKIE_CANARY_DROP_FRACTION = 0.5
COOKIE_CANARY_DROP_MIN_ROWS = 10
COOKIE_BASELINE_NAME = "cookie-baseline.json"


@dataclass(frozen=True)
class CookieCanary:
    """One canary reading. ``status``: ``ok`` / ``fail`` (see
    `cookie_canary_verdict`) / ``wait`` (uptime below the threshold) /
    ``unknown`` (memory or uptime unreadable). ``baseline``: the db's row count
    recorded before this browser's spawn, if any. Only ``ok`` proves cookies
    persist — a gate (tp#2537 B3b) treats every other status as red."""

    status: str
    memory: int | None
    disk: int | None
    uptime_s: float | None
    db: Path | None
    baseline: int | None = None

    @property
    def ok(self) -> bool:
        """True only for a judged, green reading."""
        return self.status == "ok"


def _cookie_db_path(profile: Path) -> Path | None:
    """The profile's Cookies db: ``Default/Network/Cookies``, else the legacy
    ``Default/Cookies``; None when neither exists."""
    for rel in (("Default", "Network", "Cookies"), ("Default", "Cookies")):
        path = profile.joinpath(*rel)
        if path.is_file():
            return path
    return None


def _cookie_db_rows(path: Path | None) -> int | None:
    """Row count of a Cookies db opened read-only + immutable; None when the
    db is missing or unreadable."""
    import sqlite3

    if path is None:
        return None
    uri = f"file:{urllib.parse.quote(str(path))}?mode=ro&immutable=1"
    try:
        con = sqlite3.connect(uri, uri=True)
        try:
            row = con.execute("SELECT COUNT(*) FROM cookies").fetchone()
        finally:
            con.close()
    except sqlite3.Error:
        return None
    return int(row[0]) if row else None


def cookie_canary_verdict(
    memory: int | None,
    disk: int | None,
    uptime_s: float | None,
    baseline: int | None = None,
) -> str:
    """The canary predicate (pure): ``ok`` / ``fail`` / ``wait`` / ``unknown``.

    After the uptime threshold it fails when the browser holds persistent
    cookies (memory > 0) and the db is missing/unreadable (None) or empty;
    when it holds none (memory 0) but the db has rows (an unreadable jar); and
    when the db's rows dropped by more than COOKIE_CANARY_DROP_FRACTION and
    more than COOKIE_CANARY_DROP_MIN_ROWS against `baseline`, the count
    recorded before the spawn (a missing db counts as 0 rows there).
    """
    if uptime_s is None or memory is None:
        return "unknown"
    if uptime_s < COOKIE_CANARY_MIN_UPTIME_S:
        return "wait"
    if memory > 0 and not disk:
        return "fail"
    if memory == 0 and disk:
        return "fail"
    if baseline is not None:
        drop = baseline - (disk or 0)
        if (
            drop > COOKIE_CANARY_DROP_FRACTION * baseline
            and drop > COOKIE_CANARY_DROP_MIN_ROWS
        ):
            return "fail"
    return "ok"


def _cookie_baseline_file() -> Path:
    """This instance's pre-launch row-count record (resolved per call, so a
    test's CACHE_DIR override covers it)."""
    return CACHE_DIR / COOKIE_BASELINE_NAME


def _cookie_baseline_record(profile: Path | None = None) -> int | None:
    """Record the profile's on-disk Cookies row count before a spawn
    (`_launch_and_record`, tp#2537 B2c) in `_cookie_baseline_file`: 0 when no db
    exists yet, None (recorded as such) when the db is unreadable. Never
    raises; returns the recorded count."""
    db = _cookie_db_path(PROFILE_DIR if profile is None else profile)
    rows = 0 if db is None else _cookie_db_rows(db)
    try:
        _json_write_atomic(
            _cookie_baseline_file(),
            {"rows": rows, "db": str(db) if db else None, "at": time.time()},
        )
    except OSError as exc:
        print(f"⚠ cookie baseline not recorded: {exc}", file=sys.stderr)
    return rows


def _cookie_baseline() -> int | None:
    """The row count `_cookie_baseline_record` stored, or None (none/garbage)."""
    data = _read_json_dict(_cookie_baseline_file()) or {}
    rows = data.get("rows")
    return rows if isinstance(rows, int) and not isinstance(rows, bool) else None


def _etime_s(etime: str | None) -> float | None:
    """Seconds of a ``ps -o etime`` value (``[[dd-]hh:]mm:ss``), or None."""
    m = re.fullmatch(r"(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)", (etime or "").strip())
    if not m:
        return None
    days, hours, mins, secs = (int(g) if g else 0 for g in m.groups())
    return float(((days * 24 + hours) * 60 + mins) * 60 + secs)


def _browser_uptime_s(port: int) -> float | None:
    """Uptime of the one root browser process on `port`; None when unknown."""
    pids = _find_root_pids(port)
    if len(pids) != 1:
        return None
    return _etime_s(_ps_field(pids[0], "etime="))


def _memory_persistent_cookies(port: int) -> int | None:
    """Count of the running browser's non-session cookies (raw CDP), or None."""
    ws_url = _browser_ws_url(port)
    res = _cdp_ws_call(ws_url, "Storage.getCookies", {}, 5.0) if ws_url else None
    if res is None or res.status != "ok" or res.error:
        return None
    raw = res.result.get("cookies") if isinstance(res.result, dict) else None
    if not isinstance(raw, list):
        return None
    return sum(1 for c in raw if isinstance(c, dict) and not c.get("session"))


def cookie_canary(port: int, profile: Path | None = None) -> CookieCanary:
    """Read the canary for the instance on `port` (profile: this instance's)."""
    db = _cookie_db_path(PROFILE_DIR if profile is None else profile)
    uptime = _browser_uptime_s(port)
    memory = _memory_persistent_cookies(port)
    disk = _cookie_db_rows(db)
    baseline = _cookie_baseline()
    return CookieCanary(
        cookie_canary_verdict(memory, disk, uptime, baseline),
        memory,
        disk,
        uptime,
        db,
        baseline,
    )


def _doctor_cookie_canary(log: list[str], port: int) -> None:
    """Doctor's cookie-persistence line (tp#2537): ❌ when cookies live only in
    memory; ⚠ when not judged yet (young browser) or unreadable."""
    c = cookie_canary(port)
    where = str(c.db) if c.db else "no Cookies db"
    counts = (
        f"{'?' if c.memory is None else c.memory} persistent in memory, "
        f"{'missing' if c.disk is None else c.disk} on disk ({where})"
        + ("" if c.baseline is None else f", {c.baseline} before launch")
    )
    if c.status == "ok":
        _doctor_add(log, "ok", "cookie canary", counts)
    elif c.status == "fail":
        _doctor_add(
            log,
            "fail",
            "cookie canary",
            f"{counts} — cookies are NOT persisted or the jar is unreadable or "
            f"wiped (Keychain grant for this Chromium build? runbook: "
            f"{CHROMIUM_BUMP_RUNBOOK})",
        )
    elif c.status == "wait":
        _doctor_add(
            log,
            "warn",
            "cookie canary",
            f"not judged: browser up {c.uptime_s:.0f}s < "
            f"{COOKIE_CANARY_MIN_UPTIME_S:.0f}s; {counts}",
        )
    else:
        _doctor_add(
            log,
            "warn",
            "cookie canary",
            f"not judged: {'uptime' if c.uptime_s is None else 'memory jar'} "
            f"unreadable; {counts}",
        )


# Profile version guard + cookie migration (tp#2537 B2b). Root cause, measured
# 2026-11-22 on disposable copies: Chrome 158 (chromium-1254) enables the
# `KeychainKeyProviderUserDataDirProtection` feature, so its cookie key is a
# new one (rows written as ``v11``) instead of the legacy ``v10`` key Chrome 156
# (chromium-1248) derives from the same "Chromium Safe Storage" password. Each
# build deletes every row it cannot decrypt at startup: 1254 wipes a 1248 jar
# and 1248 wipes a 1254 jar (same Keychain item, both ad-hoc signed, same
# Cookies schema 24; `Local State` holds no os_crypt key on macOS). So a profile
# whose `Last Version` major is older than the pinned build is migrated before
# the first start: a full backup (`profile_backup`), its persistent cookies read
# over CDP from the OLD build on the same profile (`_cookie_export`), then the
# new build starts and they are written back (`cookie_import`, never a
# cloudflareaccess.com cookie, the team sweep in a `finally`). An unattended
# launch refuses. `cookie-rollback` restores the backup and checks the counts.
PROFILE_LAST_VERSION_NAME = "Last Version"
PROFILE_BACKUP_DIRNAME = "profile-backups"
PROFILE_BACKUP_MANIFEST = "manifest.json"
# What a backup holds (relative to the profile dir): the whole network data
# folder, the legacy cookie db (the default instance still keeps its jar there
# on 1248) and the files a profile downgrade/upgrade rewrites.
PROFILE_BACKUP_ITEMS: tuple[tuple[str, ...], ...] = (
    ("Default", "Network"),
    ("Default", "Cookies"),
    ("Default", "Cookies-journal"),
    ("Default", "Preferences"),
    ("Local State",),
    (PROFILE_LAST_VERSION_NAME,),
)
PROFILE_BACKUP_DBS: tuple[tuple[str, ...], ...] = (
    ("Default", "Network", "Cookies"),
    ("Default", "Cookies"),
)
COOKIE_MIGRATE_UP_WAIT_S = 30.0
COOKIE_MIGRATE_EXIT_WAIT_S = 30.0
COOKIE_MIGRATE_CDP_BUDGET_S = 30.0
# An import that keeps less than this share of the exported cookies is a ❌
# (with the rollback command): Chrome may refuse a few odd cookies, not many.
COOKIE_MIGRATE_MIN_FRACTION = 0.9
# The CDP CookieParam fields carried over from a `Storage.getCookies` cookie
# (besides name/value/domain-or-url/path/expires).
_COOKIE_PARAM_FIELDS = (
    "secure",
    "httpOnly",
    "sameSite",
    "priority",
    "sourceScheme",
    "sourcePort",
    "partitionKey",
)


def _version_major(text: str | None) -> int | None:
    """The major of a Chrome version string (``156.0.8078.4`` → 156), or None."""
    m = re.match(r"\s*(\d+)\.", text or "")
    return int(m.group(1)) if m else None


def _profile_last_version(profile: Path) -> str | None:
    """The Chrome version that last ran `profile` (its ``Last Version`` file)."""
    try:
        text = (profile / PROFILE_LAST_VERSION_NAME).read_text(encoding="utf-8")
    except OSError:
        return None
    return text.strip() or None


def _chromium_build_version(binary: str) -> str | None:
    """The Chrome version of a Chromium executable (its ``.app``'s Info.plist)."""
    import plistlib

    plist = Path(_chromium_app_path(binary)) / "Contents" / "Info.plist"
    try:
        with plist.open("rb") as fh:
            data = plistlib.load(fh)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    ver = data.get("CFBundleShortVersionString") if isinstance(data, dict) else None
    return ver if isinstance(ver, str) and ver else None


def _chromium_builds_by_major(major: int) -> list[str]:
    """Installed Playwright Chromium executables of Chrome `major`, newest
    revision first (the build that can still read an older profile's jar)."""
    found: list[tuple[int, str]] = []
    for build in _playwright_cache_root().glob("chromium-*"):
        rev = build.name.removeprefix("chromium-")
        if not rev.isdigit():
            continue
        for arch in ("chrome-mac-arm64", "chrome-mac"):
            for path in sorted(glob.glob(str(build / arch / "*.app/Contents/MacOS/*"))):
                if not (os.path.isfile(path) and os.access(path, os.X_OK)):
                    continue
                if _version_major(_chromium_build_version(path)) == major:
                    found.append((int(rev), path))
    return [path for _rev, path in sorted(found, reverse=True)]


def profile_version_verdict(profile_major: int | None, build_major: int | None) -> str:
    """``same`` / ``unknown`` (no Last Version or unreadable build version) /
    ``upgrade`` (the pinned build is newer: its first start would delete the
    jar) / ``downgrade`` (the profile is newer). Pure."""
    if profile_major is None or build_major is None:
        return "unknown"
    if build_major > profile_major:
        return "upgrade"
    if build_major < profile_major:
        return "downgrade"
    return "same"


@dataclass(frozen=True)
class ProfileGate:
    """`_profile_version_gate`'s answer: a refusal, or the OLD build to export
    the cookies with before the launch (None: launch as usual)."""

    refusal: str | None = None
    export_with: str | None = None
    profile_version: str | None = None
    build_version: str | None = None


def _profile_version_gate(binary: str, profile: Path | None = None) -> ProfileGate:
    """Pre-launch check (tp#2537 B2b): compare the profile's ``Last Version``
    major with the pinned build's. ``upgrade`` + ``AGENT_LOGIN_SCHEDULED`` →
    refuse naming the runbook; attended → the old build to migrate with (no
    such build installed → refuse). A downgrade only warns: the older build
    deletes the newer one's cookies too — `cookie-rollback` restores them."""
    prof = PROFILE_DIR if profile is None else profile
    last = _profile_last_version(prof)
    build = _chromium_build_version(binary)
    pmaj, bmaj = _version_major(last), _version_major(build)
    verdict = profile_version_verdict(pmaj, bmaj)
    if verdict == "downgrade":
        print(
            f"⚠ the profile was last run by Chrome {last}, the pinned build is "
            f"Chrome {build}: the older build deletes every cookie the newer one "
            f"wrote — `browser.py cookie-rollback` restores the pre-migration "
            f"backup; runbook: {CHROMIUM_BUMP_RUNBOOK}",
            file=sys.stderr,
        )
    if verdict != "upgrade" or pmaj is None:
        return ProfileGate(profile_version=last, build_version=build)
    why = (
        f"the profile was last run by Chrome {last} and the pinned build is "
        f"Chrome {build}: its first start would delete every cookie the older "
        "build wrote (tp#2537)"
    )
    if os.environ.get(SCHEDULED_ENV):
        return ProfileGate(
            f"{why}. An attended `browser.py up` backs the profile up and "
            f"migrates the cookies; runbook: {CHROMIUM_BUMP_RUNBOOK}",
            None,
            last,
            build,
        )
    old = _chromium_builds_by_major(pmaj)
    if not old:
        return ProfileGate(
            f"{why}, and no installed Chrome {pmaj} build can export them. "
            f"Install it again (see the runbook) or accept the loss by hand; "
            f"runbook: {CHROMIUM_BUMP_RUNBOOK}",
            None,
            last,
            build,
        )
    return ProfileGate(None, old[0], last, build)


def _profile_backup_root() -> Path:
    """This instance's backup folder (outside the profile)."""
    return CACHE_DIR / PROFILE_BACKUP_DIRNAME


def _profile_db_rows(profile: Path) -> dict[str, int | None]:
    """Row count of every cookie db (`PROFILE_BACKUP_DBS`) present in `profile`."""
    rows: dict[str, int | None] = {}
    for rel in PROFILE_BACKUP_DBS:
        path = profile.joinpath(*rel)
        if path.is_file():
            rows["/".join(rel)] = _cookie_db_rows(path)
    return rows


def _copy_item(src: Path, dst: Path) -> None:
    """Copy a file or a folder (metadata kept); the parent is created 0700."""
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if src.is_dir():
        shutil.copytree(src, dst, symlinks=True)
    else:
        shutil.copy2(src, dst)


def profile_backup(profile: Path, dest_root: Path, label: str) -> Path:
    """Back up `profile`'s `PROFILE_BACKUP_ITEMS` (browser STOPPED) into a new
    0700 folder under `dest_root` with a manifest of the cookie dbs' row
    counts; raises OSError when a copied db's count differs from the source's."""
    dest = dest_root / f"{time.strftime('%Y%m%d-%H%M%S')}-{label}"
    dest.mkdir(parents=True, mode=0o700)
    items: list[str] = []
    for rel in PROFILE_BACKUP_ITEMS:
        src = profile.joinpath(*rel)
        if src.exists():
            _copy_item(src, dest / "profile" / Path(*rel))
            items.append("/".join(rel))
    source_rows = _profile_db_rows(profile)
    rows = _profile_db_rows(dest / "profile")
    if rows != source_rows:
        raise OSError(
            f"backup row counts {rows} differ from the profile's {source_rows}"
        )
    _json_write_atomic(
        dest / PROFILE_BACKUP_MANIFEST,
        {
            "profile": str(profile),
            "items": items,
            "rows": rows,
            "last_version": _profile_last_version(profile),
            "at": time.time(),
        },
    )
    return dest


def profile_restore(backup: Path, profile: Path) -> tuple[bool, str]:
    """Roll `profile` back to `backup` (browser STOPPED): every
    `PROFILE_BACKUP_ITEMS` entry now in the profile is moved aside into
    ``<backup>/replaced-<time>/`` (nothing is deleted), the backup's copies go
    back in, and each cookie db's row count must equal the manifest's.
    Returns (ok, one-line summary)."""
    manifest = _read_json_dict(backup / PROFILE_BACKUP_MANIFEST)
    if not manifest or not isinstance(manifest.get("rows"), dict):
        return False, f"no readable {PROFILE_BACKUP_MANIFEST} in {backup}"
    aside = backup / f"replaced-{time.strftime('%Y%m%d-%H%M%S')}"
    for rel in PROFILE_BACKUP_ITEMS:
        cur = profile.joinpath(*rel)
        if cur.exists() or cur.is_symlink():
            target = aside.joinpath(*rel)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.move(str(cur), str(target))
    for item in manifest.get("items") or []:
        rel = tuple(str(item).split("/"))
        if rel not in PROFILE_BACKUP_ITEMS:
            continue  # never write outside the fixed item list
        _copy_item(backup / "profile" / Path(*rel), profile.joinpath(*rel))
    want = manifest["rows"]
    got = _profile_db_rows(profile)
    summary = f"restored rows {got}, recorded {want}; replaced files kept in {aside}"
    return got == want, summary


def _cookie_param(ck: Mapping[str, Any]) -> dict[str, Any]:
    """The ``Storage.setCookies`` CookieParam that recreates the
    ``Storage.getCookies`` cookie `ck` with its exact identity: a host-only
    cookie (no leading dot) by ``url`` and NO ``domain`` (a domain would turn
    it into a ``.domain`` cookie, see `_team_cookie_kill`), a domain cookie by
    its ``.domain``."""
    domain = str(ck.get("domain") or "")
    path = str(ck.get("path") or "/")
    param: dict[str, Any] = {
        "name": ck.get("name"),
        "value": ck.get("value", ""),
        "path": path,
    }
    if domain.startswith("."):
        param["domain"] = domain
    else:
        secure = ck.get("secure") or ck.get("sourceScheme") == "Secure"
        param["url"] = f"{'https' if secure else 'http'}://{domain}{path}"
    expires = ck.get("expires")
    if isinstance(expires, (int, float)) and expires > 0:
        param["expires"] = expires
    for key in _COOKIE_PARAM_FIELDS:
        if ck.get(key) is not None:
            param[key] = ck[key]
    return param


@dataclass(frozen=True)
class CookieImport:
    """`cookie_import`'s counts (never a value): ``written`` cookies accepted,
    ``rejected`` refused by Chrome, ``access_skipped`` Cloudflare Access team
    cookies never moved."""

    written: int
    rejected: int
    access_skipped: int


def cookie_import(
    send: Callable[[str, dict], dict], cookies: Sequence[Mapping[str, Any]]
) -> CookieImport:
    """Write the persistent `cookies` into the browser behind `send` (a
    browser-level CDP transport, raises on failure) with ``Storage.setCookies``:
    one batch, and cookie by cookie when Chrome refuses the batch. Session
    cookies and every Cloudflare Access team cookie (cloudflareaccess.com or
    the team domain) are skipped — the caller sweeps after, in a `finally`."""
    team, _src = _access_team.configured_team_domain()
    keep: list[dict[str, Any]] = []
    skipped = 0
    for ck in cookies:
        if ck.get("session"):
            continue
        if _access_team.is_team_host(str(ck.get("domain") or ""), team):
            skipped += 1
            continue
        keep.append(_cookie_param(ck))
    if not keep:
        return CookieImport(0, 0, skipped)
    try:
        send("Storage.setCookies", {"cookies": keep})
        return CookieImport(len(keep), 0, skipped)
    except Exception:  # pylint: disable=broad-exception-caught
        pass  # one bad cookie fails the batch: retry one by one
    rejected = 0
    for param in keep:
        try:
            send("Storage.setCookies", {"cookies": [param]})
        except Exception:  # pylint: disable=broad-exception-caught
            rejected += 1
    return CookieImport(len(keep) - rejected, rejected, skipped)


def _cdp_sender(ws_url: str, budget_s: float) -> Callable[[str, dict], dict]:
    """A `send(method, params) -> result` over `_cdp_ws_call` (raises on failure)."""

    def _send(method: str, params: dict) -> dict:
        res = _cdp_ws_call(ws_url, method, params, budget_s)
        if res.status != "ok" or res.error or not isinstance(res.result, dict):
            raise _CdpSendError(res.error or res.status)
        return res.result

    return _send


def _free_local_port() -> int:
    """A currently free TCP port on 127.0.0.1 (for the export browser)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_pid_exit(pid: int, wait_s: float) -> bool:
    """Wait until the child `pid` exited (reaped here); True when it did."""
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        try:
            done, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return not _pid_alive(pid)
        if done:
            return True
        time.sleep(0.2)
    return False


def _cookie_export(old_binary: str, profile: Path) -> list[dict]:
    """The persistent cookies of `profile`, read over raw CDP from the OLD
    build `old_binary` started headless on it (on a free port, browser
    stopped before), which is then closed (``Browser.close``) and waited for.
    Raises RuntimeError when the jar cannot be read. Held in memory only."""
    port = _free_local_port()
    flags = [
        f"--user-data-dir={profile}",
        f"--remote-debugging-port={port}",
        "--no-first-run",
        "--no-default-browser-check",
        "--headless=new",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-sync",
        "about:blank",
    ]
    pid = _launch_browser(old_binary, flags, headless=True)
    ws_url = None
    try:
        end = time.monotonic() + COOKIE_MIGRATE_UP_WAIT_S
        while ws_url is None and time.monotonic() < end:
            ws_url = _browser_ws_url(port, timeout=1.0)
            if ws_url is None:
                time.sleep(0.2)
        if ws_url is None:
            raise RuntimeError(f"the export browser's CDP never came up (port {port})")
        res = _cdp_ws_call(
            ws_url, "Storage.getCookies", {}, COOKIE_MIGRATE_CDP_BUDGET_S
        )
        raw = res.result.get("cookies") if isinstance(res.result, dict) else None
        if res.status != "ok" or res.error or not isinstance(raw, list):
            raise RuntimeError(f"Storage.getCookies failed ({res.error or res.status})")
        return [c for c in raw if isinstance(c, dict) and not c.get("session")]
    finally:
        if ws_url is not None:
            _cdp_ws_call(ws_url, "Browser.close", {}, 5.0)
        if pid is not None and not _wait_pid_exit(pid, COOKIE_MIGRATE_EXIT_WAIT_S):
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGTERM)
            _wait_pid_exit(pid, 10.0)


@dataclass(frozen=True)
class CookieMigration:
    """A prepared migration: the backup folder and the exported cookies."""

    backup: Path
    cookies: list[dict]
    from_version: str | None
    to_version: str | None


def _cookie_migrate_prepare(gate: ProfileGate, profile: Path) -> CookieMigration:
    """Attended migration, part 1 (browser stopped): the full backup, then the
    export through the old build. Raises OSError/RuntimeError on a failure —
    the caller does not launch then (the profile is unchanged)."""
    assert gate.export_with is not None
    label = (
        f"chrome{_version_major(gate.profile_version)}-to-"
        f"{_version_major(gate.build_version)}"
    )
    backup = profile_backup(profile, _profile_backup_root(), label)
    rows = (_read_json_dict(backup / PROFILE_BACKUP_MANIFEST) or {}).get("rows")
    print(
        f"⚠ {gate.profile_version} → {gate.build_version}: profile backed up to "
        f"{backup} (cookie rows {rows}); exporting the cookies with "
        f"{_chromium_app_path(gate.export_with)}…",
        file=sys.stderr,
    )
    cookies = _cookie_export(gate.export_with, profile)
    _clear_session_restore()
    return CookieMigration(backup, cookies, gate.profile_version, gate.build_version)


def _cookie_migrate_finish(port: int, mig: CookieMigration) -> int:
    """Attended migration, part 2 (the new build is up on `port`): write the
    exported cookies back (`cookie_import`), the Access team sweep in a
    `finally`, then compare the in-memory count. 0 = ok, 1 = short (the
    rollback command is printed)."""
    ws_url = _browser_ws_url(port)
    result: CookieImport | None = None
    error = ""
    try:
        if ws_url is None:
            error = "no browser websocket"
        else:
            result = cookie_import(
                _cdp_sender(ws_url, COOKIE_MIGRATE_CDP_BUDGET_S), mig.cookies
            )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        error = _exc_line(exc)
    finally:
        _access_team_sweep_cdp(port, "cookie-migrate", COOKIE_MIGRATE_CDP_BUDGET_S)
    memory = _memory_persistent_cookies(port)
    wanted = len(mig.cookies) - (result.access_skipped if result else 0)
    counts = (
        f"{len(mig.cookies)} exported, "
        + (
            f"{result.written} written, {result.rejected} refused, "
            f"{result.access_skipped} Access cookies not moved"
            if result
            else f"import failed ({error})"
        )
        + f", {'?' if memory is None else memory} persistent in memory now"
    )
    _journal_note(cookie_migration=counts, cookie_backup=str(mig.backup))
    if result and memory is not None and memory >= COOKIE_MIGRATE_MIN_FRACTION * wanted:
        print(f"✓ cookies migrated {mig.from_version} → {mig.to_version}: {counts}")
        return 0
    print(
        f"❌ cookie migration {mig.from_version} → {mig.to_version} short: "
        f"{counts}. Roll back: {_instance_prefix(INSTANCE)}browser.py down && "
        f"{_instance_prefix(INSTANCE)}browser.py cookie-rollback -b {mig.backup} "
        f"(then pin the old build again); runbook: {CHROMIUM_BUMP_RUNBOOK}",
        file=sys.stderr,
    )
    return 1


def _profile_backups() -> list[Path]:
    """This instance's backups, newest first."""
    root = _profile_backup_root()
    if not root.is_dir():
        return []
    return sorted(
        (p for p in root.iterdir() if (p / PROFILE_BACKUP_MANIFEST).is_file()),
        reverse=True,
    )


def cmd_cookie_rollback(port: int, backup: str | None, list_only: bool) -> int:
    """`cookie-rollback` (tp#2537 B2b): restore a pre-migration profile backup
    (browser must be down) and check the restored cookie rows equal the
    recorded ones; `-l` lists the backups and changes nothing."""
    backups = _profile_backups()
    if list_only:
        for b in backups:
            data = _read_json_dict(b / PROFILE_BACKUP_MANIFEST) or {}
            print(
                f"{b}  rows {data.get('rows')}  last version {data.get('last_version')}"
            )
        if not backups:
            print(f"no backups under {_profile_backup_root()}")
        return 0
    chosen = Path(backup).expanduser() if backup else (backups[0] if backups else None)
    if chosen is None or not (chosen / PROFILE_BACKUP_MANIFEST).is_file():
        return _fail(f"no backup to restore ({chosen or _profile_backup_root()})")
    if _is_up(port) or _launch_guard(port) is not None:
        return _fail(
            "the browser runs on this profile — stop it first: "
            f"{_instance_prefix(INSTANCE)}browser.py down"
        )
    ok, summary = profile_restore(chosen, PROFILE_DIR)
    if not ok:
        return _fail(f"rollback from {chosen}: row counts differ — {summary}")
    print(
        f"✓ rolled back from {chosen}: {summary}. Launch it only on the build "
        f"that wrote it (pin it again first); runbook: {CHROMIUM_BUMP_RUNBOOK}"
    )
    return 0


def _broker_fail(rc: int, msg: str) -> int:
    print(f"❌ {msg}", file=sys.stderr)
    return rc


def _broker_entry_or_rc(site: str) -> tuple[dict | None, int]:
    """(entry, 0) for a usable broker site, else (None, exit code) after a message."""
    try:
        entry = _broker_site(site)
    except BrokerUnavailable as exc:
        _result_fail("precheck", "broker_unavailable", exc)
        return None, _broker_fail(3, str(exc))
    if entry is None:
        _result_fail("vault", "unknown_site")
        return None, _broker_fail(
            2, f"{site}: not whitelisted in Bitwarden agent-logins."
        )
    if entry.get("refused"):
        _result_fail("vault", "refused", entry.get("reason"))
        return None, _broker_fail(
            2, f"{site}: agent-logins item refused — {entry.get('reason') or '?'}"
        )
    return entry, 0


def _broker_login_entry(site: str) -> tuple[dict | None, int]:
    """`_broker_entry_or_rc` for a LOGIN: a site a credential rotation holds
    (its entry's ``held``, tp#965) makes no broker request — exit
    ``BUSY_RC``. (The logged-in check still runs on a held site.)"""
    entry, rc = _broker_entry_or_rc(site)
    if entry is not None and entry.get("held"):
        return None, _broker_held(site, entry.get("held_txid"))
    return entry, rc


# How long the client's proof gives a check page to show its sentinel.
BROKER_SENTINEL_WAIT_S = 8.0


def _broker_wait_sentinel(
    page,
    sentinel: str,
    where: Callable[[Any], bool] | None = None,
    give_up: Callable[[Any], bool] | None = None,
) -> bool:
    """The item's sentinel shows within ``BROKER_SENTINEL_WAIT_S`` — ANY match
    visible (or, without a box of its own, with a visible descendant), polled
    like the broker's own check (`await_sentinel`): a hidden FIRST match (NPM's
    navbar link) or an SPA that renders late does not end the wait. `where`:
    a further condition on the page (on a proof origin); `give_up`: ends
    the wait early (a logged-out login page)."""
    return bool(
        _broker_await_sentinel(
            page, sentinel, BROKER_SENTINEL_WAIT_S, where=where, give_up=give_up
        )
    )


# site -> seconds left on the stored session token, read by the last proof
# in this process (`_broker_note_session_left`; only for items with a
# `session_refresh`). None / missing = unknown.
_SESSION_LEFT: dict[str, int | None] = {}
# site -> True when its session is due for a fresh login
# (`_broker_note_session_age`, on a VALID proof only).
_SESSION_DUE: dict[str, bool] = {}


def _session_age_path(site: str) -> Path:
    return SESSION_AGE_DIR / f"{site}.json"


def _session_age_read(site: str) -> dict | None:
    """The site's session-age record (``{}`` when there is none yet), or
    None when it exists but cannot be read — then the age is unknown."""
    path = _session_age_path(site)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


@contextlib.contextmanager
def _session_age_lock(site: str) -> Iterator[None]:
    """An exclusive per-site ``flock`` (``<site>.lock`` beside the record):
    every read-modify-write of a session-age record holds it (raises
    OSError when it cannot be taken)."""
    SESSION_AGE_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = SESSION_AGE_DIR / f"{site}.lock"
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # releases the lock


def _session_age_store(site: str, record: dict) -> bool:
    """Replace the site's record (atomic, 0600) — callers hold the lock."""
    tmp = ""
    try:
        fd, tmp = tempfile.mkstemp(prefix=f".{site}.", dir=str(SESSION_AGE_DIR))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh)
        os.replace(tmp, _session_age_path(site))
        return True
    except OSError:
        if tmp:
            with contextlib.suppress(OSError):
                Path(tmp).unlink(missing_ok=True)
        return False


def _session_age_write(site: str, **fields: float) -> bool:
    """Merge `fields` into the site's session-age record under its lock;
    False when it could not be written (an unreadable record is not
    overwritten)."""
    try:
        with _session_age_lock(site):
            current = _session_age_read(site)
            if current is None:
                return False
            return _session_age_store(site, {**current, **fields})
    except OSError:
        return False


def _session_renewal_claim(site: str) -> bool:
    """Claim the site's next session renewal: under the site's lock, re-read
    the record and, unless a renewal started within
    ``SESSION_RENEW_RETRY_S``, write ``renewal_attempt_at``. True only for
    the winner — two concurrent `browser.py login` runs never both renew.
    Any error: False (no renewal, never a guess)."""
    try:
        with _session_age_lock(site):
            state = _session_age_read(site)
            if state is None:
                return False
            tried = state.get("renewal_attempt_at")
            if (
                isinstance(tried, (int, float))
                and not isinstance(tried, bool)
                and -CLOCK_SLACK_S <= time.time() - float(tried) < SESSION_RENEW_RETRY_S
            ):
                return False
            return _session_age_store(
                site, {**state, "renewal_attempt_at": round(time.time(), 3)}
            )
    except OSError:
        return False


def _broker_note_fresh_auth(site: str, entry: dict | None) -> None:
    """A PROVEN fresh broker login (``fresh_auth``) of an item with
    ``max_session_days`` was injected and verified: the shared browser's
    session is new from now. A record that cannot be written is said."""
    if not isinstance((entry or {}).get("max_session_days"), int):
        return
    if not _session_age_write(site, fresh_auth_at=round(time.time(), 3)):
        _result_set(session_age_record="failed")
        print(
            f"⚠️ {site}: could not record this fresh login's time "
            f"({_session_age_path(site)}) — its session age is unknown from now.",
            file=sys.stderr,
        )


def _broker_note_session_age(site: str, entry: dict) -> None:
    """On a VALID proof of an item with ``max_session_days``: how old its
    session is and whether a fresh login is due — ``session_age_d`` /
    ``renew_due`` (result file) and `_SESSION_DUE`. Some servers end a
    session a fixed time after its login, however much it is used
    (Calibre-Web Automated: 31 days); the item says at which age the client
    renews it.

    The age counts from the last PROVEN fresh broker login of this client
    (``fresh_auth_at`` in ``SESSION_AGE_DIR/<site>.json``). With none on
    record it counts from the first check that saw the session
    (``first_seen_at``, written now): never "due" for want of a record — a
    lost or unwritable record means "age unknown", never a submit loop. An
    unreadable record: unknown, not due. A renewal attempt (recorded before
    it starts, ``renewal_attempt_at``) holds the next one off for
    ``SESSION_RENEW_RETRY_S``, however it ended."""
    _SESSION_DUE.pop(site, None)
    days = entry.get("max_session_days")
    if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
        return
    state = _session_age_read(site)
    tried = (state or {}).get("renewal_attempt_at")
    recent = (
        isinstance(tried, (int, float))
        and not isinstance(tried, bool)
        and -CLOCK_SLACK_S <= time.time() - float(tried) < SESSION_RENEW_RETRY_S
    )
    since = None
    if state is not None:
        for key in ("fresh_auth_at", "first_seen_at"):
            value = state.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                since = float(value)
                break
        if since is None and _session_age_write(site, first_seen_at=time.time()):
            since = time.time()
    age_d = None if since is None else max(0.0, (time.time() - since) / 86400.0)
    # one renewal attempt per SESSION_RENEW_RETRY_S, whatever became of it
    due = age_d is not None and age_d >= days and not recent
    _SESSION_DUE[site] = due
    _result_set(
        session_age_d=None if age_d is None else round(age_d, 2),
        max_session_days=days,
        renew_due=due,
    )


def _broker_note_session_left(page, entry: dict) -> None:
    """On a VALID proof of an item with a refresher: read the seconds left on
    its stored token (never the token) when the page is on one of its storage
    origins; recorded as `session_left_s` (result file) and `_SESSION_LEFT`."""
    name = entry.get("session_refresh")
    site = str(entry.get("site") or "")
    if not isinstance(name, str) or not site:
        return
    origins = [str(o) for o in entry.get("storage_origins") or []]
    left = None
    if _url_origin(str(page.url)) in origins:
        left = _broker_session_left_s(page, name)
    _SESSION_LEFT[site] = left
    _result_set(session_left_s=left)


# Probe and storage tabs load the site's CURRENT build: a stale cached SPA
# index.html (no Cache-Control) names chunks the server no longer has, and the
# page stays blank (NPM, 2026-10-10). Bypassed loads also refresh the cache
# for every other tab of the shared browser. id(page) -> the CDP session that
# keeps the override alive until the tab closes.
_BG_NOCACHE: dict[int, Any] = {}


def _broker_bypass_cache(page) -> bool:
    """Make `page` ignore the HTTP cache and any service worker
    (``Network.setCacheDisabled`` / ``setBypassServiceWorker`` need
    ``Network.enable`` on the same session): a worker can serve a stale app
    shell too. Best effort: without it the tab still works, only cached —
    True when every setting was applied (a caller that must not meet a
    service worker fails closed on False)."""
    try:
        session = page.context.new_cdp_session(page)
        _BG_NOCACHE[id(page)] = session
        session.send("Network.enable")
        session.send("Network.setCacheDisabled", {"cacheDisabled": True})
        session.send("Network.setBypassServiceWorker", {"bypass": True})
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    return True


def _proof_origins(entry: dict) -> list[str]:
    """Where a proof may end: the check page's origin + `proof_origins`."""
    url = str(entry.get("check_url") or entry.get("login_url") or "")
    out = [o for o in [_url_origin(url)] if o]
    return out + [str(o) for o in entry.get("proof_origins") or [] if o not in out]


# Tri-state answers of a logged-in proof (broker/recipes.py's VALID & co).
PROOF_VALID, PROOF_INVALID, PROOF_UNDECIDED = "valid", "invalid", "indeterminate"
# The check page is a Cloudflare Access login: off-LAN, unreachable — neither
# logged in nor out, and never a reason to log in.
PROOF_GATED = "access_gated"


def _legacy_probe(page, entry: dict) -> str:
    """The pre-WS1a proof of an item WITHOUT a sentinel (C2: kept until the
    item gets one): the page ended off every fill origin (https), with no bot
    interstitial and no visible password field. Weak (an "Access denied" page
    passes): never for a scheduled login, never enough to promote a site."""
    page.wait_for_timeout(1000)
    if not entry.get("check_url"):
        return PROOF_INVALID
    fill = [str(o) for o in entry.get("fill_origins") or []]
    if not _broker_off_fill_origins(page.url, fill, dev=False):
        return PROOF_INVALID
    if _broker_interstitial(page):
        return PROOF_INVALID
    return PROOF_INVALID if _broker_password_shown(page) else PROOF_VALID


def _broker_password_shown(page) -> bool:
    """A password field is visible (a login form); False when unreadable."""
    try:
        fields = page.query_selector_all("input[type=password]")
        return any(el.is_visible() for el in fields)
    except Exception:  # pylint: disable=broad-exception-caught
        return False


def _broker_own_origins(entry: dict) -> list[str]:
    """The site's own origins for the Access rule: fill origins, the check
    and login pages' origins and the proof origins."""
    out = [str(o) for o in entry.get("fill_origins") or []]
    out += _proof_origins(entry)
    login = _url_origin(str(entry.get("login_url") or ""))
    return out + ([login] if login else [])


def _broker_probe(page, entry: dict, sentinel: str | None = None) -> str:
    """`_broker_probe_page`, or ``access_gated`` when the check page is — or
    ends on, after the proof's waits (a script redirect) — a Cloudflare Access
    login (off-LAN: unreachable, neither logged in nor out), or when its
    navigation trail (`_BG_TRAIL`, from `_broker_probe_prepare`) passed an
    Access hop and ended off the site: a single-IdP Access sends the tab
    straight on to github.com/login (``origins.access_gated_via``). Checked
    around the proof because the old proof of a sentinel-less item passes on
    such a page (off the fill origins, no password field)."""
    own = _broker_own_origins(entry)

    def gated() -> bool:
        url = str(getattr(page, "url", "") or "")
        trail = _BG_TRAIL.get(id(page))
        if trail is None:
            return bool(_access_gated(url))
        return bool(_access_gated_via(trail.urls, url, own))

    if not gated():
        answer = _broker_probe_page(page, entry, sentinel)
        if not gated():
            return answer
    _RESULT["final_origin"] = _url_origin(str(getattr(page, "url", "") or ""))
    _RESULT["origin_ok"] = False
    return PROOF_GATED


# One return per rule of the proof, in the order they are checked.
def _broker_probe_page(  # pylint: disable=too-many-return-statements
    page, entry: dict, sentinel: str | None = None
) -> str:
    """The broker's positive proof, client side, on the loaded check page:
    ``valid`` / ``invalid`` / ``indeterminate``.

    The STRICT proof with a sentinel (the item's, or the candidate
    `sentinel`) or a registered server proof (CSCS): (a) the check page's
    HTTP status is known and < 400 (absent or 5xx: indeterminate; 4xx:
    invalid), then CSCS asks the portal's API with the stored token
    (``cscs_token_proof``: valid / invalid / indeterminate — enough on its
    own), (b) the page is on a proof origin (the check URL's, or one of the
    item's ``proof_origins``), (c) the sentinel is visible. Without either:
    the old proof (`_legacy_probe`). Records the page's final origin either
    way (`-x`'s origin report).
    """
    sentinel = sentinel or entry.get("logged_in_selector")
    origins = _proof_origins(entry)
    server = _broker_has_server_proof(str(entry.get("site") or ""))
    _RESULT.pop("server_proof", None)
    # WS3: which configuration this proof is about (a promotion holds for it)
    _RESULT["config"] = _onboarding.config_digest(entry)
    try:
        if not sentinel and not server:
            _RESULT["proof_v"] = 0
            return _legacy_probe(page, entry)
        _RESULT["proof_v"] = PROOF_V
        status = _probe_status(page)
        if not isinstance(status, int) or isinstance(status, bool) or status <= 0:
            return PROOF_UNDECIDED
        if status >= 500:
            return PROOF_UNDECIDED
        if status >= 400:
            return PROOF_INVALID
        if server:
            # The portal app lands first, then the server decides.
            answer = str(_broker_cscs_token_proof(page, wait_s=CSCS_PROBE_WAIT_S))
            _RESULT["server_proof"] = answer  # the site's API itself said so
            if answer != PROOF_VALID or not sentinel:
                return answer
        else:
            page.wait_for_timeout(1000)

        def on_origin(p) -> bool:
            return _url_origin(p.url) in origins

        def logged_out(p) -> bool:  # an IdP login page: no need to wait
            return not on_origin(p) and _broker_password_shown(p)

        if _broker_wait_sentinel(page, str(sentinel), on_origin, logged_out):
            # The sentinel may have shown while a redirect was under way.
            if not on_origin(page):
                return PROOF_INVALID
            _broker_note_session_left(page, entry)
            return PROOF_VALID
        if not on_origin(page) or _broker_password_shown(page):
            return PROOF_INVALID
        # Blank (an SPA that did not render): proves neither state.
        return PROOF_UNDECIDED if _broker_page_blank(page) else PROOF_INVALID
    finally:
        final = _url_origin(str(getattr(page, "url", "") or ""))
        _RESULT["final_origin"] = final
        _RESULT["origin_ok"] = final in origins


def _broker_logged_in(port: int, site: str) -> int:
    """Exit 0 if the shared browser is logged into broker site `site`, 2 if not.

    READ-ONLY: one BACKGROUND tab (never brought to front) on the item's check
    URL (``check_url`` from the broker's ``sites`` list; sentinel-only items:
    the login URL), closed again; ``_broker_probe`` decides.
    """
    entry, rc = _broker_entry_or_rc(site)
    if entry is None:
        return rc
    return _broker_check_entry(port, site, entry)


# The probe tab gets the broker's own window size: a background tab of the
# headed shared browser is ~800x460, where responsive apps hide what the
# broker (1280x720 headless) saw as the sentinel — Komga's Vuetify navigation
# drawer is `visibility: hidden` below its desktop breakpoint (2026-10-08).
BROKER_PROBE_VIEWPORT = {"width": 1280, "height": 720}


def _broker_probe_viewport(page) -> None:
    """Size the probe tab like the broker's page before the check URL loads."""
    page.set_viewport_size(BROKER_PROBE_VIEWPORT)


# The main-frame navigation trail of a broker probe tab, by id(page): every
# redirect hop of its check-URL load (`_broker_probe`'s Access rule).
_BG_TRAIL: dict[int, Any] = {}


def _broker_probe_prepare(page) -> None:
    """The broker-site proof tab: the broker's size, the site's current
    build (`_broker_bypass_cache`), and its navigation trail (`_BG_TRAIL`),
    started before the check URL loads."""
    _broker_probe_viewport(page)
    _broker_bypass_cache(page)
    _BG_TRAIL[id(page)] = _NavTrail(page).start()


# Sites whose weak-proof warning this process already printed (consumers such
# as cscs-api.py capture stderr: never a line per call, never off a terminal).
_WEAK_PROOF_WARNED: set[str] = set()


# ---------------------------------------------------------------------------
# WS5 S2 (tp#833): the client's server identity proof
# ---------------------------------------------------------------------------
# A multi-account item's sentinel says "someone is logged in". After a VALID
# proof, the SAME probe page asks the broker for a one-use challenge, runs
# the item's reviewed recipe (broker/identity.py RECIPE_JS, `recipe_args`) in
# a CDP isolated world — the page's own scripts cannot hook its fetch, JSON
# parser or hash — and hands the broker only sha256(nonce || name). The
# broker says match / mismatch; the recipe's admin bit must match the item's
# privilege. The account name never leaves the page, the vault's never the
# broker: nothing of either reaches stdout, stderr, the journal or `-R`.

# One identity broker request (challenge or answer): short, it is local.
IDENTITY_BROKER_TIMEOUT_S = 8.0
# The client proof's verdicts besides the recipe ones (`_client_identity_proof`).
IDENTITY_MATCH = "match"
# The recipe's own `why` words that may be recorded (anything else: "other").
_IDENTITY_WHY = frozenset(
    {
        "origin",
        "nonce",
        "crypto",
        "auth",
        "timeout",
        "network",
        "redirect",
        "status",
        "content-type",
        "body",
        "schema",
        "api",
        "impersonation",
        "identity",
        "deadline",
        "error",
        "no token",
        "token",
        "claim",
        "expired",
        "state",
        "code",
    }
)
# A challenge the broker refused → the client's code (default: indeterminate).
_IDENTITY_REFUSALS = {
    "wrong_instance": "wrong_instance",
    "identity_unproven": "identity_unproven",
    "refused": "identity_unproven",
    "needs_sentinel": "identity_unproven",
    "unknown_site": "identity_unproven",
    "rate_limited": "rate_limited",
    "identity_cooldown": "identity_blocked",
    "identity_quarantined": "identity_blocked",
    "identity_blocked": "identity_blocked",
    "identity_unreadable": "identity_blocked",
    "identity_unwritable": "identity_blocked",
}
# What the check prints per verdict (fixed text; the site id is prefixed).
_IDENTITY_MESSAGES = {
    "wrong_account": (
        "logged in as ANOTHER account than the item's (the site's server "
        "identity proof disagrees)"
    ),
    "privilege_mismatch": (
        "the logged-in account's admin rights do not match the item's "
        "agent_privilege — not usable"
    ),
    "identity_indeterminate": (
        "logged in, but the site's account check could not tell WHICH "
        "account — not usable"
    ),
    "identity_unproven": "the broker serves no identity proof for this item",
    "identity_blocked": (
        "the broker blocks this site's account checks after an identity "
        "mismatch (cooldown, or until a root reset)"
    ),
    "rate_limited": "the broker rate-limits this site's account checks",
    "wrong_instance": "the broker says the item lives in another browser instance",
}


def _evaluate_isolated(page: Any, js: str, arg: Any) -> Any:
    """``js(arg)`` (an async function's source) in a FRESH CDP isolated world
    of `page`'s main frame, its value returned by value — the client copy of
    broker/daemon.py ``evaluate_isolated`` (the broker release does not ship
    browser.py and browser.py does not import the daemon). Page scripts
    share the DOM, not the world's ``fetch`` / ``crypto`` / prototypes.
    Service workers are bypassed for this DevTools session only (detaching
    drops it). Any CDP or script failure raises; the caller reads that as
    indeterminate — there is no main-world fallback."""
    session = page.context.new_cdp_session(page)
    try:
        tree = session.send("Page.getFrameTree")
        frame_id = tree["frameTree"]["frame"]["id"]
        world = session.send(
            "Page.createIsolatedWorld",
            {"frameId": frame_id, "worldName": f"ws5c-{secrets.token_hex(6)}"},
        )
        context_id = world["executionContextId"]
        this = session.send(
            "Runtime.evaluate", {"expression": "globalThis", "contextId": context_id}
        )
        object_id = this["result"]["objectId"]
        session.send("Network.enable")
        session.send("Network.setBypassServiceWorker", {"bypass": True})
        got = session.send(
            "Runtime.callFunctionOn",
            {
                "functionDeclaration": js,
                "objectId": object_id,
                "arguments": [{"value": arg}],
                "awaitPromise": True,
                "returnByValue": True,
            },
        )
        if got.get("exceptionDetails"):
            raise RuntimeError("the identity recipe raised")
        return (got.get("result") or {}).get("value")
    finally:
        with contextlib.suppress(Exception):
            session.detach()


def _identity_note(verdict: str, why: object = "", status: object = None) -> str:
    """Record the proof's verdict (fixed words only) and return it."""
    fields: dict[str, Any] = {"identity": verdict}
    if why:
        fields["identity_why"] = why if why in _IDENTITY_WHY else "other"
    if isinstance(status, int) and not isinstance(status, bool):
        fields["identity_status"] = status
    _result_set(**fields)
    return verdict


# One return per verdict of the protocol, in the order they are decided.
def _client_identity_proof(  # pylint: disable=too-many-return-statements,too-many-branches
    page: Any, site: str, entry: dict, url: str
) -> str:
    """The WS5 server identity proof in the probe `page` (already on `url`,
    the item's check page): ``match``, ``logged_out`` (the site's API says
    401/403), ``wrong_account``, ``privilege_mismatch``,
    ``identity_indeterminate`` or one of the broker's refusals
    (``_IDENTITY_REFUSALS``). Only ``match`` ever passes."""
    _deadline_step("bg:identity")
    # usable, allowed for THIS site and its check origin, covering its
    # privilege (`identity.item_recipe`, the broker's own rule)
    recipe = _identity.item_recipe(
        entry.get("identity"),
        site=site,
        check_url=entry.get("check_url") or entry.get("login_url"),
        privilege=entry.get("privilege"),
    )
    privilege = str(entry.get("privilege") or "")
    if recipe is None or privilege not in _identity.PRIVILEGES:
        return _identity_note("identity_unproven")
    try:
        chal = _broker_request(
            "identity_challenge",
            timeout=IDENTITY_BROKER_TIMEOUT_S,
            site=site,
            instance=INSTANCE,
        )
    except BrokerUnavailable:
        return _identity_note("identity_indeterminate", "broker")
    if not chal.get("ok"):
        code = _IDENTITY_REFUSALS.get(str(chal.get("error")), "identity_indeterminate")
        _result_set(identity_detail=_phases.redact(chal.get("detail") or ""))
        return _identity_note(code)
    nonce, cid = chal.get("nonce"), chal.get("challenge_id")
    if (
        not _identity.is_digest(nonce)
        or not isinstance(cid, str)
        or not cid
        or chal.get("identity") != recipe.name
        or chal.get("privilege") != privilege
    ):
        return _identity_note("identity_indeterminate", "schema")
    args = _identity.recipe_args(recipe, url, str(nonce))
    try:
        answer = _evaluate_isolated(page, _identity.RECIPE_JS, args)
    except Exception:  # pylint: disable=broad-exception-caught
        return _identity_note("identity_indeterminate", "error")
    if not isinstance(answer, dict):
        return _identity_note("identity_indeterminate", "error")
    why, status = answer.get("why"), answer.get("status")
    if answer.get("state") == _identity.LOGGED_OUT:
        return _identity_note(_identity.LOGGED_OUT, why, status)
    digest = answer.get("digest")
    if answer.get("state") != "found" or not _identity.is_digest(digest):
        return _identity_note("identity_indeterminate", why, status)
    try:
        reply = _broker_request(
            "identity_answer",
            timeout=IDENTITY_BROKER_TIMEOUT_S,
            challenge_id=cid,
            digest=digest,
        )
    except BrokerUnavailable:
        return _identity_note("identity_indeterminate", "broker")
    result = reply.get("result") if reply.get("ok") else None
    if result == "mismatch":
        return _identity_note(_identity.WRONG_ACCOUNT)
    if result != _identity.MATCH:
        return _identity_note("identity_indeterminate", "expired")
    verdict = _identity.admin_verdict(answer.get("admin"), privilege)
    if verdict == _identity.MATCH:
        return _identity_note(IDENTITY_MATCH)
    if verdict == _identity.PRIVILEGE_MISMATCH:
        return _identity_note(_identity.PRIVILEGE_MISMATCH)
    return _identity_note("identity_indeterminate", "admin")


def _broker_probe_account(
    page: Any, site: str, entry: dict, sentinel: str | None, prove_url: str | None
) -> str:
    """`_broker_probe`, then — for a multi-account item (`prove_url` set) and
    only after a VALID proof — the server identity proof in the same page:
    ``match`` keeps VALID, ``logged_out`` is INVALID, any other verdict is
    returned as its code (never VALID)."""
    answer = _broker_probe(page, entry, sentinel)
    if answer != PROOF_VALID or prove_url is None:
        return answer
    verdict = _client_identity_proof(page, site, entry, prove_url)
    if verdict == IDENTITY_MATCH:
        return PROOF_VALID
    if verdict == _identity.LOGGED_OUT:
        return PROOF_INVALID
    return verdict


# One return per outcome of the proof, in the order they are decided.
def _broker_check_entry(  # pylint: disable=too-many-return-statements
    port: int,
    site: str,
    entry: dict,
    *,
    sentinel: str | None = None,
    claims_account: bool | None = None,
) -> int:
    """`_broker_logged_in` for an entry already in hand (refused ones
    included): 0 logged in, 2 not (or cannot tell). `sentinel`: a candidate
    instead of the item's. `claims_account` (default: no candidate): the
    answer says the ITEM'S account is logged in, so the WS5 gate
    (`_broker_identity_gate`) runs first and a multi-account item needs the
    server identity proof; `logged-in -x CSS` is a DOM-only question that
    claims no account and skips both — but never runs in another instance's
    browser (`_instance_gate`)."""
    claims = sentinel is None if claims_account is None else claims_account
    gated = (
        _broker_identity_gate(site, port)
        if claims
        else _instance_gate(site, entry, port)
    )
    if gated is not None:
        return gated
    check_url = str(entry.get("check_url") or "")
    legacy = not (
        sentinel or entry.get("logged_in_selector") or _broker_has_server_proof(site)
    )
    if legacy:
        _result_set(proof="legacy")
        if site not in _WEAK_PROOF_WARNED and sys.stderr.isatty():
            _WEAK_PROOF_WARNED.add(site)
            print(
                f"⚠️ {site}: no agent_logged_in_selector — checked with the old, "
                "weaker proof (find one: browser.py logged-in SITE -x 'CSS').",
                file=sys.stderr,
            )
    url = check_url or str(entry.get("login_url") or "")
    if not url.startswith("https://"):
        _result_fail("client-proof", "logged_out", "no https check URL")
        return _broker_fail(2, f"{site}: the broker lists no https check URL.")

    prove_url = url if claims and _identity_needed(site) else None
    proof = _with_prepared_background_page(
        port,
        url,
        _broker_probe_prepare,
        lambda page: _broker_probe_account(page, site, entry, sentinel, prove_url),
    )
    if prove_url is not None and proof in _IDENTITY_MESSAGES:
        code = str(proof)
        detail = _RESULT.get("identity_detail") or _RESULT.get("identity_why") or ""
        cleared = ""
        if code == "wrong_account":
            cleared = _broker_clear_foreign(port, site, entry)
        _result_fail("client-proof", code, detail)
        return _broker_fail(
            2,
            f"{site}: {_IDENTITY_MESSAGES[code]}{cleared} (checked {_tab_hint(url)}).",
        )
    if proof == PROOF_VALID and not claims:
        # A DOM-only answer: says nothing about which account (nor its age).
        _result_set(phase="ok", code="ok")
        print(f"✓ sentinel present on {site} (checked {_tab_hint(url)}).")
        return 0
    if proof == PROOF_VALID:
        _result_set(phase="ok", code="ok")
        _broker_note_session_age(site, entry)
        print(f"✓ Logged into {site} (checked {_tab_hint(url)}).")
        return 0
    if proof == PROOF_GATED:
        _result_fail("precheck", "access_gated", "Cloudflare Access login page")
        print(
            f"{site}: unreachable off-LAN — {_tab_hint(url)} answers with its "
            "Cloudflare Access login (not checked, nothing logged in).",
            file=sys.stderr,
        )
        return 2
    code = "logged_out" if proof == PROOF_INVALID else "indeterminate"
    _result_fail("client-proof", code)
    why = (
        ""
        if proof == PROOF_INVALID
        else " — the check page did not load, answered 5xx or stayed blank"
    )
    print(f"Not logged into {site} (checked {_tab_hint(url)}){why}.", file=sys.stderr)
    return 2


# `login -G`: at most this many cookies in a client diagnostics list.
BROKER_DIAG_CAP = 64


def _cookie_key(c: Mapping[str, Any]) -> tuple[str, str, str]:
    """(name, domain without its leading dot, path) — how the read-back
    after an injection finds a cookie again (never by its value)."""
    return (
        str(c.get("name") or ""),
        str(c.get("domain") or "").strip().lstrip(".").lower(),
        str(c.get("path") or "/"),
    )


def _cookie_reject_hint(c: Mapping[str, Any]) -> str | None:
    """Why Chromium would not store cookie `c`, from its metadata alone.
    ``Storage.setCookies`` (``add_cookies``) drops some cookies WITHOUT an
    error — SameSite=None without Secure (measured, Chromium for Testing,
    Playwright 1.60) — and refuses the whole batch for others (a ``__Host-``
    cookie breaking its rules: "Invalid cookie fields"). None: no known
    reason."""
    name = str(c.get("name") or "")
    domain = str(c.get("domain") or "")
    secure = bool(c.get("secure"))
    expires = c.get("expires")
    rules = (  # the first that holds
        (
            not domain.strip(".")
            or ".." in domain
            or not re.fullmatch(r"\.?[A-Za-z0-9.-]+", domain),
            "bad_domain",
        ),
        (c.get("sameSite") == "None" and not secure, "samesite_none_without_secure"),
        (
            name.startswith("__Host-")
            and (
                not secure or str(c.get("path") or "/") != "/" or domain.startswith(".")
            ),
            "host_prefix_rules",
        ),
        (name.startswith("__Secure-") and not secure, "secure_prefix_without_secure"),
        (
            isinstance(expires, (int, float)) and 0 < expires < time.time(),
            "expired",
        ),
        (bool(c.get("partitionKey")), "partitioned"),
    )
    return next((code for holds, code in rules if holds), None)


def _cookie_inject_error(exc: BaseException) -> str:
    """A fixed code for an ``add_cookies`` failure (never its message: it
    may quote the cookie)."""
    if isinstance(exc, SharedJarMissing):
        return "no_default_context"
    text = str(exc)
    if "Invalid cookie fields" in text:
        return "invalid_cookie_fields"  # Storage.setCookies refused the batch
    if "url or a domain/path" in text:
        return "missing_domain_path"
    return f"error:{type(exc).__name__}"


def _cookie_ident(c: Mapping[str, Any]) -> dict[str, str]:
    """A cookie's domain, path and name (never its value)."""
    return {
        "domain": str(c.get("domain") or ""),
        "path": str(c.get("path") or "/"),
        "name": str(c.get("name") or ""),
    }


def _broker_inject_report(
    browser: Any, bundle: dict, error: str | None
) -> dict[str, Any]:
    """`login -G`, right after the injection: per host how many bundle
    cookies went to ``add_cookies`` (``sent``) and how many the browser
    holds afterwards (``present``: read back by name, domain and path, never
    by value); the bundle cookies the client's own scope filter dropped
    (``client_dropped``) and every sent cookie the browser did not keep
    (``missing_after``, with `_cookie_reject_hint`). Value-free."""
    hosts = [str(h) for h in bundle.get("cookie_hosts") or []]
    scopes = _cookie_scopes_of(bundle)
    raw_names = bundle.get("cookie_names")
    names = [str(n) for n in raw_names] if isinstance(raw_names, list) else None
    sent_all = [c for c in bundle.get("cookies") or [] if isinstance(c, dict)]
    sent: list[dict] = []
    dropped: list[dict] = []
    for c in sent_all:
        in_scope = _broker_cookie_in_scope(
            str(c.get("domain")),
            str(c.get("name")),
            hosts,
            names,
            path=str(c.get("path") or "/"),
            scopes=scopes,
        )
        (sent if in_scope else dropped).append(c)
    have: set[tuple[str, str, str]] = set()
    read_error = None
    try:
        ctx = browser.contexts[0] if browser.contexts else None
        have = {_cookie_key(c) for c in (ctx.cookies() if ctx else [])}
    except Exception as exc:  # pylint: disable=broad-exception-caught
        read_error = f"error:{type(exc).__name__}"
    per_host: dict[str, dict[str, int]] = {}
    missing = []
    for c in sent:
        key = _cookie_key(c)
        row = per_host.setdefault(key[1], {"sent": 0, "present": 0})
        row["sent"] += 1
        if key in have:
            row["present"] += 1
        else:
            missing.append({**_cookie_ident(c), "likely": _cookie_reject_hint(c)})
    return {
        "v": 1,
        "bundle_cookies": len(sent_all),
        "client_dropped": [_cookie_ident(c) for c in dropped][:BROKER_DIAG_CAP],
        "per_host": per_host,
        "missing_after": missing[:BROKER_DIAG_CAP],
        "add_cookies_error": error,
        "read_back_error": read_error,
    }


def _diag_flag(value: object) -> str:
    """One table cell of a boolean flag."""
    if value is True:
        return "y"
    return "-" if value is False else "?"


def _diag_row(e: Mapping[str, Any]) -> tuple[str, ...]:
    """One `bundle_diag` cookie as a table row."""
    return (
        _diag_flag(e.get("kept")),
        str(e.get("domain")),
        str(e.get("path")),
        str(e.get("name")),
        _diag_flag(e.get("session")),
        _diag_flag(e.get("httpOnly")),
        _diag_flag(e.get("secure")),
        str(e.get("sameSite") or "-"),
        _diag_flag(e.get("partitioned")),
        str(e.get("why_dropped") or ""),
    )


def _print_storage_names(names: object) -> None:
    """`login -G`: the broker's open pages' storage NAMES per origin."""
    for origin, got in names.items() if isinstance(names, dict) else []:
        if not isinstance(got, dict):
            print(f"  storage {origin}: no page open on it in the broker")
        elif "error" in got:
            print(f"  storage {origin}: {got.get('error')}")
        else:
            print(
                f"  storage {origin}: localStorage {got.get('local_n')} key(s) "
                f"{got.get('local')}; sessionStorage {got.get('session_n')} "
                f"{got.get('session')}; IndexedDB {got.get('indexeddb')}"
            )


def _print_bundle_diag(site: str, diag: object) -> None:
    """`login -G`: the broker's value-free picture of its cookie jar."""
    if not isinstance(diag, dict):
        print(
            f"-G: the broker sent no bundle_diag for {site} (an older broker, or "
            "this request joined a login already running) — no cookie picture.",
            file=sys.stderr,
        )
        return
    head = ("KEPT", "DOMAIN", "PATH", "NAME", "SESSION", "HTTPONLY", "SECURE")
    rows: list[tuple[str, ...]] = [(*head, "SAMESITE", "PARTITIONED", "WHY DROPPED")]
    rows += [_diag_row(e) for e in diag.get("cookies") or [] if isinstance(e, dict)]
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    print(
        f"-G {site}: broker session via {diag.get('via')!r}; its jar holds "
        f"{diag.get('jar_total')} cookie(s), {diag.get('matched')} on, under or "
        f"above the scope hosts, {diag.get('kept')} exported"
        + (" (list truncated)" if diag.get("truncated") else "")
    )
    for r in rows:
        print("  | " + " | ".join(c.ljust(w) for c, w in zip(r, widths)) + " |")
    _print_storage_names(diag.get("storage_names"))


def _print_inject_report(site: str, report: Mapping[str, Any]) -> None:
    """`login -G`: what the injection did in the shared browser."""
    per_host = report.get("per_host") or {}
    hosts = ", ".join(
        f"{h} {v['present']}/{v['sent']}" for h, v in sorted(per_host.items())
    )
    error = report.get("add_cookies_error")
    print(
        f"-G {site}: injected, present/sent per host: {hosts or 'none'}"
        + (f"; add_cookies failed: {error}" if error else "")
    )
    for c in report.get("client_dropped") or []:
        print(
            "  dropped by the client's scope filter: "
            f"{c['domain']} {c['path']} {c['name']}"
        )
    for c in report.get("missing_after") or []:
        print(
            f"  NOT kept by the browser: {c['domain']} {c['path']} {c['name']}"
            f" (likely: {c.get('likely') or 'unknown'})"
        )


def _broker_replace_cookies_diag(browser: Any, bundle: dict, resp: dict) -> int:
    """`_broker_replace_cookies` for `login -G`: the broker's
    ``bundle_diag`` and the injection's report (`_broker_inject_report`)
    are printed and recorded in the result (``bundle_diag``,
    ``inject_diag``) — also when ``add_cookies`` raises (re-raised)."""
    diag = resp.get("bundle_diag")
    _result_set(bundle_diag=diag if isinstance(diag, dict) else None)
    site = str(bundle.get("site") or _RESULT.get("site") or "?")
    _print_bundle_diag(site, diag)
    error: str | None = None
    try:
        return _broker_replace_cookies(browser, bundle)
    except Exception as exc:
        error = _cookie_inject_error(exc)
        raise
    finally:
        report = _broker_inject_report(browser, bundle, error)
        _result_set(inject_diag=report)
        _print_inject_report(site, report)


def _broker_replace_cookies(browser, bundle: dict) -> int:
    """Delete the shared browser's in-scope cookies, add the bundle's; return
    count. In scope = the bundle's cookie scopes (`_cookie_scopes_of`: on a
    path-scoped host only inside its paths and, for the delete, on their
    ancestor paths — a sibling Keycloak realm's cookies stay). Raises
    `SharedJarMissing` (nothing injected) when the attach shows no default
    context."""
    ctx = _shared_jar(browser, "broker-login")
    hosts = [str(h) for h in bundle.get("cookie_hosts") or []]
    scopes = _cookie_scopes_of(bundle)
    raw_names = bundle.get("cookie_names")
    names = [str(n) for n in raw_names] if isinstance(raw_names, list) else None
    for ck in ctx.cookies():
        if _broker_cookie_in_scope(
            str(ck.get("domain")),
            str(ck.get("name")),
            hosts,
            names,
            path=str(ck.get("path") or "/"),
            scopes=scopes,
            delete=True,
        ):
            ctx.clear_cookies(name=ck["name"], domain=ck["domain"], path=ck["path"])
    # Defence in depth: never inject a cookie outside the declared scope.
    cookies = [
        c
        for c in bundle.get("cookies") or []
        if isinstance(c, dict)
        and _broker_cookie_in_scope(
            str(c.get("domain")),
            str(c.get("name")),
            hosts,
            names,
            path=str(c.get("path") or "/"),
            scopes=scopes,
        )
    ]
    if cookies:
        ctx.add_cookies(cookies)
    _drop_access_team_cookies(browser, "broker-login")
    return len(cookies)


@dataclass(frozen=True)
class AccessSweep:
    """Outcome of one Cloudflare Access team-cookie sweep (tp#1466).

    ``status``: ``ok`` (the jar was re-read after the deletes and holds no
    team cookie), ``failed`` (the jar could not be read, a delete failed or a
    team cookie is still there — never treat as clean) or ``down`` (the
    browser is not running: nothing to sweep). `dropped` / `left` are
    ``"<domain> <name>"`` labels, never a value."""

    status: str
    dropped: tuple[str, ...] = ()
    left: tuple[str, ...] = ()
    error: str = ""

    @property
    def failed(self) -> bool:
        """True when the sweep could not prove the jar clean."""
        return self.status == "failed"


def _access_sweep_report(
    why: str, dropped: list[str], left: list[str], error: str, *, quiet: bool
) -> AccessSweep:
    """Journal and print a sweep's outcome (labels only) and build its result."""
    if dropped:
        _journal_note(access_team_sweep=why, access_team_dropped=sorted(set(dropped)))
        print(
            f"Dropped {len(dropped)} Cloudflare Access team cookie(s) ({why}; "
            "values not shown).",
            file=sys.stderr,
        )
    if left and not error:
        error = f"{len(left)} still present after the delete: {', '.join(left)}"
    if not error:
        return AccessSweep("ok", tuple(dropped))
    _journal_note(access_team_sweep=why, access_team_error=error)
    if not quiet:
        print(f"⚠️ Access team cookie sweep failed ({why}): {error}", file=sys.stderr)
    return AccessSweep("failed", tuple(dropped), tuple(left), error)


#: The cookie fields copied into the expiring ``Storage.setCookies`` entry so
#: it names exactly the stored cookie (scope, partition, scheme binding).
_TEAM_KILL_FIELDS = (
    "secure",
    "httpOnly",
    "sameSite",
    "partitionKey",
    "sourceScheme",
    "sourcePort",
)


def _team_cookie_kill(ck: dict) -> dict:
    """The ``Storage.setCookies`` entry that deletes exactly `ck` (tp#1466).

    The browser-level CDP target has no ``Network.deleteCookies``; setting
    the same cookie with a past ``expires`` deletes it — but only when the
    identity matches: a host-only cookie (stored domain without a leading
    dot) is named by ``url=https://<domain><path>`` and NO ``domain`` (a
    ``domain`` would address the ``.domain`` cookie and leave it), a domain
    cookie by its ``.domain``; ``partitionKey`` (CHIPS) and the scheme
    binding go through unchanged. Never a value."""
    domain = str(ck.get("domain") or "")
    path = str(ck.get("path") or "/")
    kill: dict[str, Any] = {
        "name": ck.get("name"),
        "value": "",
        "path": path,
        "expires": 1,
    }
    if domain.startswith("."):
        kill["domain"] = domain
    else:
        kill["url"] = f"https://{domain}{path}"
    for key in _TEAM_KILL_FIELDS:
        if ck.get(key) is not None:
            kill[key] = ck[key]
    return kill


class _CdpSendError(RuntimeError):
    """A CDP command of the team-cookie sweep got no usable reply."""


def _sweep_team_cookies(
    send: Callable[[str, dict], dict], why: str, *, quiet: bool = False
) -> AccessSweep:
    """THE team-cookie sweep (tp#1466) on any browser-level CDP transport
    `send(method, params) -> result` (raises on failure): read the jar
    (``Storage.getCookies``), delete each team cookie by its exact identity
    (`_team_cookie_kill`; nothing else in the jar is touched — no
    clear-all-and-re-add window), READ AGAIN. ``ok`` only when no team
    cookie is left; an unreadable jar, a failed delete or a survivor is
    ``failed``. Journaled; never a value. Never raises."""
    team, _src = _access_team.configured_team_domain()

    def _team_cookies() -> list[dict]:
        res = send("Storage.getCookies", {})
        raw = res.get("cookies") if isinstance(res, dict) else None
        if not isinstance(raw, list):
            raise _CdpSendError("no cookie list")
        return [
            c
            for c in raw
            if isinstance(c, dict)
            and _access_team.is_team_host(str(c.get("domain") or ""), team)
        ]

    try:
        found = _team_cookies()
    except Exception as exc:  # pylint: disable=broad-exception-caught
        return _access_sweep_report(
            why, [], [], f"jar unreadable ({_exc_line(exc)})", quiet=quiet
        )
    error = ""
    if found:
        kills = [_team_cookie_kill(c) for c in found]
        try:
            send("Storage.setCookies", {"cookies": kills})
        except Exception as exc:  # pylint: disable=broad-exception-caught
            error = f"delete failed ({_exc_line(exc)})"
    try:
        after: list[dict] | None = _team_cookies()
    except Exception as exc:  # pylint: disable=broad-exception-caught
        after = None
        error = error or f"jar unreadable after the delete ({_exc_line(exc)})"
    left = _access_team.team_cookie_labels(after or [], team)
    dropped = (
        [lb for lb in _access_team.team_cookie_labels(found, team) if lb not in left]
        if after is not None
        else []
    )
    return _access_sweep_report(why, dropped, left, error, quiet=quiet)


class SharedJarMissing(RuntimeError):
    """The attached shared browser exposes no default context (tp#1468): an
    injection refuses rather than write into an isolated ``new_context()``
    that is not the persistent jar."""


def _shared_jar(browser: Any, why: str) -> Any:
    """The shared browser's persistent default context — the shared cookie
    jar — for an injection (`why` names it). Raises `SharedJarMissing`
    (journaled, nothing injected) when the attach shows no context: an
    isolated ``browser.new_context()`` is never treated as the default jar
    (tp#1468, residual 1)."""
    if browser.contexts:
        return browser.contexts[0]
    error = "not the default context: the attached browser has no context"
    _journal_note(shared_jar_refused=why, shared_jar_error=error)
    raise SharedJarMissing(f"{why}: {error} — nothing injected")


def _drop_access_team_cookies(
    browser: Any, why: str, *, quiet: bool = False
) -> AccessSweep:
    """Delete every Cloudflare Access TEAM-domain cookie from the shared
    Playwright `browser`'s persistent default jar (tp#1466,
    `broker.access_team`): the team session would let Access open every app
    of the team — decide too — while the per-app cookies the home services
    need stay. `_sweep_team_cookies` over a browser-level CDP session (whose
    ``Storage.getCookies`` reads the default context). Takes the Browser,
    never a context (tp#1468): a context argument could be an isolated one
    while the sweep reads the default jar. ``failed`` when the attach shows
    no context. Never raises; `quiet`: a failure is only journaled (the
    per-tab sweep of every background page), not printed."""
    try:
        if not browser.contexts:
            return _access_sweep_report(
                why, [], [], "not the default context: no context", quiet=quiet
            )
        session = browser.new_browser_cdp_session()
    except Exception as exc:  # pylint: disable=broad-exception-caught
        return _access_sweep_report(
            why, [], [], f"no CDP session ({_exc_line(exc)})", quiet=quiet
        )
    try:
        return _sweep_team_cookies(session.send, why, quiet=quiet)
    finally:
        with contextlib.suppress(Exception):
            session.detach()


def _access_team_sweep(port: int, why: str) -> AccessSweep:
    """`_drop_access_team_cookies` on the shared browser at `port` over its
    own Playwright attach — the backstop after every login, guided login and
    Safari import. ``down`` when the browser is not running (nothing to
    sweep); an attach that fails while it runs is ``failed``. Never raises
    (but a Ctrl-C)."""
    if not _is_up(port):
        return AccessSweep("down")
    try:
        pw, browser = _connect(port)
    except BaseException as exc:  # pylint: disable=broad-exception-caught
        if isinstance(exc, KeyboardInterrupt):
            raise
        if not _is_up(port):  # it went down meanwhile: nothing left to sweep
            return AccessSweep("down")
        return _access_sweep_report(why, [], [], _exc_line(exc), quiet=False)
    try:
        # No context = the shared jar is not visible: never `ok` (tp#1468).
        return _drop_access_team_cookies(browser, why)
    finally:
        with contextlib.suppress(Exception):
            browser.close()
        with contextlib.suppress(Exception):
            pw.stop()


# The deadline watcher's sweep (`LoginDeadline._fire`): the main thread is
# stuck inside Playwright, so it talks raw CDP to the browser endpoint.
ACCESS_SWEEP_CDP_BUDGET_S = 4.0


def _sweep_endpoint(port: int, budget_s: float) -> tuple[str, str | None]:
    """ONE ``/json/version`` lookup inside `budget_s` for the raw sweep
    (tp#1468, residual 4: no bare `_is_up` with its own 2 s timeout).
    ``("down", None)`` when nothing listens (connection refused);
    ``("ok", ws_url)`` on an answer with a browser websocket; else
    ``(<error>, None)`` — no answer in time, or an answer without a
    websocket — which the sweep reports as ``failed``."""
    if budget_s <= 0:
        return "sweep budget spent before the endpoint lookup", None
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/json/version", timeout=budget_s
        ) as r:
            ver: object = json.loads(r.read().decode())
    except (OSError, ValueError) as exc:  # URLError is an OSError
        if _conn_refused(exc):
            return "down", None
        return f"no endpoint answer ({_exc_line(exc)})", None
    url = ver.get("webSocketDebuggerUrl") if isinstance(ver, dict) else None
    if isinstance(url, str) and url:
        return "ok", url
    return "no browser websocket", None


def _access_team_sweep_cdp(
    port: int,
    why: str,
    budget_s: float = ACCESS_SWEEP_CDP_BUDGET_S,
    *,
    quiet: bool = False,
) -> AccessSweep:
    """`_sweep_team_cookies` over raw CDP websockets — for the deadline
    watcher, which hard-exits (no ``finally`` of the command runs) while
    Playwright hangs, the watchdog's recovery and `sweep-access` (tp#1468).
    ONE monotonic deadline of `budget_s` covers the whole sweep (the
    endpoint lookup and every call); a call that finds it spent fails, and
    so does the sweep. `quiet`: a failure is not printed (the caller reports
    it). Never raises."""
    deadline = time.monotonic() + budget_s

    def _left() -> float:
        return deadline - time.monotonic()

    probe, ws_url = _sweep_endpoint(port, _left())
    if probe == "down":
        return AccessSweep("down")
    if not ws_url:
        return _access_sweep_report(why, [], [], probe, quiet=quiet)

    def _send(method: str, params: dict) -> dict:
        remaining = _left()
        if remaining <= 0:
            raise _CdpSendError(f"sweep budget of {budget_s:g}s spent before {method}")
        res = _cdp_ws_call(ws_url, method, params, remaining)
        if res.status != "ok" or res.error or not isinstance(res.result, dict):
            raise _CdpSendError(res.error or res.status)
        return res.result

    return _sweep_team_cookies(_send, why, quiet=quiet)


def _access_team_verdict(rc: int, sweep: AccessSweep) -> int:
    """A login's exit after its team-cookie sweep (tp#1466): a logged-in 0
    whose sweep FAILED becomes 1 with result code ``access_team_sweep_failed``
    — the shared browser may still hold a team session that opens decide.
    ``down`` and ``ok`` leave `rc` alone; a non-zero `rc` stays (it already
    failed; the sweep's failure is journaled)."""
    if rc != 0 or not sweep.failed:
        return rc
    print(
        "❌ logged in, but the Cloudflare Access team cookies could not be "
        f"removed or verified gone: {sweep.error} — re-run the login or "
        "`browser.py doctor`",
        file=sys.stderr,
    )
    _result_fail("consumer-followup", "access_team_sweep_failed", sweep.error)
    return 1


# --- sweep-access (tp#1468): the periodic team-cookie sweep -------------------
# A team cookie can land through any client (Playwright MCP, `open`, `eval`,
# an unregistered CDP peer); the LaunchAgent com.albert.browser-access-sweep
# runs `sweep-access -A -q -S` every 60 s on every running instance. Raw CDP
# only (`_access_team_sweep_cdp`): no Playwright attach, no `Target.*` /
# `Page.*` call, so a wedged tab cannot block it and `reap-idle` never sees
# it as activity.

#: Each instance's last pass (status, labels, error — never a value), read
#: by `doctor`.
ACCESS_SWEEP_STATE_FILE = CACHE_DIR / "access-sweep.json"
#: How long `sweep-access` waits to register (gate shared): a switch or a
#: shutdown in flight makes the pass busy instead of waiting the usual 15 s.
ACCESS_SWEEP_REG_WAIT_S = 2.0
#: The "is anybody listening" lookup before a pass (nothing = down).
ACCESS_SWEEP_PROBE_S = 2.0
#: `-A`: at most this per child (a caller may give less, never more) and
#: this for the whole concurrent fan-out.
ACCESS_SWEEP_CHILD_TIMEOUT_S = 20.0
ACCESS_SWEEP_FANOUT_DEADLINE_S = 30.0
#: `doctor`: a last pass older than this while the browser is up = the
#: LaunchAgent is not running; a drop younger than the window is shown.
ACCESS_SWEEP_STALE_S = 300.0
ACCESS_SWEEP_DROP_WINDOW_S = 86400.0
#: A failure that repeats (same status as the last non-busy pass) is
#: journaled again only after this long; a drop always journals.
ACCESS_SWEEP_REJOURNAL_S = 3600.0
#: `-A`: per instance, whether its last child timed out and when that was
#: last journaled (the throttle of a repeating timeout).
ACCESS_SWEEP_TIMEOUTS_FILE = CACHE_DIR / "access-sweep-timeouts.json"
ACCESS_SWEEP_REMEDY = (
    "run `browser.py sweep-access` (the LaunchAgent "
    "com.albert.browser-access-sweep runs it every 60 s)"
)


def _sweep_access_name() -> str:
    return INSTANCE or "default"


def _is_ts(value: object) -> bool:
    """A usable epoch timestamp from a state file (a number, not a bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _sweep_last_real(state: dict) -> dict | None:
    """The last NON-busy pass of a state record (``{"ts", "at", "status"}``):
    its ``last_real``, else (a record written before it existed) the record
    itself when it is not busy; None when unknown."""
    real = state.get("last_real")
    if isinstance(real, dict) and _is_ts(real.get("ts")):
        return real
    if state.get("status") not in (None, "busy") and _is_ts(state.get("ts")):
        return {"ts": state["ts"], "at": state.get("at"), "status": state["status"]}
    return None


def _sweep_failure_due(prev_failed: bool, last_journal_ts: object, now: float) -> bool:
    """Journal this failure? Yes when the previous (non-busy) pass did not
    fail, or the last journaled failure is older than ACCESS_SWEEP_REJOURNAL_S
    (or unknown): a repeating failure journals once an hour, not every pass."""
    if (
        not prev_failed
        or not isinstance(last_journal_ts, (int, float))
        or isinstance(last_journal_ts, bool)
    ):
        return True
    return now - float(last_journal_ts) >= ACCESS_SWEEP_REJOURNAL_S


def _sweep_access_write(
    port: int,
    status: str,
    sweep: AccessSweep,
    why: str,
    *,
    now: float | None = None,
    prev: dict | None = None,
    failure_journaled: bool = False,
) -> bool:
    """Write this instance's `ACCESS_SWEEP_STATE_FILE` atomically (labels
    only). Carried over from the earlier record: the last drop (`doctor`'s
    24 h line), the last non-busy pass (``last_real``: a run of busy passes
    is no sweep) and when a failure was last journaled (``failure_journal_ts``,
    set to `now` when `failure_journaled`). False (and a ❌ line) when it
    cannot be written."""
    now = time.time() if now is None else now
    at = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now))
    if prev is None:
        prev = _read_json_dict(ACCESS_SWEEP_STATE_FILE) or {}
    last_drop = (
        prev.get("last_drop") if isinstance(prev.get("last_drop"), dict) else None
    )
    if sweep.dropped:
        last_drop = {"ts": now, "at": at, "labels": sorted(sweep.dropped)}
    last_real = (
        _sweep_last_real(prev)
        if status == "busy"
        else {"ts": now, "at": at, "status": status}
    )
    journal_ts = now if failure_journaled else prev.get("failure_journal_ts")
    state: dict[str, object] = {
        "at": at,
        "ts": now,
        "instance": _sweep_access_name(),
        "port": port,
        "by": why,
        "status": status,
        "dropped": sorted(sweep.dropped),
        "left": sorted(sweep.left),
        "error": sweep.error,
    }
    if last_drop is not None:
        state["last_drop"] = last_drop
    if last_real is not None:
        state["last_real"] = last_real
    if _is_ts(journal_ts):
        state["failure_journal_ts"] = journal_ts
    try:
        _json_write_atomic(ACCESS_SWEEP_STATE_FILE, state)
    except OSError as exc:
        print(
            f"❌ {_sweep_access_name()}: access sweep state not written "
            f"({ACCESS_SWEEP_STATE_FILE}): {_exc_line(exc)}",
            file=sys.stderr,
        )
        return False
    return True


def _sweep_access_record(
    port: int, sweep: AccessSweep, *, quiet: bool, why: str = "sweep-access"
) -> int:
    """Record one pass: the state file, a journal event ONLY for a drop
    (always) or a failure (when the last non-busy pass did not fail, or the
    last journaled failure is an hour old: `_sweep_failure_due`; a clean pass
    writes none), one line. 1 on a failed sweep or an unwritable state file,
    else 0."""
    name = _sweep_access_name()
    status = "dropped" if sweep.status == "ok" and sweep.dropped else sweep.status
    now = time.time()
    prev = _read_json_dict(ACCESS_SWEEP_STATE_FILE) or {}
    prev_real = _sweep_last_real(prev)
    journal_failure = status == "failed" and _sweep_failure_due(
        prev_real is not None and prev_real.get("status") == "failed",
        prev.get("failure_journal_ts"),
        now,
    )
    written = _sweep_access_write(
        port,
        status,
        sweep,
        why,
        now=now,
        prev=prev,
        failure_journaled=journal_failure,
    )
    if status == "dropped" or journal_failure:
        _journal(
            "access_sweep",
            by=why,
            status=status,
            dropped=sorted(sweep.dropped),
            left=sorted(sweep.left),
            error=sweep.error,
        )
    if status == "failed":
        print(
            f"❌ {name}: Access team cookie sweep failed: {sweep.error} — "
            "`browser.py doctor` shows the jar",
            file=sys.stderr,
        )
    elif status == "dropped":
        print(
            f"⚠ {name}: dropped {len(sweep.dropped)} Cloudflare Access team "
            f"cookie(s): {', '.join(sorted(sweep.dropped))}"
        )
    elif not quiet:
        print(
            f"✅ {name}: no Access team cookie"
            if status == "ok"
            else f"✅ {name}: browser is down — nothing to sweep"
        )
    return 1 if status == "failed" or not written else 0


def _sweep_access_busy(port: int, why: str, *, quiet: bool, dry_run: bool) -> int:
    """A busy pass: nothing swept, state ``busy`` (not in a dry run), 75."""
    if not dry_run:
        _sweep_access_write(
            port, "busy", AccessSweep("busy", error=why), "sweep-access"
        )
    if not quiet:
        print(f"⏸ {_sweep_access_name()}: busy — {why}; not sweeping.")
    return BUSY_RC


def _sweep_access_list(port: int, *, quiet: bool) -> int:
    """`sweep-access -n`: the team cookies by ``<domain> <name>`` — reads
    only (``Storage.getCookies``): no delete, no journal, no state file."""
    name = _sweep_access_name()
    probe, ws_url = _sweep_endpoint(port, ACCESS_SWEEP_PROBE_S)
    if probe == "down":
        if not quiet:
            print(f"✅ {name}: browser is down — nothing to list")
        return 0
    res = (
        _cdp_ws_call(ws_url, "Storage.getCookies", {}, ACCESS_SWEEP_CDP_BUDGET_S)
        if ws_url
        else None
    )
    raw = (
        res.result.get("cookies")
        if res is not None
        and res.status == "ok"
        and not res.error
        and isinstance(res.result, dict)
        else None
    )
    if not isinstance(raw, list):
        why = probe if res is None else res.error or res.status or "no cookie list"
        print(f"❌ {name}: jar unreadable ({why})", file=sys.stderr)
        return 1
    team, _src = _access_team.configured_team_domain()
    labels = _access_team.team_cookie_labels(
        [c for c in raw if isinstance(c, dict)], team
    )
    if labels:
        print(
            f"{name}: {len(labels)} team cookie(s) (dry run, kept): {', '.join(labels)}"
        )
    elif not quiet:
        print(f"{name}: no Access team cookie (dry run)")
    return 0


def _sweep_access_one(port: int, *, quiet: bool, dry_run: bool) -> int:
    """`sweep-access` on THIS instance (also the `-A` child)."""
    if _maint_live() is not None:
        return _sweep_access_busy(
            port, "a guided login owns the browser", quiet=quiet, dry_run=dry_run
        )
    if dry_run:
        return _sweep_access_list(port, quiet=quiet)
    probe, _ws = _sweep_endpoint(port, ACCESS_SWEEP_PROBE_S)
    if probe == "down":
        return _sweep_access_record(port, AccessSweep("down"), quiet=quiet)
    try:
        reg = _registry_register(
            "browser.py",
            "sweep-access",
            port,
            wait_s=ACCESS_SWEEP_REG_WAIT_S,
            journal=False,
        )
    except SystemExit as exc:
        text = str(exc.code) if isinstance(exc.code, str) else ""
        if exc.code == BUSY_RC:
            why = "a guided login owns the browser"
        elif "being switched or stopped" in text:
            why = "the browser is being switched or stopped"
        else:
            reason = text.splitlines()[0] if text else f"exit {exc.code}"
            return _sweep_access_record(
                port, AccessSweep("failed", error=reason), quiet=quiet
            )
        return _sweep_access_busy(port, why, quiet=quiet, dry_run=False)
    try:
        sweep = _access_team_sweep_cdp(port, "sweep-access", quiet=True)
    finally:
        reg.release()
    return _sweep_access_record(port, sweep, quiet=quiet)


class _SweepChild(NamedTuple):
    """One `sweep-access -A` child's outcome."""

    rc: int
    stdout: str
    stderr: str
    timed_out: bool = False


#: tp#1963: `sweep-access -A` sweeps every instance in THIS process (was one
#: child interpreter per instance). Another instance's pass runs in its own
#: copy of this module — its INSTANCE, CACHE_DIR, registry, maintenance
#: record, journal and state file — loaded once (`_instance_module`).
_INSTANCE_MODULES: dict[str, Any] = {}
_INSTANCE_MODULES_LOCK = threading.Lock()


def _instance_module(inst: str) -> Any:
    """This module as instance `inst` sees it: itself when it IS that
    unpinned instance, else a copy executed with ``_INSTANCE_PIN = inst``
    (cached; no environment change, so concurrent passes stay safe)."""
    if inst == INSTANCE and DEFAULT_CDP_PORT == INSTANCE_PORTS[inst]:
        return sys.modules[__name__]
    with _INSTANCE_MODULES_LOCK:
        mod = _INSTANCE_MODULES.get(inst)
        if mod is not None:
            return mod
        name = f"_browser_instance_{inst or 'default'}"
        spec = importlib.util.spec_from_file_location(name, os.path.realpath(__file__))
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {__file__} for instance {inst!r}")
        mod = importlib.util.module_from_spec(spec)
        mod.__dict__["_INSTANCE_PIN"] = inst
        sys.modules[name] = mod  # dataclasses look their module up while it runs
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(name, None)
            raise
        _INSTANCE_MODULES[inst] = mod
        return mod


class _ThreadStreams(io.TextIOBase):
    """``sys.stdout``/``sys.stderr`` while `sweep-access -A` runs its passes
    as threads: a thread that `route`d itself writes into its own buffer
    (the old child's captured output), every other thread to `real`."""

    def __init__(self, real: Any) -> None:
        super().__init__()
        self.real = real
        self.local = threading.local()

    def route(self, buf: io.StringIO | None) -> None:
        self.local.buf = buf

    def writable(self) -> bool:
        return True

    def write(self, s: str) -> int:
        buf = getattr(self.local, "buf", None)
        return int((buf if buf is not None else self.real).write(s) or 0)

    def flush(self) -> None:
        if getattr(self.local, "buf", None) is None:
            with contextlib.suppress(Exception):
                self.real.flush()


@contextlib.contextmanager
def _thread_streams() -> Iterator[None]:
    """Install `_ThreadStreams` on stdout/stderr (kept when already there)."""
    if isinstance(sys.stdout, _ThreadStreams) and isinstance(
        sys.stderr, _ThreadStreams
    ):
        yield
        return
    saved = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _ThreadStreams(saved[0]), _ThreadStreams(saved[1])
    try:
        yield
    finally:
        sys.stdout, sys.stderr = saved


def _sweep_access_in(inst: str, *, quiet: bool, dry_run: bool) -> int:
    """`_sweep_access_one` of instance `inst`, on its own port."""
    mod = _instance_module(inst)
    return int(
        mod._sweep_access_one(mod.DEFAULT_CDP_PORT, quiet=quiet, dry_run=dry_run)
    )


def _sweep_access_child(
    inst: str, argv: Sequence[str], timeout_s: float
) -> _SweepChild:
    """Run ``sweep-access ARGV`` for `inst` in a thread of THIS process
    (tp#1963), its output captured, bounded by `timeout_s`: a pass that has
    not finished by then is a timed-out failure (its daemon thread is left
    behind; the process exits right after the fan-out)."""
    quiet, dry_run = "-q" in argv, "-n" in argv
    box: list[_SweepChild] = []

    def _work() -> None:
        out, err = io.StringIO(), io.StringIO()
        streams = [s for s in (sys.stdout, sys.stderr) if isinstance(s, _ThreadStreams)]
        if len(streams) == 2:
            streams[0].route(out)
            streams[1].route(err)
        rc = 1
        try:
            rc = _sweep_access_in(inst, quiet=quiet, dry_run=dry_run)
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else 1
            if isinstance(exc.code, str):
                print(exc.code, file=sys.stderr)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            print(f"❌ sweep-access: {_exc_line(exc)}", file=sys.stderr)
        finally:
            for s in streams:
                s.route(None)
        box.append(_SweepChild(rc, out.getvalue(), err.getvalue()))

    worker = threading.Thread(
        target=_work, name=f"sweep-pass-{inst or 'default'}", daemon=True
    )
    worker.start()
    worker.join(max(0.0, timeout_s))
    if not box:
        return _SweepChild(
            1, "", f"❌ sweep-access timed out after {timeout_s:g}s\n", True
        )
    return box[0]


def _sweep_access_fanout(
    argv: Sequence[str],
    *,
    child_timeout_s: float = ACCESS_SWEEP_CHILD_TIMEOUT_S,
    deadline_s: float = ACCESS_SWEEP_FANOUT_DEADLINE_S,
) -> int:
    """`sweep-access -A`: one pass per instance whose CDP port answers (a
    thread of this process, tp#1963: `_sweep_access_child`), ALL
    AT ONCE (a stalled instance costs its own `child_timeout_s`, capped at
    ACCESS_SWEEP_CHILD_TIMEOUT_S, never the others' time), bounded overall
    by `deadline_s`; output tagged per instance, exit `_worst_rc`. A child
    that times out or never reports is a journaled failure."""
    child_timeout_s = min(child_timeout_s, ACCESS_SWEEP_CHILD_TIMEOUT_S)
    results: dict[str, _SweepChild | None] = {}
    lock = threading.Lock()

    def _run(inst: str, iport: int) -> None:
        probe, _ws = _sweep_endpoint(iport, ACCESS_SWEEP_PROBE_S)
        res = (
            None
            if probe == "down"
            else _sweep_access_child(inst, argv, child_timeout_s)
        )
        with lock:
            results[inst] = res

    threads = [
        threading.Thread(
            target=_run,
            args=(inst, iport),
            name=f"sweep-{inst or 'default'}",
            daemon=True,
        )
        for inst, iport in INSTANCE_PORTS.items()
    ]
    end = time.monotonic() + deadline_s
    with _thread_streams():
        for t in threads:
            t.start()
        for t in threads:
            t.join(max(0.0, end - time.monotonic()))
    codes: list[int] = []
    dry_run = "-n" in argv  # a dry run journals and records nothing
    now = time.time()
    timeouts = {} if dry_run else _read_json_dict(ACCESS_SWEEP_TIMEOUTS_FILE) or {}
    for inst in INSTANCE_PORTS:
        name = inst or "default"
        tag = f"[{name}] "
        with lock:
            done = inst in results
            res = results.get(inst)
        if not done:
            res = _SweepChild(
                1, "", f"❌ sweep-access: no result within {deadline_s:g}s\n", True
            )
        if res is None:
            continue  # down: nothing to sweep
        for line in res.stdout.splitlines():
            print(tag + line)
        for line in res.stderr.splitlines():
            print(tag + line, file=sys.stderr)
        if not dry_run:
            seen = timeouts.get(name)
            prev: dict = seen if isinstance(seen, dict) else {}
            entry = {"timed_out": res.timed_out, "journal_ts": prev.get("journal_ts")}
            if res.timed_out and _sweep_failure_due(
                bool(prev.get("timed_out")), prev.get("journal_ts"), now
            ):
                _journal(
                    "access_sweep",
                    by="sweep-access -A",
                    sweep_instance=name,
                    status="failed",
                    error=res.stderr.strip()[:200],
                )
                entry["journal_ts"] = now
            timeouts[name] = entry
        codes.append(res.rc)
    if not dry_run:
        try:
            _json_write_atomic(ACCESS_SWEEP_TIMEOUTS_FILE, timeouts)
        except OSError as exc:
            print(
                f"❌ sweep-access: {ACCESS_SWEEP_TIMEOUTS_FILE} not written: "
                f"{_exc_line(exc)}",
                file=sys.stderr,
            )
    return _worst_rc(codes)


def cmd_sweep_access(
    port: int, *, all_instances: bool, quiet: bool, dry_run: bool, scheduled: bool
) -> int:
    """`sweep-access`: delete every Access team cookie of a running shared
    browser (every instance with `-A`). Exit 0 ok/down, 1 a failure, 75 busy
    — 0 under `-S` (the LaunchAgent: busy is the next minute's work)."""
    if all_instances and not _fanout_pinned_env():
        argv = (
            ["sweep-access"] + (["-q"] if quiet else []) + (["-n"] if dry_run else [])
        )
        rc = _sweep_access_fanout(argv)
    else:
        rc = _sweep_access_one(port, quiet=quiet, dry_run=dry_run)
    return 0 if scheduled and rc == BUSY_RC else rc


def _sweep_when(ts: object, now: float) -> str:
    """``HH:MM:SS (N ago)`` in local time for a state timestamp."""
    if not isinstance(ts, (int, float)) or isinstance(ts, bool):
        return "at an unknown time"
    clock = time.strftime("%H:%M:%S", time.localtime(float(ts)))
    return f"at {clock} ({_fmt_dur(max(0.0, now - float(ts)))} ago)"


def _doctor_access_sweep(log: list[str], now: float | None = None) -> None:
    """Doctor's last-pass line of `sweep-access` (tp#1468; doctor runs only
    while the browser is up): ❌ the last pass failed; ⚠ no pass recorded or
    the last one older than ACCESS_SWEEP_STALE_S (the LaunchAgent is not
    running); ⚠ only busy passes for longer than that (a stuck maintenance
    record or switch: no real sweep ran); ⚠ a drop in the last 24 h (labels
    and time); else ✅."""
    now = time.time() if now is None else now
    now_s: float = now
    check = "access sweep"
    state = _read_json_dict(ACCESS_SWEEP_STATE_FILE)

    def _fresh(value: object) -> bool:
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and now_s - float(value) <= ACCESS_SWEEP_STALE_S
        )

    if state is None:
        _doctor_add(log, "warn", check, f"no pass recorded yet — {ACCESS_SWEEP_REMEDY}")
    else:
        ts = state.get("ts")
        when = _sweep_when(ts, now)
        status = str(state.get("status") or "?")
        fresh = _fresh(ts)
        real = _sweep_last_real(state)
        real_ts = real.get("ts") if real is not None else None
        if status == "failed":
            _doctor_add(
                log,
                "fail",
                check,
                f"last pass {when} FAILED: {state.get('error') or '?'} — "
                f"{ACCESS_SWEEP_REMEDY}",
            )
        elif not fresh:
            _doctor_add(
                log,
                "warn",
                check,
                f"last pass {when} ({status}) is older than "
                f"{ACCESS_SWEEP_STALE_S:.0f} s while the browser is up — is the "
                f"LaunchAgent running? {ACCESS_SWEEP_REMEDY}",
            )
        elif not _fresh(real_ts):
            last = (
                f"the last real sweep ran {_sweep_when(real_ts, now)}"
                if real is not None
                else "no real sweep is recorded"
            )
            _doctor_add(
                log,
                "warn",
                check,
                f"last pass {when} was busy ({state.get('error') or '?'}) and "
                f"{last} — older than {ACCESS_SWEEP_STALE_S:.0f} s: a stuck "
                "maintenance record or switch keeps every pass busy "
                f"(`browser.py status`); {ACCESS_SWEEP_REMEDY}",
            )
        else:
            _doctor_add(log, "ok", check, f"last pass {when}: {status}")
    drop = state.get("last_drop") if state is not None else None
    if not isinstance(drop, dict):
        return
    dts = drop.get("ts")
    if (
        not isinstance(dts, (int, float))
        or now - float(dts) > ACCESS_SWEEP_DROP_WINDOW_S
    ):
        return
    labels = [str(lb) for lb in drop.get("labels") or []]
    _doctor_add(
        log,
        "warn",
        "access sweep drop",
        f"dropped {', '.join(labels) or '?'} {_sweep_when(dts, now)} — an "
        "agent's navigation reached the Access team domain",
    )


# The window property where the init script records its own read-back.
BROKER_STORAGE_PROOF_VAR = "__agentLoginStorageWritten"
# The init script _broker_write_storage installs: it sets the bundle's keys at
# document start, and only on the bundle's own origin (a redirect, an iframe
# or a later navigation elsewhere gets nothing), then reads them back BEFORE
# any app code runs and records the verdict (read-only) under
# BROKER_STORAGE_PROOF_VAR. Placeholders are JSON literals.
_BROKER_STORAGE_INIT_JS = (
    "(() => { const origin = __ORIGIN__; const kv = __KV__;"
    " if (location.origin !== origin) return;"
    " let ok = false;"
    " try { for (const [k, v] of Object.entries(kv)) localStorage.setItem(k, v);"
    " ok = Object.entries(kv).every(([k, v]) => localStorage.getItem(k) === v); }"
    " catch (e) {}"
    " try { Object.defineProperty(window, __PROOF__, {value: ok}); }"
    " catch (e) {} })();"
)
# The proof after load (the app has run): the init script wrote and read back
# every key on THIS document, and every key in `stable` is still present. The
# app may have rewritten a value (a token it renews on boot: Navidrome's
# JWT refresher, Home Assistant's hassTokens) — only a session it threw away
# (a key removed) fails. Whether the session is valid is the client proof's
# job. Names in, bool out.
_BROKER_STORAGE_CHECK_JS = (
    "keys => window[__PROOF__] === true"
    " && keys.every(k => localStorage.getItem(k) !== null)"
).replace("__PROOF__", json.dumps(BROKER_STORAGE_PROOF_VAR))


def _broker_storage_init_script(origin: str, kv: dict[str, str]) -> str:
    """The `_BROKER_STORAGE_INIT_JS` source for one origin's keys (never logged)."""
    return (
        _BROKER_STORAGE_INIT_JS.replace("__ORIGIN__", json.dumps(origin))
        .replace("__PROOF__", json.dumps(BROKER_STORAGE_PROOF_VAR))
        .replace("__KV__", json.dumps(kv))
    )


def _broker_write_storage(
    port: int, bundle: dict, touched_origins: list[str] | None = None
) -> int:
    """Write the bundle's localStorage keys, one background tab per origin.
    Every origin a write was ATTEMPTED on is appended to `touched_origins`
    first — a write that failed half-way (one key set, then a redirect) may
    still have changed it, so a rollback must cover it too.

    A SPA may redirect a session without its token away right after ``load``
    (the CSCS portal sends it to Keycloak), so a post-load ``setItem`` loses the
    race. Instead the tab starts on ``about:blank``, gets an init script that
    sets the keys at document start when ``location.origin`` is the bundle's
    origin, then navigates there (``STORAGE_PAGE_PATHS``: the CSCS portal's
    ``/profile/``, never its `/`). The proof is two-part: the init script read
    every value back at document start, before the app ran (the write landed
    on that page), and after load every key — all but the
    ``VOLATILE_STORAGE_KEYS`` — is still present. Values are not compared
    after load: an app may renew its token on boot (Navidrome answers every
    API call with a fresh JWT), which is a working session, not a failed
    write. Values never reach a log line — only key counts and origins.
    """
    written = 0
    storage = bundle.get("storage") or {}
    for origin, kv in storage.items() if isinstance(storage, dict) else []:
        if not isinstance(kv, dict) or _url_origin(str(origin)) != origin:
            continue
        if not str(origin).startswith("https://"):
            continue
        values = {str(k): str(v) for k, v in kv.items()}
        volatile = VOLATILE_STORAGE_KEYS.get(str(origin), frozenset())
        stable = [k for k in values if k not in volatile]

        def prepare(page, origin=origin, values=values) -> None:
            page.add_init_script(script=_broker_storage_init_script(origin, values))
            _broker_bypass_cache(page)

        def verify(page, origin=origin, stable=stable) -> bool:
            if _url_origin(page.url) != origin:  # redirected elsewhere: no proof
                return False
            return bool(page.evaluate(_BROKER_STORAGE_CHECK_JS, stable))

        if touched_origins is not None:
            touched_origins.append(str(origin))

        url = str(origin) + STORAGE_PAGE_PATHS.get(str(origin), "/")
        if _with_prepared_background_page(port, url, prepare, verify):
            written += len(values)
        else:
            print(
                f"⚠️ could not write {len(values)} localStorage key(s) on {origin}",
                file=sys.stderr,
            )
    return written


def _broker_gate(site: str) -> int | None:
    """The client gates before a broker login: a quarantined site never logs
    in; a SCHEDULED run (`login -s`) also needs the site promoted (fail
    closed). Returns the exit code of a refusal, None when it may go on."""
    scheduled = bool(_LOGIN_OPTS.get("scheduled"))
    q = _als.quarantined(site)
    if q is not None:
        _result_fail("precheck", "quarantined", f"after {q.get('phase')}")
        return _broker_fail(
            2,
            f"{site}: quarantined after a failed login ({q.get('phase')}, "
            f"{q.get('at_text')}) — release: ./agent-login.py -Q {site}",
        )
    if scheduled:
        allowed, code, why = _als.scheduled_gate(site)
        if not allowed:
            _result_fail("precheck", code, why)
            return _broker_fail(
                2, f"{site}: no scheduled login — {why} (./agent-login.py -p {site})"
            )
    return None


def _broker_refused(site: str, resp: dict) -> int:
    """Map a broker refusal: record phase/limit/screenshot, quarantine a
    post-submit failure, print the reason; the exit code."""
    code = str(resp.get("error"))
    detail = str(resp.get("detail") or "")
    _BROKER_REFUSALS[site] = (code, detail)
    if code == "held":
        return _broker_held(site, resp.get("txid"))
    phase = _phases.phase_for_error(code, resp.get("phase"), detail)
    submitted = resp.get("submitted")
    raw_diag = resp.get("diag")
    diag: dict = raw_diag if isinstance(raw_diag, dict) else {}
    limit = resp.get("limit") if isinstance(resp.get("limit"), dict) else None
    _result_fail(
        phase,
        str((limit or {}).get("state") or code) if phase == "limiter" else code,
        detail,
        submitted=submitted if isinstance(submitted, bool) else None,
        limit=limit,
        screenshot=str(diag.get("screenshot") or "") or None,
        stop_origin=_url_origin(str(diag.get("url") or "")),
    )
    # A blocked secondary action means the broker misreads this login form:
    # quarantined even when the password provably never left (no daily repeat).
    if _phases.post_submit(phase, submitted) or code == "secondary_action_blocked":
        with contextlib.suppress(Exception):
            _als.quarantine(site, phase, code)
    msg = f"{site}: {BROKER_ERRORS.get(code, code)}"
    _print_broker_diag(diag)
    if limit and limit.get("reset"):
        msg += f" — {limit['reset']}"
    return _broker_fail(
        4 if code in BROKER_NEEDS_ALBERT else 2,
        msg + (f" ({detail})" if detail else "") + f" [phase {phase}]",
    )


_TXID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")


def _broker_held(site: str, txid: object) -> int:
    """A credential rotation holds `site` (the broker's ``held``, or the
    ``held`` flag of its ``sites`` entry): exit ``BUSY_RC`` — skip and
    re-check later. Never a quarantine, never a failure: nothing was read,
    reserved or typed."""
    shown = txid if isinstance(txid, str) and _TXID_RE.match(txid) else "?"
    _result_fail("precheck", "held", f"rotation {shown}", submitted=False, txid=shown)
    print(
        f"⏸ held: rotation {shown} in progress — {site} skipped, re-check later",
        file=sys.stderr,
    )
    return BUSY_RC


def _broker_unavailable(site: str, exc: BrokerUnavailable) -> int:
    """The broker did not answer the login request: before it was even
    reached (precheck), or mid-request — then the password may have been
    typed (phase unknown) and the site is quarantined."""
    sent = not str(exc).startswith("no login broker at")
    _result_fail(
        "unknown" if sent else "precheck",
        "broker_unavailable",
        exc,
        submitted=None if sent else False,
    )
    if sent:
        with contextlib.suppress(Exception):
            _als.quarantine(site, "unknown", "broker_unavailable")
    return _broker_fail(3, str(exc))


_MALFORMED_KEY = "\0malformed"


def _broker_bundle_gap(bundle: dict, entry: dict | None) -> tuple[list[str], int, int]:
    """(origins the bundle holds NOTHING for, keys missing on the other
    origins, keys expected). Expected: every key the item names in the sites
    list (``storage_keys``) UNION every key the bundle itself declares (a
    broker since WS2; CSCS adds keys it finds at run time) — a bundle can add
    requirements, never drop the item's. A listed storage origin with no known
    key name (the deployed broker lists only ``storage_origins``) needs at
    least one key. A malformed declaration empties its origin (fails closed).
    Values are only checked for presence."""
    raw = bundle.get("storage")
    storage: dict = raw if isinstance(raw, dict) else {}

    def got(origin: object) -> dict:
        kv = storage.get(origin)
        return kv if isinstance(kv, dict) else {}

    need: dict[str, set[str]] = {}
    for source in ((entry or {}).get("storage_keys"), bundle.get("storage_keys")):
        for origin, keys in source.items() if isinstance(source, dict) else []:
            names = need.setdefault(str(origin), set())
            if isinstance(keys, list):
                names.update(str(k) for k in keys)
            else:
                names.add(_MALFORMED_KEY)
    for origin in (entry or {}).get("storage_origins") or []:
        need.setdefault(str(origin), set())
    empty: list[str] = []
    want = missing = 0
    for origin, names in need.items():
        have = got(origin)
        if not names:  # no name known: any key of that origin will do
            want += 1
            if not have:
                empty.append(origin)
            continue
        want += len(names)
        absent = [k for k in names if have.get(k) is None]
        if _MALFORMED_KEY in names or len(absent) == len(names):
            empty.append(origin)
        else:
            missing += len(absent)
    return empty, missing, want


def _broker_missing_required(site: str, bundle: dict) -> list[str]:
    """The ``REQUIRED_STORAGE_KEYS`` of `site` the bundle does not carry as a
    non-empty string (names only, never values) — checked before anything in
    the shared browser is touched."""
    raw = bundle.get("storage")
    storage: dict = raw if isinstance(raw, dict) else {}
    lacking = []
    for origin, keys in REQUIRED_STORAGE_KEYS.get(site, {}).items():
        kv = storage.get(origin)
        have = kv if isinstance(kv, dict) else {}
        for key in keys:
            value = have.get(key)
            if not isinstance(value, str) or not value.strip():
                lacking.append(key)
    return lacking


# Removes the named keys and proves they are gone (names in, bool out).
_BROKER_STORAGE_DROP_JS = (
    "keys => { for (const k of keys) localStorage.removeItem(k);"
    " return keys.every(k => localStorage.getItem(k) === null); }"
)


def _broker_drop_storage(port: int, bundle: dict, origins: list[str]) -> bool:
    """Remove the bundle's keys again on each of `origins` (every origin
    a write was attempted on; the injection failed); True when every origin
    confirmed they are gone."""
    storage = bundle.get("storage") if isinstance(bundle.get("storage"), dict) else {}
    ok = True
    for origin in origins:
        kv = (storage or {}).get(origin)
        keys = [str(k) for k in kv] if isinstance(kv, dict) else []

        def drop(page, origin=origin, keys=keys) -> bool:
            if _url_origin(page.url) != origin:
                return False
            return bool(page.evaluate(_BROKER_STORAGE_DROP_JS, keys))

        url = str(origin) + STORAGE_PAGE_PATHS.get(str(origin), "/")
        ok = (
            bool(_with_prepared_background_page(port, url, _broker_bypass_cache, drop))
            and ok
        )
    return ok


def _broker_rollback(
    port: int, bundle: dict, n_cookies: int, origins: list[str]
) -> str:
    """Best effort: undo a partial injection (the bundle's in-scope cookies,
    the keys written on `origins`). Never raises — the caller's own failure
    stays the result. ``complete`` / ``partial``."""
    complete = True
    if n_cookies:
        try:
            _broker_drop_cookies(port, bundle)
        except Exception:  # pylint: disable=broad-exception-caught
            complete = False
    if origins:
        try:
            complete = _broker_drop_storage(port, bundle, origins) and complete
        except Exception:  # pylint: disable=broad-exception-caught
            complete = False
    return "complete" if complete else "partial"


def _broker_drop_cookies(port: int, bundle: dict) -> int:
    """Delete the bundle's in-scope cookies from the shared browser again (a
    storage write failed after they were injected); the count deleted."""
    hosts = [str(h) for h in bundle.get("cookie_hosts") or []]
    scopes = _cookie_scopes_of(bundle)
    raw_names = bundle.get("cookie_names")
    names = [str(n) for n in raw_names] if isinstance(raw_names, list) else None
    gone = 0
    pw, browser = _connect(port)
    try:
        if not browser.contexts:
            return 0
        ctx = browser.contexts[0]
        for ck in ctx.cookies():
            if _broker_cookie_in_scope(
                str(ck.get("domain")),
                str(ck.get("name")),
                hosts,
                names,
                path=str(ck.get("path") or "/"),
                scopes=scopes,
                delete=True,
            ):
                ctx.clear_cookies(name=ck["name"], domain=ck["domain"], path=ck["path"])
                gone += 1
    finally:
        browser.close()
        pw.stop()
    return gone


def _broker_bundle_keys(bundle: dict) -> int:
    """How many storage keys injection must write: the bundle's keys on the
    origins `_broker_write_storage` writes to (a dict on an exact https
    origin) — the same filter, so the two counts compare."""
    raw = bundle.get("storage")
    storage: dict = raw if isinstance(raw, dict) else {}
    return sum(
        len(kv)
        for origin, kv in storage.items()
        if isinstance(kv, dict)
        and _url_origin(str(origin)) == origin
        and str(origin).startswith("https://")
    )


def _cscs_bundle_rejected(bundle: dict) -> bool:
    """The bundled CSCS token is REJECTED by the portal's API (every plausible
    scheme 401/403) — revoked between the broker's export and now, or from an
    older broker. Undecided (network, 5xx) is not a rejection: the proof after
    the injection decides then."""
    raw = bundle.get("storage")
    storage: dict = raw if isinstance(raw, dict) else {}
    kv = storage.get(CSCS_PORTAL_ORIGIN)
    values: dict = kv if isinstance(kv, dict) else {}
    token = str(values.get(BROKER_CSCS_TOKEN_KEY) or "").strip()
    method = values.get("waldur/auth/method")
    # Under the interaction lease: a tight budget (an undecided answer only
    # means the proof after the injection decides).
    deadline = time.monotonic() + BUNDLE_CHECK_BUDGET_S
    schemes = _portal_auth_scheme(method if isinstance(method, str) else None, deadline)
    state, _me, _scheme = _validate_portal_token(token, schemes, deadline)
    return state == PROOF_INVALID


# The pre-injection API check of a CSCS bundle, all calls together.
BUNDLE_CHECK_BUDGET_S = 8.0


# Server checks of a bundle BEFORE the shared browser is touched: True = the
# site's server rejects the session (it would log nobody in).
BUNDLE_REJECTED_CHECKS: dict[str, Callable[[dict], bool]] = {
    "cscs": _cscs_bundle_rejected
}


def _broker_bundle_refusal(site: str, bundle: dict, entry: dict | None) -> int | None:
    """The exit code when the bundle may not be injected (nothing touched
    yet): a required key is missing (``REQUIRED_STORAGE_KEYS``, e.g. CSCS's
    token), the site's server rejects the session (``BUNDLE_REJECTED_CHECKS``)
    or an origin holds none of its keys (`_broker_bundle_gap`) — phase
    ``bundle-export``. None: go on (a partial origin only warns)."""
    lacking = _broker_missing_required(site, bundle)
    if lacking:
        _result_fail(
            "bundle-export",
            "incomplete_bundle",
            f"no {', '.join(lacking)} in the session",
        )
        return _broker_fail(
            2,
            f"{site}: the broker's session lacks {', '.join(lacking)} — nothing injected.",
        )
    rejected = BUNDLE_REJECTED_CHECKS.get(site)
    if rejected is not None and rejected(bundle):
        _result_fail("bundle-export", "bundle_rejected", "the site's API rejects it")
        return _broker_fail(
            2,
            f"{site}: the site's API rejects the broker's session — nothing injected.",
        )
    empty, missing, want = _broker_bundle_gap(bundle, entry)
    if empty:
        _result_fail(
            "bundle-export",
            "incomplete_bundle",
            f"no storage key for {len(empty)} origin(s)",
        )
        return _broker_fail(
            2,
            f"{site}: the broker's session holds none of the storage "
            f"keys for {len(empty)} origin(s) — nothing injected.",
        )
    if missing:  # some keys of an origin: inject what is there
        _result_set(warning="partial_bundle", missing_keys=missing)
        print(
            f"⚠️ {site}: the broker's session lacks {missing} of {want} "
            "storage key(s) — injecting the rest.",
            file=sys.stderr,
        )
    return None


def _broker_fetch_inject(
    port: int,
    site: str,
    opts: dict[str, Any],
    entry: dict | None = None,
    *,
    refresh: bool = False,
) -> tuple[int | None, dict, int, int]:
    """Under the interaction lease: request the bundle, check it is complete
    (`_broker_bundle_gap`; else phase ``bundle-export``, nothing touched),
    replace the site's cookies, write its storage keys (all of them, else
    phase ``storage-inject``). (exit code of a failure or None, bundle,
    cookies injected, storage keys written). `refresh`: a ``refresh_only``
    re-export over a session that still works — its own deadline breadcrumb
    (never quarantined) and no rollback of a short write (that would remove
    the still-valid session)."""
    pw, browser = _connect(port)
    connected = True
    try:
        with _interaction_lease(f"login {site}"):
            _deadline_step("broker:refresh" if refresh else "broker:request")
            try:
                # Budget truth (tp#3206 B2): from here a browser stop is no
                # longer "nothing sent" — the trial stays spent.
                _result_set(request_sent=True)
                resp = _broker_request("login", site=site, **opts)
            except BrokerUnavailable as exc:
                return _broker_unavailable(site, exc), {}, 0, 0
            if not resp.get("ok"):
                return _broker_refused(site, resp), {}, 0, 0
            if (
                "candidate_sentinel" in opts
                and resp.get("candidate_verified") is not True
            ):
                # An older broker ignores candidate_sentinel and logs in with
                # its own (weak) proof: nothing was verified two-sided.
                _result_fail(
                    "broker-proof",
                    "candidate_unverifiable",
                    "the broker did not verify the candidate (an older broker?)",
                )
                return (
                    _broker_fail(
                        2,
                        f"{site}: the broker did not verify the candidate sentinel "
                        "(it may predate WS1a) — nothing injected, nothing verified.",
                    ),
                    {},
                    0,
                    0,
                )
            _result_set(fresh_auth=bool(resp.get("fresh_auth")), submitted=None)
            raw_bundle = resp.get("bundle")
            bundle: dict = raw_bundle if isinstance(raw_bundle, dict) else {}
            refused = _broker_bundle_refusal(site, bundle, entry)
            if refused is not None:
                return refused, bundle, 0, 0
            renewal = bundle.get("session_refresh")
            if isinstance(renewal, str):
                _result_set(session_refresh=renewal)
            if renewal == "failed":
                print(
                    f"⚠️ {site}: the broker could not renew the session token — it "
                    "keeps its old expiry.",
                    file=sys.stderr,
                )
            _deadline_step("broker:cookies")
            if opts.get("diag"):
                n_cookies = _broker_replace_cookies_diag(browser, bundle, resp)
            else:
                n_cookies = _broker_replace_cookies(browser, bundle)
            browser.close()
            pw.stop()
            connected = False
            _deadline_step("broker:storage")
            origins_written: list[str] = []
            n_keys = _broker_write_storage(port, bundle, origins_written)
            print(
                f"Injected {n_cookies} cookie(s) and {n_keys} storage key(s) for {site}."
            )
            want_keys = _broker_bundle_keys(bundle)
            if n_keys != want_keys:
                _result_fail(
                    "storage-inject", "storage_failed", f"{n_keys} of {want_keys} keys"
                )
                # No half session: what was just injected goes again (not on a
                # refresh: the session it renews still works).
                undone = (
                    "skipped (refresh)"
                    if refresh
                    else _broker_rollback(port, bundle, n_cookies, origins_written)
                )
                _result_set(rollback=undone)
                msg = (
                    f"{site}: wrote {n_keys} of {want_keys} storage key(s); "
                    f"the partial injection was rolled back ({undone})."
                )
                return _broker_fail(2, msg), bundle, n_cookies, n_keys
            return None, bundle, n_cookies, n_keys
    finally:
        if connected:
            browser.close()
            pw.stop()


# Removes each key ONLY while it still holds the bundle's value; true when
# none of them holds it any more (names and values in, bool out).
_BROKER_STORAGE_CAS_DROP_JS = (
    "kv => { for (const [k, v] of Object.entries(kv))"
    " if (localStorage.getItem(k) === v) localStorage.removeItem(k);"
    " return Object.entries(kv).every(([k, v]) => localStorage.getItem(k) !== v); }"
)


def _broker_drop_bundle_cookies(port: int, bundle: dict) -> int:
    """Delete the shared browser's cookies that are still EXACTLY one of the
    bundle's (name, domain, path and value); the count deleted."""
    ours = {
        (str(c.get("name")), str(c.get("domain")), str(c.get("path") or "/")): str(
            c.get("value")
        )
        for c in bundle.get("cookies") or []
        if isinstance(c, dict)
    }
    if not ours:
        return 0
    gone = 0
    pw, browser = _connect(port)
    try:
        if not browser.contexts:
            return 0
        ctx = browser.contexts[0]
        for ck in ctx.cookies():
            key = (str(ck.get("name")), str(ck.get("domain")), str(ck.get("path")))
            if key in ours and ours[key] == str(ck.get("value")):
                ctx.clear_cookies(name=ck["name"], domain=ck["domain"], path=ck["path"])
                gone += 1
    finally:
        browser.close()
        pw.stop()
    return gone


def _broker_undo_injection(port: int, site: str, bundle: dict) -> str:
    """Compare-and-swap undo of an injection the site rejected, under the
    interaction lease: only cookies and storage keys that still hold the
    bundle's exact values are removed. Never raises; ``complete`` /
    ``partial``."""
    raw = bundle.get("storage")
    storage: dict = raw if isinstance(raw, dict) else {}
    complete = True
    try:
        with _interaction_lease(f"undo {site}", wait_s=UNDO_LEASE_WAIT_S):
            try:
                _broker_drop_bundle_cookies(port, bundle)
            except Exception:  # pylint: disable=broad-exception-caught
                complete = False
            for origin in _written(bundle):
                kv = {str(k): str(v) for k, v in storage[origin].items()}
                complete = _broker_undo_storage(port, origin, kv) and complete
    except (Exception, SystemExit):  # pylint: disable=broad-exception-caught
        # The lease or a client registration was not available (a guided
        # login, BUSY): the login still ends with exit 2 and `rollback`.
        complete = False
    return "complete" if complete else "partial"


# How long the undo waits for the interaction lease (it never blocks a
# finished login long; busy -> "partial").
UNDO_LEASE_WAIT_S = 5.0
# The undo's compare-and-swap as a document-start script on the bundle's own
# origin (like the injection): it runs before the app, so a dead-token page
# that redirects to the IdP right after load cannot outrun it.
_BROKER_STORAGE_CAS_INIT_JS = (
    "(() => { const origin = __ORIGIN__; const kv = __KV__;"
    " if (location.origin !== origin) return;"
    " try { for (const [k, v] of Object.entries(kv))"
    " if (localStorage.getItem(k) === v) localStorage.removeItem(k); }"
    " catch (e) {} })();"
)


def _broker_undo_storage(port: int, origin: str, kv: dict[str, str]) -> bool:
    """Compare-and-swap removal of `kv` on `origin` (init script at document
    start, then read back). A page the app already moved off the origin is
    checked once more on ``/robots.txt`` of the origin (no app runs there;
    the init script runs again, idempotent). True when none of the bundle's
    values is left."""
    script = _BROKER_STORAGE_CAS_INIT_JS.replace(
        "__ORIGIN__", json.dumps(origin)
    ).replace("__KV__", json.dumps(kv))

    def prepare(page) -> None:
        page.add_init_script(script=script)
        _broker_bypass_cache(page)

    def gone(page) -> bool:
        if _url_origin(page.url) != origin:
            page.goto(origin + "/robots.txt", wait_until="domcontentloaded")
            if _url_origin(page.url) != origin:
                return False
        return bool(page.evaluate(_BROKER_STORAGE_CAS_DROP_JS, kv))

    url = origin + STORAGE_PAGE_PATHS.get(origin, "/")
    return bool(_with_prepared_background_page(port, url, prepare, gone))


def _written(bundle: dict) -> list[str]:
    """The origins `_broker_write_storage` writes for `bundle` (same filter)."""
    raw = bundle.get("storage")
    storage: dict = raw if isinstance(raw, dict) else {}
    return [
        str(o)
        for o, kv in storage.items()
        if isinstance(kv, dict)
        and _url_origin(str(o)) == o
        and str(o).startswith("https://")
    ]


def _broker_inject_phase(bundle: dict, n_cookies: int, n_keys: int) -> None:
    """After a failed verify: blame the injection when it visibly fell short."""
    storage = bundle.get("storage") if isinstance(bundle.get("storage"), dict) else {}
    want = sum(len(v) for v in (storage or {}).values() if isinstance(v, dict))
    if bundle.get("cookies") and not n_cookies:
        _result_fail(
            "cookie-inject", "no_cookies", "no cookie of the bundle was injected"
        )
    elif n_keys < want:
        _result_fail("storage-inject", "storage_failed", f"{n_keys} of {want} keys")


# One return per verdict of the free check, in the order they are decided.
def _broker_already(  # pylint: disable=too-many-return-statements
    port: int, site: str
) -> int | None:
    """`_broker_login`'s free check: logged in → its token kept fresh
    (`_broker_keep_fresh`) and the follow-up's exit code — or, when its
    session is due for renewal (`_SESSION_DUE`), None with ``renewal: due``;
    a refresh-only run that is not logged in → 2; a Cloudflare Access login
    instead of the check page (off-LAN) → 2, phase ``precheck``, code
    ``access_gated``, never a broker request; None → go on with the gated
    broker login."""
    _SESSION_LEFT.pop(site, None)
    _SESSION_DUE.pop(site, None)
    rc = _broker_logged_in(port, site)
    if rc == 2 and _RESULT.get("code") == "access_gated":
        return 2  # off-LAN: the broker could not reach it either
    # A `wrong_account` check has already cleared the foreign session
    # (`_broker_clear_foreign`): logged out now — the normal login goes on.
    if rc == 2 and _RESULT.get("code") in IDENTITY_STOP_CODES:
        # WS5: a login cannot fix these (wrong admin rights) or could not be
        # proven afterwards (the broker blocks or rate-limits the site's
        # account checks, the site's API cannot tell) — no broker request.
        return 2
    if rc == 0:
        _result_set(route="already")
        if (
            _SESSION_DUE.get(site)
            and not _LOGIN_OPTS.get("refresh_only")
            and _session_renewal_claim(site)
        ):
            age = _RESULT.get("session_age_d")
            print(
                f"↻ {site}: the session's last fresh login is "
                + (f"{age} d old" if age is not None else "not on record")
                + f" (renew at {_RESULT.get('max_session_days')} d) — renewing "
                "it with a fresh login while it still works"
            )
            _result_set(route="broker", renewal="due")
            return None
        if _broker_keep_fresh(port, site) is not None:
            _deadline_step("broker:after")
            return _broker_after_login(port, site)
        _result_set(route="broker")  # the session ended: the normal path
        rc = 2
    if _LOGIN_OPTS.get("refresh_only") and rc == 2:
        _result_fail("client-proof", "logged_out", "a refresh never logs in")
        return _broker_fail(
            2, f"{site}: not logged in — a refresh-only run never logs in."
        )
    return None if rc == 2 else rc


def _broker_login(port: int, site: str) -> int:
    """Log the shared browser into broker site `site` via a session bundle.

    Gates first (`_broker_gate`: quarantine, scheduled + pending). Already
    logged in → no broker call — unless the session is due for renewal
    (``max_session_days``, `_broker_note_session_age`): then a gated fresh
    login replaces it, and when that fails while the old session still works
    the answer stays "logged in" (exit 0, ``renewal: failed`` in the result
    record, a warning). Else: interaction lease (gate first, via `_connect`,
    then the lease — the documented lock order), request the bundle, replace
    the site's in-scope cookies, write its storage keys, then verify with
    `_broker_check_entry`. Every exit records its phase (`-R`).
    """
    _BROKER_REFUSALS.pop(site, None)
    _result_set(broker_site=site, route="broker")
    gated = _broker_identity_gate(site, port)  # before any check, request or inject
    if gated is not None:
        return gated
    candidate = _LOGIN_OPTS.get("candidate")
    _deadline_step("broker:precheck")
    if not candidate:  # the free check first: logged in = done, gates or not
        done = _broker_already(port, site)
        if done is not None:
            if _LOGIN_OPTS.get("diag"):
                print(
                    f"-G: {site} needed no broker login here — no bundle, no "
                    "diagnostics (they come with a broker login only).",
                    file=sys.stderr,
                )
            return done
    renewing = _RESULT.get("renewal") == "due"
    rc = _broker_login_gated(port, site, candidate)
    if renewing:
        return _broker_renewal_end(port, site, rc)
    return rc


def _broker_renewal_end(port: int, site: str, rc: int) -> int:
    """After a renewal login (``renewal: due``): done → ``renewed``; failed
    while the OLD session still passes the check → exit 0 with
    ``renewal: failed`` and where it stopped (a quarantine after a submit
    stays); failed and logged out → its own exit code."""
    if rc == 0:
        _result_set(renewal="renewed")
        return 0
    phase, code = str(_RESULT.get("phase") or ""), str(_RESULT.get("code") or "")
    detail = _RESULT.get("detail")
    if _broker_logged_in(port, site) != 0:
        _result_fail(phase or "unknown", code or "login_failed", detail or "")
        return rc
    _result_set(renewal="failed", renewal_phase=phase, renewal_code=code)
    print(
        f"⚠️ {site}: renewing the session failed ({_phases.text(phase, code)}); "
        "the current session still works — it ends at the server's session "
        "limit unless a renewal succeeds first.",
        file=sys.stderr,
    )
    return 0


# One return per exit code of the broker contract (0 / 2 / 3 / 4) + the cscs follow-up.
def _broker_login_gated(  # pylint: disable=too-many-return-statements
    port: int, site: str, candidate: Any
) -> int:
    """`_broker_login` after the free check: gates, the broker request, the
    injection and the verify."""
    rc_gate = _broker_gate(site)  # only before a broker login
    if rc_gate is not None:
        return rc_gate
    entry, rc = _broker_login_entry(site)
    if entry is None:
        return rc
    # `-G`: value-free diagnostics of the bundle and the injection
    opts: dict[str, Any] = {"diag": True} if _LOGIN_OPTS.get("diag") else {}
    if _LOGIN_OPTS.get("scheduled"):
        # WS3: a promotion holds for ONE configuration of the item.
        allowed, code, why = _als.scheduled_gate(
            site, config=_onboarding.config_digest(entry)
        )
        if not allowed:
            _result_fail("precheck", code, why)
            return _broker_fail(
                2, f"{site}: no scheduled login — {why} (./agent-login.py -p {site})"
            )
        opts["scheduled"] = True
    if candidate:
        opts["candidate_sentinel"] = str(candidate)
    failed, bundle, n_cookies, n_keys = _broker_fetch_inject(port, site, opts, entry)
    if failed is not None:
        return failed
    _deadline_step("broker:verify")
    # The verify claims the item's account (a candidate sentinel included):
    # a multi-account item passes only with the server identity proof.
    if (
        _broker_check_entry(
            port, site, entry, sentinel=candidate or None, claims_account=True
        )
        != 0
    ):
        # Only when the site's API itself rejected the injected session (a
        # server proof said `invalid`) — never on a missing sentinel, a 4xx or
        # a slow SPA, which may still hold a working session. Only values that
        # are still exactly the bundle's go (a session another login installed
        # meanwhile stays); a candidate check never undoes.
        dead = _RESULT.get("server_proof") == PROOF_INVALID and not candidate
        if _RESULT.get("code") not in _IDENTITY_MESSAGES:  # keep a WS5 verdict
            _broker_inject_phase(bundle, n_cookies, n_keys)
        if dead:
            _result_set(rollback=_broker_undo_injection(port, site, bundle))
        return _broker_fail(
            2, f"{site}: session injected but the site is not logged in."
        )
    if candidate:
        print(
            f"✓ candidate sentinel verified for {site} (absent before, present "
            f"after the login): broker-add.py … -L {json.dumps(candidate)}"
        )
    if _RESULT.get("fresh_auth") is True:  # injected and verified
        _broker_note_fresh_auth(site, entry)
        if "renew_due" in _RESULT:  # the verify judged the OLD record
            _broker_note_session_age(site, entry)
    _record_login_event(site, "broker")
    _deadline_step("broker:after")
    return _broker_after_login(port, site)


def _broker_keep_fresh(port: int, site: str) -> bool | None:
    """After a passing free check: renew the stored session token when the
    item has a refresher (`session_refresh`) and less than
    ``BROKER_REFRESH_MIN_LEFT_S`` is left (expired included) — a broker
    ``refresh_only`` re-export that never reaches a password. True renewed (or
    not due), False the refresh did not happen but the session still works,
    None the session is gone (`login`: the normal path takes over; it may log
    in, under its gates — a refresh-only run reports "not logged in")."""
    left = _SESSION_LEFT.get(site)
    if not isinstance(left, int) or left >= BROKER_REFRESH_MIN_LEFT_S:
        return True
    entry, _rc = _broker_entry_or_rc(site)
    if entry is None or not entry.get("session_refresh"):
        return True
    hours = max(left, 0) / 3600
    print(
        f"↻ {site}: session token has {hours:.1f} h left — asking the broker to renew it"
    )
    _deadline_step("broker:refresh")
    failed, _bundle, _c, _k = _broker_fetch_inject(
        port, site, {"refresh_only": True}, entry, refresh=True
    )
    if failed is None and _broker_check_entry(port, site, entry) == 0:
        _result_set(refresh="refreshed")
        print(f"✓ {site}: session token renewed (no password).")
        return True
    code = _BROKER_REFUSALS.get(site, ("", ""))[0]
    outcome = "unavailable" if code == "refresh_unavailable" else "failed"
    _result_set(refresh=outcome)
    if outcome == "unavailable" and not _LOGIN_OPTS.get("refresh_only"):
        # The broker's own session is gone: renew through the normal path now,
        # while the shared one still works (the WS1a gates apply there).
        return None
    if _broker_logged_in(port, site) != 0:
        return None
    print(
        f"⚠️ {site}: the session token was not renewed ({outcome}); it still works "
        f"for {hours:.1f} h.",
        file=sys.stderr,
    )
    return False


def _broker_after_login(port: int, site: str) -> int:
    """Site-specific follow-up once logged in: CSCS caches its API token."""
    if site != "cscs":
        return 0
    rc = cmd_token(port)
    if rc != 0:
        _result_fail(
            "consumer-followup", "followup_failed", f"browser.py token exit {rc}"
        )
    return rc


def cmd_try_sentinel(port: int, site_name: str, sentinel: str) -> int:
    """`logged-in SITE -x CSS`: is CSS an AUTHENTICATED sentinel? Two-sided and
    free: PRESENT on the check page in the shared browser (status, origin,
    visible) and ABSENT there in a fresh logged-out profile inside the broker
    (op `sentinel_absent`: no secret, no limiter). Exit 0 only when both hold."""
    site = _broker_canonical_site(site_name.strip().lower())
    try:
        entry = _broker_site(site)
    except BrokerUnavailable as exc:
        return _broker_fail(3, str(exc))
    if entry is None:
        return _broker_fail(2, f"{site}: not listed by the broker.")
    if _is_fill_only(entry):
        _fill_only_exit(site, entry)
    present = _broker_check_entry(port, site, entry, sentinel=sentinel) == 0
    try:
        resp = _broker_request("sentinel_absent", site=site, sentinel=sentinel)
    except BrokerUnavailable as exc:
        return _broker_fail(3, str(exc))
    if not resp.get("ok"):
        code = str(resp.get("error"))
        return _broker_fail(2, f"{site}: {BROKER_ERRORS.get(code, code)}")
    logged_out_ok = bool(resp.get("loaded")) and resp.get("present") is False
    print(
        f"{'✓' if present else '✗'} present when logged in (shared Chromium)\n"
        f"{'✓' if logged_out_ok else '✗'} absent when logged out "
        f"(fresh broker profile: loaded={resp.get('loaded')}, "
        f"status={resp.get('status')}, present={resp.get('present')})"
    )
    if present and logged_out_ok:
        print(f"✅ {site}: {sentinel!r} is an authenticated sentinel")
        return 0
    print(f"❌ {site}: {sentinel!r} does not prove a login", file=sys.stderr)
    return 2


def cmd_broker_sites() -> int:
    """Table of the broker's sites: id, fill origins, status."""
    try:
        sites = _broker_sites()
    except BrokerUnavailable as exc:
        return _broker_fail(3, str(exc))
    if not sites:
        print("(no items in Bitwarden agent-logins)")
        return 0
    rows = [("SITE", "FILL ORIGINS", "CHECK", "STATUS")]
    for s in sorted(sites, key=lambda e: str(e.get("site"))):
        status = f"refused: {s.get('reason') or '?'}" if s.get("refused") else "ok"
        if _is_fill_only(s) and not s.get("refused"):
            status = "fill-only (safari.py -L)"
        check = str(s.get("check_url") or "") or (
            "sentinel" if s.get("logged_in_selector") else "-"
        )
        rows.append(
            (
                str(s.get("site")),
                ", ".join(s.get("fill_origins") or []) or "-",
                check,
                status,
            )
        )
    w0 = max(len(r[0]) for r in rows)
    w1 = max(len(r[1]) for r in rows)
    w2 = max(len(r[2]) for r in rows)
    for r in rows:
        print(f"{r[0]:<{w0}}  {r[1]:<{w1}}  {r[2]:<{w2}}  {r[3]}")
    return 0


# One return per refusal, then per clearing step.
def cmd_broker_logout(port: int, site_name: str) -> int:  # pylint: disable=too-many-return-statements
    """Drop the broker's own profile for SITE and delete SITE's in-scope cookies
    and its declared localStorage keys (`_logout_storage_plan`, read back;
    exit 2 when that cannot be confirmed) from the shared browser (the session
    ends here; server-side sessions live on until the site expires them).
    A ``SAFARI_BUILTIN`` site (notion, slack, openai, m365) goes to
    `cmd_builtin_logout` BEFORE the broker lookup: the broker's fill-only
    item of the same name would refuse, and its op is never called."""
    site = site_name.strip().lower()
    if site in _safari.SAFARI_BUILTIN:
        return cmd_builtin_logout(port, site)
    try:
        entry = _broker_site(site)
        if _is_fill_only(entry):  # no session, no profile: never logged in
            _fill_only_exit(site, entry or {})
        # WS5: never clear a session in another instance's browser (that
        # would be a sibling account's), nor drop the profile from there.
        wrong = None if entry is None else _instance_gate(site, entry, port, "logout")
        if wrong is not None:
            return wrong
        resp = _broker_request("logout", site=site)
    except BrokerUnavailable as exc:
        return _broker_fail(3, str(exc))
    if not resp.get("ok"):
        code = str(resp.get("error"))
        return _broker_fail(2, f"{site}: {BROKER_ERRORS.get(code, code)}")
    print(
        f"✓ broker profile for {site} removed."
        if resp.get("removed")
        else f"✓ broker had no profile for {site}."
    )
    if entry is None:
        return _broker_fail(
            2,
            f"{site} is not listed by the broker — its cookie scope is unknown, so "
            "no cookie in the shared browser was touched.",
        )
    names = _item_cookie_names(entry)
    try:
        gone = _broker_clear_cookies(port, site, entry, names, why="logout")
    except SharedJarMissing as exc:
        return _broker_fail(2, f"{site}: its cookies could NOT be deleted ({exc})")
    print(f"✓ deleted {gone} {site} cookie(s) from the shared browser.")
    # WS3: a storage-token session (NPM, Jellyfin, ABS …) lives in
    # localStorage — cookies alone do not end it.
    plan = _logout_storage_plan(entry)
    if not plan:
        return 0
    try:
        keys = _broker_clear_foreign_storage(port, site, plan)
    except ForeignStorageError as exc:
        return _broker_fail(
            2, f"{site}: its storage keys could NOT be confirmed cleared ({exc})"
        )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        return _broker_fail(
            2,
            f"{site}: its storage keys could NOT be cleared ({type(exc).__name__})",
        )
    print(f"✓ deleted {keys} {site} storage key(s) from the shared browser.")
    return 0


def _logout_storage_plan(entry: dict) -> dict[str, list[str]]:
    """``{origin: keys}`` a logout clears in THIS browser: the item's
    declared ``storage_keys`` (what its bundle injected, on their origins)
    plus its identity recipe's token / claim keys
    (`identity.foreign_storage_keys`). Names only, https origins only."""
    plan: dict[str, set[str]] = {}
    raw = entry.get("storage_keys")
    for origin, keys in raw.items() if isinstance(raw, dict) else []:
        if isinstance(origin, str) and origin.startswith("https://"):
            plan.setdefault(origin, set()).update(
                k for k in _identity.str_list(keys) if k
            )
    for origin, keys in _identity.foreign_storage_keys(entry).items():
        plan.setdefault(origin, set()).update(keys)
    return {o: sorted(k) for o, k in plan.items() if k}


def _broker_clear_cookies(
    port: int, site: str, entry: dict, names: list[str] | None, *, why: str
) -> int:
    """Delete `site`'s cookies (its cookie scopes — on a path-scoped host
    only inside its paths; only `names` when given) from THIS browser under
    the interaction lease; how many went. Nothing else: no storage, never
    the broker's profile. Raises `SharedJarMissing` when the attach shows no
    default context (tp#1468: an isolated ``new_context()`` would delete
    nothing and look like success)."""
    hosts = [str(h) for h in entry.get("cookie_hosts") or []]
    scopes = _cookie_scopes_of(entry)
    pw, browser = _connect(port)
    try:
        with _interaction_lease(f"{why} {site}"):
            ctx = _shared_jar(browser, f"{why} {site}")
            doomed = _scope_cookies(ctx.cookies(), hosts, names, scopes)
            for ck in doomed:
                ctx.clear_cookies(name=ck["name"], domain=ck["domain"], path=ck["path"])
    finally:
        browser.close()
        pw.stop()
    return len(doomed)


def _scope_cookies(
    cookies: Sequence[Mapping[str, Any]],
    hosts: Sequence[str],
    names: list[str] | None,
    scopes: Sequence[Any] | None = None,
) -> list[Mapping[str, Any]]:
    """The cookies a delete of a site's scope takes (logout, the foreign
    clear): on its cookie hosts or their subdomains (never a parent domain)
    — with `scopes`, inside their paths or on an ancestor path of them —,
    identity-provider hosts only when named exactly, only `names` when given
    (`_broker_cookie_in_scope`, ``delete``)."""
    return [
        ck
        for ck in cookies
        if _broker_cookie_in_scope(
            str(ck.get("domain")),
            str(ck.get("name")),
            hosts,
            names,
            path=str(ck.get("path") or "/"),
            scopes=scopes,
            delete=True,
        )
    ]


def _item_cookie_names(entry: dict) -> list[str] | None:
    """The item's `cookie_names` allowlist, None when it has none."""
    raw = entry.get("cookie_names")
    return [str(n) for n in raw] if isinstance(raw, list) else None


def _broker_clear_foreign(port: int, site: str, entry: dict) -> str:
    """The identity proof found ANOTHER account's session in THIS browser:
    delete it here at once — the item's cookies on its cookie hosts and
    their subdomains, its `cookie_names` only when it has them (as `logout`
    does); for an item whose recipe authenticates from localStorage (ABS,
    Navidrome) also its storage keys on its check / fill origins
    (`identity.foreign_storage_keys`, `_broker_clear_foreign_storage`);
    never anything else, never the broker's profile (that holds the RIGHT
    account). No sibling may live in this instance (the broker refuses two
    accounts of one site per instance), so such a session is always
    foreign. The next check then sees no sentinel: no further challenge, no
    further mismatch for the broker's guard. Not a login: no gate applies.
    Returns the message suffix (fixed words and counts)."""
    plan = _identity.foreign_storage_keys(entry)
    failed: list[str] = []
    gone: int | None = None
    try:
        gone = _broker_clear_cookies(
            port, site, entry, _item_cookie_names(entry), why="clear-foreign"
        )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        failed.append(type(exc).__name__)
    _result_set(foreign_cleared=gone)
    if not plan:
        if failed:
            return f" — the foreign session could NOT be cleared ({failed[0]})"
        return (
            f" — foreign session cleared ({gone} cookie(s) in this browser; storage "
            "and the broker's profile untouched)"
        )
    keys: int | None = None
    try:
        keys = _broker_clear_foreign_storage(port, site, plan)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        why = exc if isinstance(exc, ForeignStorageError) else type(exc).__name__
        failed.append(f"storage: {why}")
    _result_set(foreign_storage_cleared=keys)
    if failed:
        return f" — the foreign session could NOT be cleared ({'; '.join(failed)})"
    return (
        f" — foreign session cleared ({gone} cookie(s) and {keys} storage key(s) "
        "in this browser; the broker's profile untouched)"
    )


class ForeignStorageError(RuntimeError):
    """A foreign session's storage keys could not be confirmed gone (the
    message is fixed words and counts)."""


# The clear tab's document: served by the tab's own route (no request reaches
# the site, no app code runs that could write its token back). It carries a
# fresh nonce per call: the clear runs only in a document that proves it is
# this one — never in an app shell a service worker answered instead.
FOREIGN_CLEAR_META = "agent-login-clear"


def _foreign_clear_doc(nonce: str) -> str:
    """The clear tab's blank document, marked with `nonce` (hex)."""
    return (
        f'<!doctype html><meta name="{FOREIGN_CLEAR_META}" content="{nonce}">'
        "<title>clear</title>"
    )


# Run in an isolated world of the clear tab (`_evaluate_isolated`): only in
# OUR document (the nonce) with no service worker controlling it, remove
# `keys` from the origin's localStorage. How many were there; -2 not our
# document, -3 a controlling service worker, -1 a key still present after.
# Names and the nonce in, a count out.
_FOREIGN_CLEAR_JS = (
    "([nonce, keys]) => {"
    f" const m = document.querySelector('meta[name=\"{FOREIGN_CLEAR_META}\"]');"
    " if (!m || m.getAttribute('content') !== nonce) return -2;"
    " if (navigator.serviceWorker && navigator.serviceWorker.controller) return -3;"
    " let n = 0;"
    " for (const k of keys) if (localStorage.getItem(k) !== null)"
    " { localStorage.removeItem(k); n++; }"
    " return keys.every(k => localStorage.getItem(k) === null) ? n : -1; }"
)
# Why an origin was not cleared (fixed words for the message).
_FOREIGN_CLEAR_WHY = {
    -1: "keys remain",
    -2: "not our document",
    -3: "a service worker controls the page",
}


def _foreign_clear_route(route: Any, url: str, nonce: str) -> None:
    """The clear tab's route: its own navigation to `url` gets the blank
    document of that origin marked with `nonce`, every other request is
    aborted."""
    req = route.request
    if req.url == url and req.is_navigation_request():
        route.fulfill(
            status=200, content_type="text/html", body=_foreign_clear_doc(nonce)
        )
    else:
        route.abort()


def _foreign_clear_origin(port: int, origin: str, keys: Sequence[str]) -> int | str:
    """`_broker_clear_foreign_storage` for ONE origin: the count of keys
    removed, or why nothing was (fixed words). Fails closed: no service
    worker bypass for this tab, a page that is not our nonce-marked
    document (a worker or anything else answered the navigation), or a
    controlling worker → nothing is removed."""
    url = f"{origin}/"
    nonce = secrets.token_hex(16)
    why: dict[str, str] = {}

    def prepare(page: Any) -> None:
        if not _broker_bypass_cache(page):
            why["why"] = "service worker bypass not applied"
            raise ForeignStorageError(why["why"])

        def handle(route: Any) -> None:  # one parameter: no request arg
            _foreign_clear_route(route, url, nonce)

        page.route("**/*", handle)

    def drop(page: Any) -> int | None:
        if _url_origin(page.url) != origin:
            why["why"] = "the tab left the origin"
            return None
        n = _evaluate_isolated(page, _FOREIGN_CLEAR_JS, [nonce, list(keys)])
        if isinstance(n, int) and not isinstance(n, bool) and n >= 0:
            return n
        why["why"] = (
            _FOREIGN_CLEAR_WHY.get(n, "no answer")
            if isinstance(n, int)
            else "no answer"
        )
        return None

    got = _with_prepared_background_page(port, url, prepare, drop)
    if isinstance(got, int) and not isinstance(got, bool):
        return got
    return why.get("why", "the clear tab failed")


def _broker_clear_foreign_storage(
    port: int, site: str, plan: Mapping[str, Sequence[str]]
) -> int:
    """Delete a foreign session's localStorage keys (`plan`: ``{origin:
    keys}``, from `identity.foreign_storage_keys`) in THIS browser —
    registered first (the gate), then under the interaction lease (gate
    before lease, as `reap-owned`): per origin one fresh owned background
    tab that bypasses the service worker and cache and is served a blank,
    nonce-marked document of that origin by its own route — the site's app
    never runs there, so it cannot write its token back, and nothing is sent
    to the site (`_foreign_clear_origin`). Only the named keys go (no
    `Storage.clearDataForOrigin`: other keys, IndexedDB and other origins
    stay). Another open tab of the same app may still write its token back
    later: "cleared" holds at read-back time. Returns how many keys were
    present and removed; raises `ForeignStorageError` when an origin could
    not be confirmed clean."""
    removed = 0
    failed: list[str] = []
    release = _registry_register("browser.py", _purpose(), port)
    try:
        with _interaction_lease(f"clear-foreign {site}"):
            for origin, keys in plan.items():
                got = _foreign_clear_origin(port, origin, keys)
                if isinstance(got, int):
                    removed += got
                else:
                    failed.append(got)
    finally:
        release()
    if failed:
        raise ForeignStorageError(
            f"{len(failed)} of {len(plan)} origin(s) not confirmed clean: "
            + ", ".join(sorted(set(failed)))
        )
    return removed


# ---------------------------------------------------------------------------
# Safari session import (tp#733) — reuse Albert's own Safari login
# ---------------------------------------------------------------------------
#
# Albert logs into some sites in Safari (Bitwarden autofill, passes Cloudflare's
# "are you human" box); those sessions last for months. `import-safari SITE`
# copies ONLY that site's cookies (minus the bot-management ones, which are bound
# to Safari's user agent / IP) into the shared browser. Two gates: the site is in
# `broker.safari_cookies.SAFARI_SITES`, and the broker lists it (the Bitwarden
# agent-login item, refused or not, is Albert's consent). Values never print.

SAFARI_FIX = "open the site in Safari and log in, then run ./agent-login.py -t {site}"


def _safari_gated_entry(site: str, port: int) -> tuple[dict | None, int]:
    """`_safari_entry_or_rc`, then the WS5 identity gate: a Safari import of a
    multi-account site would overwrite a sibling account's session."""
    entry, rc = _safari_entry_or_rc(site)
    if entry is None:
        return None, rc
    gated = _broker_identity_gate(site, port)  # also: the item's browser instance
    return (None, gated) if gated is not None else (entry, 0)


def _safari_entry_or_rc(site: str) -> tuple[dict | None, int]:
    """(broker entry, 0) when `site` may be imported from Safari, else (None, rc)."""
    if site not in _safari.SAFARI_SITES:
        known = ", ".join(_safari.SAFARI_SITES)
        return None, _broker_fail(
            2, f"{site}: no Safari import for this site (known: {known})."
        )
    try:
        entry = _broker_site(site)
    except BrokerUnavailable as exc:
        return None, _broker_fail(
            3,
            f"{site}: refusing the Safari import — cannot confirm the site is "
            f"whitelisted in Bitwarden agent-login ({exc}).",
        )
    if entry is None:
        return None, _broker_fail(
            2,
            f"{site}: not listed in Bitwarden agent-login — move its item into "
            "that collection to allow the Safari import.",
        )
    return entry, 0


def _safari_site_cookies(site: str) -> tuple[list[_safari.Cookie], int]:
    """(`site`'s usable cookies from Safari's jar, 0), or ([], 2) after a message."""
    try:
        cookies = _safari.read_binarycookies()
    except OSError as exc:
        return [], _broker_fail(
            2,
            f"cannot read Safari's cookies ({exc.strerror or exc}) — the calling "
            "terminal needs Full Disk Access.",
        )
    except ValueError as exc:
        return [], _broker_fail(2, f"Safari's cookie file: {exc}")
    return _safari.site_cookies(cookies, site), 0


def _safari_when(ts: float) -> str:
    """Local ``YYYY-MM-DD HH:MM`` of a unix time ('?' when out of range)."""
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    except (OverflowError, OSError, ValueError):
        return "?"


def _safari_print_table(cookies: Sequence[_safari.Cookie]) -> None:
    """Domain, name, expiry and flags of `cookies` — NEVER a value."""
    rows = [("DOMAIN", "NAME", "EXPIRES", "FLAGS")]
    for c in sorted(cookies, key=lambda c: (c.domain, c.name, c.path)):
        flags = [f for f, on in (("secure", c.secure), ("httponly", c.http_only)) if on]
        rows.append((c.domain, c.name, _safari_when(c.expires), ",".join(flags) or "-"))
    w0 = max(len(r[0]) for r in rows)
    w1 = max(len(r[1]) for r in rows)
    w2 = max(len(r[2]) for r in rows)
    for r in rows:
        print(f"{r[0]:<{w0}}  {r[1]:<{w1}}  {r[2]:<{w2}}  {r[3]}")


def _safari_replace_cookies(
    browser, site: str, cookies: Sequence[_safari.Cookie]
) -> int:
    """Delete the shared browser's cookies for `site`'s domains (bot-check ones
    stay — they are Chromium's own — unless the site sets ``drop_bot_cookies``),
    add `cookies`; return how many were added. Refuses (ValueError, nothing
    touched) when `cookies` hold none of the site's session cookies, and
    with `SharedJarMissing` when the attach shows no default context."""
    if not _safari.has_session(site, cookies):
        raise ValueError(f"{site}: no session cookie in Safari's set")
    ctx = _shared_jar(browser, f"import-safari {site}")
    for ck in ctx.cookies():
        if _safari.replaced_on_import(str(ck.get("domain")), str(ck.get("name")), site):
            ctx.clear_cookies(name=ck["name"], domain=ck["domain"], path=ck["path"])
    # Defence in depth: never inject a cookie outside the site's scope.
    picked = [
        c.to_playwright() for c in cookies if _safari.importable(c.domain, c.name, site)
    ]
    if picked:
        ctx.add_cookies(picked)
    _drop_access_team_cookies(browser, f"import-safari {site}")
    return len(picked)


def _safari_inject(port: int, site: str, cookies: Sequence[_safari.Cookie]) -> int:
    """Copy `cookies` into the shared browser under the interaction lease."""
    pw, browser = _connect(port)
    try:
        with _interaction_lease(f"import-safari {site}"):
            n = _safari_replace_cookies(browser, site, cookies)
    finally:
        browser.close()
        pw.stop()
    print(f"Copied {n} {site} cookie(s) from Safari (values not shown).")
    return n


def _safari_dry_run(site: str, cookies: Sequence[_safari.Cookie]) -> int:
    """`import-safari -n`: the table (never a value); 0 if there is anything to copy."""
    if not cookies:
        print(f"Safari holds no usable {site} cookies.")
        return 2
    _safari_print_table(cookies)
    print(f"{len(cookies)} cookie(s) would be copied (values not shown).")
    return 0


def cmd_import_safari(
    port: int,
    site_name: str,
    *,
    dry_run: bool = False,
    result_file: str | None = None,
    agent: bool = False,
    prove_only: bool = False,
) -> int:
    """Copy SITE's Safari session into the shared browser, then the positive check.

    Exit 0 logged in (dry run: cookies found), 2 not logged in / not allowed /
    nothing in Safari, 3 broker unreachable (consent cannot be confirmed).
    The explicit import: it also runs for a site whose import is never
    unattended (``import_unattended``; `agent-login.py -t` calls it).
    `result_file` (`-R`): the phase record. `agent` (`-a`): an agent just
    logged Safari in (`agent-login.py -L`) — the login event is
    ``safari-agent``, else ``safari-import`` (a copy, not a login).
    A built-in site (``SAFARI_BUILTIN``: notion, slack, openai, m365) takes
    `_import_builtin`: one transaction with an account proof (WS1b).
    A real import ends with the Access team-cookie sweep on every exit
    (tp#1466); a failed sweep turns 0 into 1 (``access_team_sweep_failed``).
    `prove_only` (`-P`, tp#1643): the read-only proof `cmd_prove_safari` —
    it branches off BEFORE the sweep's try/finally (it writes no cookie).
    """
    site = site_name.strip().lower()
    if prove_only:
        if dry_run or agent:
            return _broker_fail(2, "import-safari -P takes neither -n nor -a")
        return cmd_prove_safari(port, site, result_file=result_file)
    _result_begin("import-safari", site, result_file)
    rc = 1
    try:
        try:
            if site in _safari.SAFARI_BUILTIN:
                rc = _import_builtin(port, site, dry_run=dry_run, agent=agent)
            else:
                rc = _import_safari(port, site, dry_run=dry_run, agent=agent)
        finally:
            sweep = (
                AccessSweep("ok")
                if dry_run
                else _access_team_sweep(port, f"import-safari {site}")
            )
        rc = _access_team_verdict(rc, sweep)
        return rc
    finally:
        _result_write(rc)


def _import_safari(port: int, site: str, *, dry_run: bool, agent: bool = False) -> int:
    """`cmd_import_safari`'s body."""
    entry, rc = _safari_gated_entry(site, port)
    if entry is None:
        if _RESULT.get("code") not in IDENTITY_GATE_CODES:
            _result_fail(
                "precheck", "broker_unavailable" if rc == 3 else "unknown_site"
            )
        return rc
    cookies, rc = _safari_site_cookies(site)
    if rc:
        _result_fail("safari-source", "no_safari_session", "cookie file unreadable")
        return rc
    if dry_run:
        return _safari_dry_run(site, cookies)
    if not _safari.has_session(site, cookies):
        _result_fail("safari-source", "no_safari_session")
        return _broker_fail(
            2,
            f"{site}: Safari holds no usable session "
            f"({_safari_session_names(site)}) — nothing replaced; "
            + SAFARI_FIX.format(site=site),
        )
    _result_set(route="safari")
    _safari_inject(port, site, cookies)
    rc = _broker_check_entry(port, site, entry)
    if rc == 0:
        _record_login_event(site, "safari-agent" if agent else "safari-import")
        print(f"✅ {site}: logged in with your Safari session.")
        return 0
    if _RESULT.get("code") not in _IDENTITY_MESSAGES:  # keep an identity verdict
        _result_fail("client-proof", "logged_out")
    return _broker_fail(
        rc,
        f"{site}: Safari session copied but the site is NOT logged in — "
        + SAFARI_FIX.format(site=site),
    )


def _safari_session_names(site: str) -> str:
    """The session cookies an import needs, for messages (names only)."""
    return ", ".join(_safari.rule(site).session_cookies) or "any cookie"


def _safari_logged_in(port: int, site: str) -> int:
    """`logged-in SITE` for a Safari-import site (refused broker items included)."""
    entry, rc = _safari_entry_or_rc(site)
    if entry is None:
        return rc
    return _broker_check_entry(port, site, entry)


def _safari_try_import(port: int, site: str, entry: dict) -> bool:
    """Copy Safari's session for `site` (if it holds one); True once logged in."""
    cookies, _rc = _safari_site_cookies(site)
    if not _safari.has_session(site, cookies):
        _result_fail("safari-source", "no_safari_session")
        print(
            f"Safari holds no usable {site} session ({_safari_session_names(site)})"
            " — nothing replaced.",
            file=sys.stderr,
        )
        return False
    _result_set(route="safari")
    print(f"▶ route: Safari session ({len(cookies)} cookie(s))")
    _safari_inject(port, site, cookies)
    if _broker_check_entry(port, site, entry) != 0:
        return False
    _record_login_event(site, "safari-import")  # a copy, not a login (WS1b)
    print(f"✅ {site}: logged in — route: Safari session")
    return True


# ---------------------------------------------------------------------------
# WS1b: Safari import of a BUILT-IN site (notion, slack, openai, m365) — one
# transaction under ONE interaction lease:
#   1. the site's own check in the shared browser must say a DEFINITE
#      "logged out" (S7; Notion: or another account) — a working or
#      undecidable session is never replaced;
#   2. Safari's cookies are proven in a THROWAWAY browser context (S6:
#      Playwright's new_context = Target.createBrowserContext, disposed on
#      close and on detach): the session AND its account, server-side
#      (Slack auth.test team + user, OpenAI's account ids, Notion's user
#      record; m365: the MSAL cache's account key after Entra's SSO), only
#      an enum leaves the page;
#   3. only on `match` the cookies go into the shared jar (Slack's token store
#      cleared first), then the shared browser's own check; if that fails the
#      import is undone — a failed undo is recorded (`undo: failed`).
# A foreign account's session never sits in the shared jar.
# ---------------------------------------------------------------------------

# Client storage a replace clears first (origin → keys): Slack keeps the xoxc
# tokens of every team it saw in localStorage — an old team's must not stay.
SAFARI_BUILTIN_STORAGE = {"slack": {"https://app.slack.com": ("localConfig_v2",)}}
# The page each storage origin is cleared on (same origin, no app boot needed).
SAFARI_BUILTIN_STORAGE_PAGE = "/robots.txt"
# The override-file keys each built-in import's account proof needs.
BUILTIN_EXPECTED_KEYS = {
    "notion": ("expected_email",),
    "slack": ("expected_team_id", "expected_user_id"),
    "openai": ("expected_workspace_id",),
    "m365": ("expected_tenant_id", "expected_user_id"),
}
OVERRIDES_HINT = "~/.config/agent-login/safari-logins.json"


def _safari_overrides(site: str) -> tuple[dict[str, Any], str]:
    """(`site`'s entry of agent-login's private override file, '') or ({},
    why) when the file cannot be used."""
    try:
        from agent_login_safari import (  # pylint: disable=import-outside-toplevel
            OverrideError,
            load_overrides,
        )
    except ImportError:
        return {}, "agent_login_safari.py not importable"
    try:
        return load_overrides().get(site, {}), ""
    except OverrideError as exc:
        return {}, str(exc)


def _builtin_expected(site: str) -> tuple[dict[str, str], str]:
    """({key: expected value}, '') for a built-in import, or ({}, why) when a
    value is missing — from the override file only (never this repo)."""
    keys = BUILTIN_EXPECTED_KEYS.get(site)
    if keys is None:
        return {}, f"no account proof for {site}"
    entry, why = _safari_overrides(site)
    if why:
        return {}, why
    values = {k: str(entry.get(k) or "") for k in keys}
    missing = [k for k, v in values.items() if not v]
    if missing:
        return {}, f"no {', '.join(missing)} for {site} in {OVERRIDES_HINT}"
    for key in BUILTIN_OPTIONAL_KEYS.get(site, ()):
        if entry.get(key):
            values[key] = str(entry[key])
    return values, ""


# Optional extra proof per built-in import (compared when configured).
BUILTIN_OPTIONAL_KEYS = {"openai": ("expected_email",)}


# Slack's own API from the web client's origin: auth.test answers the team and
# user of the token (+ the `d` cookie) — compared in the page, enum out.
SLACK_IDENTITY_JS = r"""async (want) => {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 10000);
  try {
    const c = JSON.parse(localStorage.getItem("localConfig_v2") || "{}");
    const t = (c.teams || {})[c.lastActiveTeamId] || null;
    if (!t || !t.token) return "indeterminate";
    const body = new URLSearchParams({ token: t.token });
    const r = await fetch("/api/auth.test", { method: "POST", body,
      credentials: "include", redirect: "manual", signal: ctl.signal });
    if (r.status !== 200) return "indeterminate";
    const j = await r.json();
    if (!j || j.ok !== true) return j && j.error === "invalid_auth" ? "logged_out" : "indeterminate";
    return j.team_id === want.team && j.user_id === want.user ? "match" : "mismatch";
  } catch (err) { return "indeterminate"; } finally { clearTimeout(timer); }
}"""

# OpenAI: the session's access token (never leaves the page) asks the account
# list; an expected workspace id among its ids = match.
OPENAI_IDENTITY_JS = r"""async (want) => {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 10000);
  try {
    const s = await fetch("/api/auth/session", { credentials: "include",
      redirect: "manual", signal: ctl.signal });
    if (s.status !== 200) return "indeterminate";
    const sj = await s.json();
    if (!sj || !sj.accessToken) return "logged_out";
    if (want.email) {
      const mail = sj.user && typeof sj.user.email === "string" ? sj.user.email : "";
      if (!mail) return "indeterminate";
      if (mail.toLowerCase() !== String(want.email).toLowerCase()) return "mismatch";
    }
    const r = await fetch("/backend-api/accounts/check/v4-2023-04-27", {
      headers: { Authorization: "Bearer " + sj.accessToken },
      credentials: "include", redirect: "manual", signal: ctl.signal });
    if (r.status !== 200) return "indeterminate";
    const j = await r.json();
    const accounts = (j && j.accounts) || {};
    if (typeof accounts !== "object") return "indeterminate";
    const ids = new Set(Object.keys(accounts));
    for (const v of Object.values(accounts)) {
      const a = v && v.account;
      if (a && typeof a.account_id === "string") ids.add(a.account_id);
    }
    return ids.has(want.workspace) ? "match" : "mismatch";
  } catch (err) { return "indeterminate"; } finally { clearTimeout(timer); }
}"""


def _eval_enum(page: Any, js: str, arg: object) -> str:
    """`js(arg)` in `page`, kept only when it is one of the proof words."""
    try:
        got = page.evaluate(js, arg)
    except Exception:  # pylint: disable=broad-exception-caught
        return "indeterminate"
    words = ("match", "mismatch", "logged_out", "indeterminate")
    return got if got in words else "indeterminate"


def _slack_identity(page: Any, expected: dict[str, str]) -> str:
    """match / mismatch / logged_out / indeterminate: Slack's server
    (auth.test) against the expected team AND user id."""
    state = _slack_state(page)
    if state != "valid":
        return "logged_out" if state == "invalid" else "indeterminate"
    want = {"team": expected["expected_team_id"], "user": expected["expected_user_id"]}
    return _eval_enum(page, SLACK_IDENTITY_JS, want)


def _openai_identity(page: Any, expected: dict[str, str]) -> str:
    """match / mismatch / logged_out / indeterminate: the account ids the
    session's own API lists against the expected workspace id."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto("https://chatgpt.com/", wait_until="domcontentloaded")
        page.wait_for_timeout(2000)
    except PlaywrightError:
        return "indeterminate"
    if _challenge_persists(page):
        return "indeterminate"
    want = {
        "workspace": expected["expected_workspace_id"],
        "email": expected.get("expected_email", ""),
    }
    return _eval_enum(page, OPENAI_IDENTITY_JS, want)


def _m365_identity(page: Any, expected: dict[str, str]) -> str:
    """match / mismatch / logged_out / indeterminate: Teams after Entra's
    SSO (bounded by ``M365_BOOT_WAIT_S``), then the MSAL cache's account key
    (``M365_IDENTITY_JS``, key names only) against the expected user AND
    tenant id."""
    state = _m365_state(page)
    if state != "valid":
        return "logged_out" if state == "invalid" else "indeterminate"
    want = {
        "user": expected["expected_user_id"],
        "tenant": expected["expected_tenant_id"],
    }
    return _eval_enum(page, M365_IDENTITY_JS, want)


def _notion_identity(page: Any, expected: dict[str, str]) -> str:
    """match / mismatch / logged_out / indeterminate: Notion's server alone
    (``NOTION_SERVER_JS``: the user record of the session) — no sidebar wait,
    so the throwaway proof context lives only as long as one fetch (SF1)."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(NOTION_APP_ORIGIN + "/", wait_until="domcontentloaded")
        raw = page.evaluate(
            NOTION_SERVER_JS,
            {
                "expected": expected["expected_email"],
                "verified": True,
                "mine": _notion_user_id(page),
            },
        )
    except PlaywrightError:
        return "indeterminate"
    raw = raw if isinstance(raw, dict) else {}
    if raw.get("server") == "invalid":
        return "logged_out"
    if raw.get("server") != "valid":
        return "indeterminate"
    ident = raw.get("identity")
    return ident if ident in ("match", "mismatch") else "indeterminate"


BUILTIN_PROVERS: dict[str, Callable[[Any, dict[str, str]], str]] = {
    "notion": _notion_identity,
    "slack": _slack_identity,
    "openai": _openai_identity,
    "m365": _m365_identity,
}


def _builtin_prove_isolated(
    port: int, site: str, cookies: Sequence[_safari.Cookie], expected: dict[str, str]
) -> str:
    """The account proof of Safari's `cookies` in a THROWAWAY browser context
    (closed in the `finally`; Playwright disposes it on detach too): the
    shared jar is not touched."""
    pw, browser = _connect(port)
    try:
        # No service worker: one still running when the context is disposed
        # can outlive it as a target without a browser context, which kills
        # every later direct Playwright attach (see `_CdpAttachRelay`).
        ctx = browser.new_context(service_workers="block")
        try:
            ctx.add_cookies(
                [
                    c.to_playwright()
                    for c in cookies
                    if _safari.importable(c.domain, c.name, site)
                ]
            )
            return BUILTIN_PROVERS[site](ctx.new_page(), expected)
        finally:
            with contextlib.suppress(Exception):
                ctx.close()
    finally:
        browser.close()
        pw.stop()


def _builtin_state(port: int, site: str, expected: dict[str, str]) -> str:
    """The shared browser's OWN check of a built-in site (S7): valid /
    invalid / indeterminate / wrong_account (Notion, with the expected
    e-mail)."""
    if site == "notion":
        res = _notion_check(port, expected.get("expected_email", ""))
        if res["verdict"] == "valid" and res["identity"] == "mismatch":
            return "wrong_account"
        return str(res["verdict"])
    check = {"slack": _slack_state, "m365": _m365_state}.get(site, _chatgpt_state)
    return _logged_in_page_state(port, check)


def _builtin_replace(port: int, site: str, cookies: Sequence[_safari.Cookie]) -> int:
    """Replace `site`'s in-scope cookies with Safari's (no lease of its own:
    the caller holds it)."""
    pw, browser = _connect(port)
    try:
        return _safari_replace_cookies(browser, site, cookies)
    finally:
        browser.close()
        pw.stop()


def _builtin_clear_storage(port: int, site: str) -> bool:
    """Remove `site`'s declared client storage keys (True when gone)."""
    ok = True
    for origin, keys in SAFARI_BUILTIN_STORAGE.get(site, {}).items():

        def drop(page: Any, keys: tuple[str, ...] = keys) -> object:
            return page.evaluate(
                "(ks) => { ks.forEach((k) => localStorage.removeItem(k)); "
                "return ks.every((k) => localStorage.getItem(k) === null); }",
                list(keys),
            )

        done = _with_background_page(port, origin + SAFARI_BUILTIN_STORAGE_PAGE, drop)
        ok = ok and done is True
    return ok


def _builtin_clear(port: int, site: str) -> bool:
    """Undo an import: delete every in-scope cookie of `site` (Chromium's own
    bot cookies stay unless the rule drops them) and its declared storage
    keys. True when everything went; False when the attach shows no default
    context (`SharedJarMissing`, tp#1468 — never an isolated context)."""
    ok = True
    try:
        pw, browser = _connect(port)
        try:
            ctx = _shared_jar(browser, f"import-safari undo {site}")
            for ck in ctx.cookies():
                if _safari.replaced_on_import(
                    str(ck.get("domain")), str(ck.get("name")), site
                ):
                    ctx.clear_cookies(
                        name=ck["name"], domain=ck["domain"], path=ck["path"]
                    )
        finally:
            browser.close()
            pw.stop()
    except Exception:  # pylint: disable=broad-exception-caught
        ok = False
    return _builtin_clear_storage(port, site) and ok


def _builtin_logout_names(site: str) -> tuple[str, ...]:
    """The cookie names (fnmatch patterns) that ARE `site`'s login: notion
    `NOTION_AUTH_COOKIES` (token_v2, notion_user_id), else the import rule's
    ``session_cookies``. Device / browser-id cookies are not in it."""
    if site == "notion":
        return NOTION_AUTH_COOKIES
    return tuple(_safari.SAFARI_BUILTIN[site].session_cookies)


def _builtin_session_cookies(
    cookies: Sequence[Mapping[str, Any]], site: str
) -> list[Mapping[str, Any]]:
    """`site`'s session cookies in `cookies`: in its domains AND named by
    `_builtin_logout_names` (an empty name list matches nothing)."""
    pats = _builtin_logout_names(site)
    return [
        ck
        for ck in cookies
        if _safari.in_site(str(ck.get("domain")), site)
        and any(fnmatch.fnmatchcase(str(ck.get("name")), p) for p in pats)
    ]


def cmd_builtin_logout(port: int, site: str) -> int:
    """`logout SITE` for a ``SAFARI_BUILTIN`` site (tp#1633 B5): delete ONLY
    its session cookies from the shared browser's jar, under registration
    (`_connect`) + the interaction lease, read back. Device cookies stay (the
    next login is not a "new device"); Safari is never read or written and
    the broker is never asked. Exit 2 when the jar is missing or a session
    cookie survived; names only, never a value."""
    why = f"logout {site}"
    pw, browser = _connect(port)
    try:
        with _interaction_lease(why):
            ctx = _shared_jar(browser, why)
            doomed = _builtin_session_cookies(ctx.cookies(), site)
            for ck in doomed:
                ctx.clear_cookies(name=ck["name"], domain=ck["domain"], path=ck["path"])
            left = _builtin_session_cookies(ctx.cookies(), site)
    except SharedJarMissing as exc:
        return _broker_fail(2, f"{site}: no session cookie was deleted ({exc})")
    finally:
        browser.close()
        pw.stop()
    names = ", ".join(sorted({str(ck.get("name")) for ck in doomed})) or "none"
    if left:
        return _broker_fail(
            2,
            f"{site}: {len(left)} session cookie(s) survived the delete "
            f"({', '.join(sorted({str(ck.get('name')) for ck in left}))}).",
        )
    print(
        f"✓ deleted {len(doomed)} {site} session cookie(s) from the shared "
        f"browser ({names}); other cookies kept, Safari untouched."
    )
    return 0


# One return per gate of the transaction (cookies, expected account, own
# check, isolated proof, commit).
def _import_builtin(  # pylint: disable=too-many-return-statements
    port: int, site: str, *, dry_run: bool, agent: bool
) -> int:
    """`import-safari` for a ``SAFARI_BUILTIN`` site (see the block comment)."""
    cookies, rc = _safari_site_cookies(site)
    if rc:
        _result_fail("safari-source", "no_safari_session", "cookie file unreadable")
        return rc
    if dry_run:
        return _safari_dry_run(site, cookies)
    if not _safari.has_session(site, cookies):
        _result_fail("safari-source", "no_safari_session")
        return _broker_fail(
            2,
            f"{site}: Safari holds no usable session "
            f"({_safari_session_names(site)}) — nothing replaced.",
        )
    expected, why = _builtin_expected(site)
    if not expected:
        _result_fail("precheck", "identity_unconfigured", why)
        return _broker_fail(
            2, f"{site}: no expected account — nothing imported ({why})"
        )
    _result_set(route="safari")
    # Gate (registration) FIRST, lease second — the lock order of every client.
    reg = _registry_register("browser.py", f"import-safari {site}", port)
    try:
        with _interaction_lease(f"import-safari {site}"):
            return _import_builtin_leased(port, site, cookies, expected, agent=agent)
    finally:
        reg()


def _import_builtin_leased(  # pylint: disable=too-many-return-statements
    port: int,
    site: str,
    cookies: Sequence[_safari.Cookie],
    expected: dict[str, str],
    *,
    agent: bool,
) -> int:
    """`_import_builtin` under the interaction lease."""
    before = _builtin_state(port, site, expected)
    if before == "valid":
        _result_set(phase="ok", code="ok")
        print(f"✓ {site}: the shared browser is logged in — nothing replaced.")
        return 0
    if before not in ("invalid", "wrong_account"):
        _result_fail("client-proof", "indeterminate", "own check could not tell")
        return _broker_fail(
            2,
            f"{site}: the shared browser's own check could not tell — nothing replaced.",
        )
    verdict = _builtin_prove_isolated(port, site, cookies, expected)
    _result_set(identity=verdict if verdict in ("match", "mismatch") else "")
    if verdict != "match":
        code = {"mismatch": "wrong_account", "logged_out": "logged_out"}.get(
            verdict, "indeterminate"
        )
        _result_fail("client-proof", code)
        return _broker_fail(
            2,
            f"{site}: Safari's session proved {verdict} in a throwaway context — "
            "nothing imported.",
        )
    storage_ok = _builtin_clear_storage(port, site)
    n = _builtin_replace(port, site, cookies)
    print(f"Copied {n} {site} cookie(s) from Safari (values not shown).")
    after = _builtin_state(port, site, expected)
    if after == "valid" and storage_ok:
        _record_login_event(site, "safari-agent" if agent else "safari-import")
        print(f"✅ {site}: logged in with your Safari session (account proven).")
        return 0
    undone = _builtin_clear(port, site)
    _result_fail(
        "client-proof",
        "logged_out" if after == "invalid" else "indeterminate",
        undo="done" if undone else "failed",
    )
    return _broker_fail(
        2,
        f"{site}: the imported session does not work in the shared browser — "
        + (
            "undone (logged out)."
            if undone
            else "the undo FAILED: cookies may be left."
        ),
    )


# tp#1643: `import-safari SITE -P` — is Albert's SAFARI logged in? The proof
# of `_import_builtin_leased` alone, read-only: Safari's cookies in a THROWAWAY
# context, never the shared jar (no `_builtin_replace`, no storage clear, no
# login event, no Access sweep). Exit 0 only on `match`.
PROVE_ONLY_CODES = {
    "match": "ok",
    "mismatch": "wrong_account",
    "logged_out": "logged_out",
}


def cmd_prove_safari(port: int, site: str, *, result_file: str | None = None) -> int:
    """`import-safari SITE -P`: the account proof of Safari's session; the
    result record carries ``safari`` (match / mismatch / logged_out /
    indeterminate). Exit 0 match, 2 otherwise (75 / 1 when the gate or the
    lease refused the attach)."""
    _result_begin("import-safari", site, result_file)
    _result_set(route="safari-prove")
    rc = 2
    try:
        rc = _prove_safari(port, site)
        return rc
    except SystemExit as exc:  # the gate / lease refused (it printed why)
        rc = exc.code if isinstance(exc.code, int) else 1
        raise
    finally:
        _result_write(rc)


# One early return per stop, in the order they are checked.
def _prove_safari(  # pylint: disable=too-many-return-statements
    port: int, site: str
) -> int:
    """`cmd_prove_safari`'s body (one early return per stop)."""
    if site not in _safari.SAFARI_BUILTIN:
        _result_fail("precheck", "unknown_site", "no account proof (-P)")
        return _broker_fail(
            2,
            f"{site}: -P proves only {', '.join(_safari.SAFARI_BUILTIN)} — nothing done.",
        )
    cookies, rc = _safari_site_cookies(site)
    if rc:
        _result_fail("safari-source", "no_safari_session", "cookie file unreadable")
        return rc
    if not _safari.has_session(site, cookies):
        _result_set(safari="logged_out")
        _result_fail("safari-source", "no_safari_session")
        return _broker_fail(2, f"{site}: Safari holds no session — safari: logged_out")
    expected, why = _builtin_expected(site)
    if not expected:
        _result_fail("precheck", "identity_unconfigured", why)
        return _broker_fail(2, f"{site}: no expected account — nothing proven ({why})")
    if not _is_up(port):
        _result_set(safari="indeterminate")
        _require_up(port)  # exit 1 down / 76 unresponsive, recorded (tp#3206)
    # Gate (registration) FIRST, lease second — the lock order of every client.
    reg = _registry_register("browser.py", f"import-safari {site} -P", port)
    try:
        with _interaction_lease(f"import-safari {site} -P"):
            try:
                verdict = _builtin_prove_isolated(port, site, cookies, expected)
            except Exception:  # pylint: disable=broad-exception-caught
                verdict = "indeterminate"  # attach timeout, Playwright error
    finally:
        reg()
    if verdict not in PROVE_ONLY_CODES:
        verdict = "indeterminate"
    _result_set(
        safari=verdict, identity=verdict if verdict in ("match", "mismatch") else ""
    )
    if verdict != "match":
        _result_fail("client-proof", PROVE_ONLY_CODES.get(verdict, "indeterminate"))
        return _broker_fail(
            2, f"{site}: safari: {verdict} (proven in a throwaway context)"
        )
    print(
        f"✅ {site}: safari: match (proven in a throwaway context; shared browser untouched)"
    )
    return 0


def _safari_login(port: int, site: str) -> int:
    """`login SITE` for a Safari-import site: Safari session first, then — only
    for sites with ``broker_fallback`` and a non-refused broker item — the broker.
    Prints the route it used."""
    entry, rc = _safari_gated_entry(site, port)  # before the import or a login
    if entry is None:
        return rc
    if _broker_check_entry(port, site, entry) == 0:
        _result_set(route="already")
        print(f"route: already logged in ({site})")
        return 0
    if not _safari.SAFARI_SITES[site].import_unattended:
        # Its copied session's durability is unproven: only Albert re-imports
        # (agent-login.py -t SITE -> browser.py import-safari SITE).
        _result_fail("safari-source", "manual_import")
        return _broker_fail(
            NEEDS_ALBERT_RC,
            f"needs Albert: agent-login.py -t {site} — the Safari import of "
            f"{site} runs by hand only",
        )
    if _safari_try_import(port, site, entry):
        return 0
    if _safari.SAFARI_SITES[site].broker_fallback and not entry.get("refused"):
        print("▶ route: login broker (fallback)")
        rc = _broker_login(port, site)
        if rc == 0:
            print(f"✅ {site}: logged in — route: login broker")
        return rc
    return _broker_fail(2, f"{site}: not logged in — {SAFARI_FIX.format(site=site)}")


def cmd_login_cscs_assisted(port: int) -> int:
    """The pre-broker CSCS login (keychain / 1Password) — human-only.

    No `LoginDeadline` on purpose: it needs a terminal and may wait for Albert
    (Touch ID, a TOTP prompt); only unattended `login`s are bounded (tp#843).
    """
    if not sys.stdin.isatty():
        return _fail(
            "login-cscs-assisted is human-only (needs a terminal). Agents use "
            "`browser.py login cscs` (login broker)."
        )
    return cmd_cscs_login(port, allow_op=True)


# ---------------------------------------------------------------------------
# Notion (app.notion.com) — assisted e-mail-code / SSO login, no token
# ---------------------------------------------------------------------------


def _notion_verdict(url: str, has_sidebar: bool) -> bool:
    """True iff a tab at `url` showing (or not) the workspace sidebar is a
    logged-in Notion session: on app.notion.com, outside /login, sidebar up."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme != "https" or parts.hostname != NOTION_APP_HOST:
        return False
    if parts.path.startswith("/login"):
        return False
    return has_sidebar


def _notion_page_logged_in(page) -> bool:
    """READ-ONLY check of a live tab (never navigates it); False when the DOM
    cannot be read — fail closed."""
    try:
        url = page.url
        has_sidebar = page.query_selector(NOTION_SIDEBAR_SELECTOR) is not None
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    return _notion_verdict(url, has_sidebar)


def _notion_wait_for_login(
    page, timeout_s: float, poll_s: float = 1.0, heartbeat: bool = False
) -> bool:
    """PASSIVE poll of `page`: True as soon as it shows a logged-in workspace.

    Never navigates — a `goto` would wipe the e-mail code you are typing.
    `heartbeat` prints a progress line to stderr every 30 s (the long assisted
    wait), like `_chatgpt_wait_for_login`.
    """
    start = time.monotonic()
    last_beat = 0.0
    while time.monotonic() - start < timeout_s:
        if _notion_page_logged_in(page):
            return True
        elapsed = time.monotonic() - start
        if heartbeat and elapsed - last_beat >= 30:
            print(
                f"  …waiting for you to finish the Notion login in the shared "
                f"browser window ({int(elapsed)}s elapsed)…",
                file=sys.stderr,
            )
            last_beat = elapsed
        try:
            page.wait_for_timeout(poll_s * 1000)
        except Exception:  # pylint: disable=broad-exception-caught
            time.sleep(poll_s)
    return False


def _notion_probe(port: int) -> bool:
    """READ-ONLY: the tri-state check (`_notion_check`) says ``valid``."""
    return bool(_notion_check(port)["verdict"] == "valid")


# WS1b (PLAN_ws1b-durability.md D8): Notion's own server decides, the sidebar
# only corroborates. One same-origin fetch of the user content (10 s
# AbortController, no redirects followed); ONLY an enum leaves the page:
# server valid / invalid / indeterminate, identity match / mismatch / unknown.
# The account is the user record whose id is the session's `notion_user_id`
# cookie (S10; read from the browser context, passed in), else the ONLY user
# record; its e-mail is compared in the page.
# Until the probe was verified live (L0: `notion_probe_verified` in the
# override file) only a 401 is "invalid" (S11): a redirect or any other status
# cannot tell.
NOTION_SERVER_JS = r"""async (p) => {
  const out = { server: "indeterminate", identity: "unknown" };
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 10000);
  try {
    const r = await fetch("/api/v3/loadUserContent", {
      method: "POST", headers: { "content-type": "application/json" },
      body: "{}", credentials: "same-origin", redirect: "manual",
      signal: ctl.signal });
    if (r.status === 401 || (p.verified && r.type === "opaqueredirect")) {
      out.server = "invalid"; return out;
    }
    if (r.status !== 200) return out;
    const j = await r.json();
    const users = j && j.recordMap && j.recordMap.notion_user;
    if (!users || typeof users !== "object") return out;
    const rec = (u) => (u && u.value && (u.value.value || u.value)) || null;
    const all = Object.entries(users).map(([id, u]) => [id, rec(u)])
      .filter(([, v]) => v && typeof v.email === "string");
    if (!all.length) return out;
    out.server = "valid";
    const mine = String(p.mine || "");
    let user = null;
    if (mine) user = (all.find(([id, v]) => id === mine || v.id === mine) || [null, null])[1];
    else if (all.length === 1) user = all[0][1];
    if (p.expected && user) out.identity =
      user.email.toLowerCase() === String(p.expected).toLowerCase() ? "match" : "mismatch";
    return out;
  } catch (err) { return out; } finally { clearTimeout(timer); }
}"""
NOTION_AUTH_COOKIES = ("token_v2", "notion_user_id")
NOTION_SERVER_VERDICTS = ("valid", "invalid", "indeterminate")


def notion_verdict(
    server: str, sidebar: bool, on_login: bool, verified: bool = True
) -> tuple[str, str]:
    """(verdict, proof) from the server's answer and the page (pure, D8).
    Before L0 (`verified` False) a visible sidebar keeps a server "invalid"
    from turning a working session ❌ (proof ``dom-unverified``). A server
    "valid" with the sidebar up is the strongest proof, ``server+sentinel``
    (tp#1633 B4; the verdict is the same as with ``server``)."""
    if server == "valid":
        return "valid", "server+sentinel" if sidebar else "server"
    if server == "invalid":
        if sidebar:
            return ("indeterminate", "") if verified else ("valid", "dom-unverified")
        return "invalid", "server"
    if sidebar:
        return "valid", "dom"
    if on_login:
        return "invalid", "dom"
    return "indeterminate", ""


def _notion_cookie_days(page: Any) -> int | None:
    """Days until the earliest of Notion's auth cookies expires (values are
    never kept: only names and expiry are read off the list)."""
    try:
        cookies = page.context.cookies([NOTION_APP_ORIGIN])
    except Exception:  # pylint: disable=broad-exception-caught
        return None
    ends = [
        float(c.get("expires") or -1)
        for c in cookies
        if c.get("name") in NOTION_AUTH_COOKIES
    ]
    cookies.clear()
    ends = [e for e in ends if e > 0]
    if not ends:
        return None
    return int((min(ends) - time.time()) // 86400)


def _notion_user_id(page: Any) -> str:
    """The session's ``notion_user_id`` cookie from the browser context (it
    may be HttpOnly, out of ``document.cookie``'s reach); '' when absent.
    An account id, not a secret; no other cookie value is kept."""
    try:
        cookies = page.context.cookies([NOTION_APP_ORIGIN])
    except Exception:  # pylint: disable=broad-exception-caught
        return ""
    found = next(
        (
            str(c.get("value") or "")
            for c in cookies
            if c.get("name") == "notion_user_id"
        ),
        "",
    )
    cookies.clear()
    return urllib.parse.unquote(found)


def _notion_check_page(page: Any, expected: str, verified: bool = False) -> dict:
    """`_notion_check` in its owned tab (already on app.notion.com)."""
    sidebar = _notion_wait_for_login(page, timeout_s=30, poll_s=0.5)
    try:
        parts = urllib.parse.urlsplit(page.url)
        on_login = parts.hostname == NOTION_APP_HOST and parts.path.startswith("/login")
    except Exception:  # pylint: disable=broad-exception-caught
        on_login = False
    try:
        raw = page.evaluate(
            NOTION_SERVER_JS,
            {"expected": expected, "verified": verified, "mine": _notion_user_id(page)},
        )
    except Exception:  # pylint: disable=broad-exception-caught
        raw = {}
    raw = raw if isinstance(raw, dict) else {}
    server = raw.get("server")
    server = server if server in NOTION_SERVER_VERDICTS else "indeterminate"
    ident = raw.get("identity")
    ident = ident if ident in ("match", "mismatch") else "unknown"
    verdict, proof = notion_verdict(server, sidebar, on_login, verified)
    days = _notion_cookie_days(page) if verdict == "valid" else None
    return {
        "verdict": verdict,
        "proof": proof,
        "server": server,
        "identity": ident if expected else "unconfigured",
        "cookie_days_left": days,
        "sentinel": bool(sidebar),  # the workspace sidebar showed (tp#1633 B4)
    }


def _notion_probe_verified() -> bool:
    """L0 done: the override file says ``notion_probe_verified: true``."""
    entry, _why = _safari_overrides("notion")
    return entry.get("notion_probe_verified") is True


def _notion_check(port: int, expected: str = "") -> dict:
    """The tri-state Notion check in a fresh background tab: ``verdict``
    (valid / invalid / indeterminate), ``proof`` (server+sentinel / server /
    dom / dom-unverified), ``server``, ``identity`` (match / mismatch /
    unknown / unconfigured), ``cookie_days_left`` and ``sentinel`` (the
    sidebar showed). A tab that cannot be opened is indeterminate."""
    verified = _notion_probe_verified()
    got = _with_background_page(
        port,
        NOTION_APP_ORIGIN + "/",
        lambda page: _notion_check_page(page, expected, verified),
    )
    if isinstance(got, dict):
        return got
    return {
        "verdict": "indeterminate",
        "proof": "",
        "server": "indeterminate",
        "identity": "unknown",
        "cookie_days_left": None,
        "sentinel": False,
    }


def _notion_expected_email() -> str:
    """The expected Notion account from agent-login's override file ('' none)."""
    entry, _why = _safari_overrides("notion")
    return str(entry.get("expected_email") or "")


def cmd_notion_login(port: int) -> int:
    """Ensure Notion (app.notion.com) is logged in. Idempotent (a warm session
    just returns 0). Notion logs in by e-mail code or SSO, which can't be
    replayed from stored credentials — a cold session is ASSISTED: you sign in
    once in the shared window; the session then persists. Held under the
    INTERACTION lease — no other tool clicks in the meantime. The window flow
    runs in a fresh tab this process owns, closed again afterwards (tp#845)."""
    # Warm probe + guided-login gate FIRST, outside the lease (both are the
    # read-only checks `logged-in` does lease-free).
    if _notion_probe(port):
        print("✓ Already logged into Notion (app.notion.com).")
        return 0
    if not _guided_login_allowed(port, "notion", "Notion"):
        return NEEDS_ALBERT_RC
    try:
        with _owned_background_page(port) as page:
            with _interaction_lease("login notion"):
                return _notion_login_owned(port, page)
    except OwnedTabError as exc:
        return _fail(f"login notion: {exc}")


def _notion_login_owned(port: int, page) -> int:
    """`cmd_notion_login`'s window flow in its owned tab, under the lease."""
    from playwright.sync_api import Error as PlaywrightError

    try:
        page.goto(NOTION_LOGIN_URL, wait_until="domcontentloaded")
    except PlaywrightError as exc:
        return _fail(f"could not open {NOTION_LOGIN_URL} in the shared browser: {exc}")
    with contextlib.suppress(PlaywrightError):
        _bring_to_front(page, "login notion", port)
    print(
        "\n🔐 Notion (app.notion.com) needs a login.\n"
        "   In the shared Chrome window (now in front):\n"
        "     1. Log in on the page that opened (e-mail code, or SSO).\n"
        "     2. Land in the workspace — success is auto-detected once the\n"
        "        sidebar shows.\n",
        file=sys.stderr,
    )
    if not _notion_wait_for_login(page, timeout_s=300, poll_s=2.0, heartbeat=True):
        return _fail(
            "Notion login not detected within 5 min. Finish the login in "
            "the shared browser, then re-run: browser.py login notion"
        )
    print("✓ Logged into Notion (app.notion.com).")
    _record_login_event("notion", "assisted")
    return 0


def cmd_notion_logged_in(port: int) -> int:
    """Exit 0 if Notion is logged in, else 2 — also when it cannot be told
    (fail closed; the result record's code says ``indeterminate`` then, never
    ``logged_out``). Notion's server decides (`_notion_check`, D8); with an
    expected e-mail configured, another account is ``wrong_account``.
    READ-ONLY: no lease, one background tab, closed again."""
    expected = _notion_expected_email()
    res = _notion_check(port, expected)
    _result_set(
        server=res["server"],
        proof=res["proof"],
        sentinel=bool(res.get("sentinel")),
        cookie_days_left=res["cookie_days_left"],
        identity=res["identity"] if res["identity"] != "unknown" else "",
    )
    if res["verdict"] == "valid" and res["identity"] != "mismatch":
        if res["proof"] == "dom-unverified":
            print(
                "⚠ Notion: the server probe disagrees with the visible workspace — "
                "kept ✅ until the probe is verified live (notion_probe_verified).",
                file=sys.stderr,
            )
        print("✓ Logged into Notion (app.notion.com).")
        return 0
    if res["verdict"] == "valid":
        _result_fail("client-proof", "wrong_account")
        print("Notion is logged in as ANOTHER account.", file=sys.stderr)
        return 2
    if res["verdict"] == "invalid":
        _result_fail("client-proof", "logged_out")
        print("Not logged into Notion (app.notion.com).", file=sys.stderr)
        return 2
    _result_fail("client-proof", "indeterminate")
    print("Notion: could not tell whether it is logged in.", file=sys.stderr)
    return 2


# ---------------------------------------------------------------------------
# Notion: the headless e-mail-code login (`login notion -M`, tp#1633)
# ---------------------------------------------------------------------------
# Albert (2026-11-03, D1): agents renew Notion in the HEADLESS shared Chromium
# anytime — also unattended, notion only — in an owned background tab (never
# brought to front): e-mail → "Continue" → the 6-digit code from the mailbox
# (himalaya, SDSC_EMAIL_NO_AUTO_AUTH=1) → "Continue with login code". Only a
# definite logged-out goes on; the trigger and the submit each run at most once
# per process; the cooldown stamp is written BEFORE the trigger click (a failed
# write sends nothing); a failure after the submit quarantines notion. The code
# never leaves this process: not in output, the result file or the journal.
# tp#1643: the cooldown lives in agent_login_state (shared with agent-login's
# Safari drive); these names stay as aliases of notion's entries.
NOTION_MAIL_CODE_COOLDOWN_S = _als.MAIL_CODE_COOLDOWN_S  # D3: one mail per 15 min
NOTION_MAIL_CODE_FILE = _als.mail_code_file("notion")  # prune() never rewrites it
NOTION_MAIL_CODE_LOCK = _als.mail_code_lock_file("notion")
NOTION_MAIL_CODE_HOSTS = ("www.notion.so", "app.notion.com")
NOTION_MAIL_CODE_GOTO_S = 15.0
# The submit set this hint; a LoginDeadline expiry after it quarantines notion.
NOTION_MAIL_CODE_HINT = "mail-code-submitted"
# B3: the time budget (seconds) of one `login notion -M`, step by step; its
# sum stays under LOGIN_TIMEOUT_DEFAULT_S (tests pin it). The code wait is
# also cut to leave NOTION_MAIL_CODE_PROOF_RESERVE_S for everything after it.
NOTION_MAIL_CODE_BASELINE_CAP_S = 45.0  # all baseline mailbox reads together
NOTION_MAIL_CODE_ARCHIVE_CAP_S = 15.0
NOTION_MAIL_CODE_SIDEBAR_S = 45.0  # the passive post-submit session wait
# Inside that wait: sidebar polls of this length; between them the login
# tab's own server probe, started only while its 10 s fetch still fits.
NOTION_MAIL_CODE_SESSION_POLL_S = 3.0
NOTION_MAIL_CODE_TAB_PROBE_S = 11.0
# B10 canary 3: a fresh session's first loads are slow — the post-submit
# check came back indeterminate, a minute later valid. One more check, only
# after a submit, only on indeterminate, only with this much deadline left
# (outside the B3 caps: it never eats the proof reserve).
NOTION_MAIL_CODE_RECHECK_MIN_S = 75.0
NOTION_MAIL_CODE_RECHECK_PAUSE_S = 10.0
NOTION_MAIL_CODE_LAST_POLL_S = 30.0  # one mailbox poll may end after the wait
# Everything after the code wait: last poll 30 + submit 5 + archive 15 +
# sidebar 45 + proof 40 = 135 (the budget test pins the sum).
NOTION_MAIL_CODE_PROOF_RESERVE_S = 135.0
NOTION_MAIL_CODE_BUDGET = {
    "warm-probe": 40.0,  # sidebar poll 30 + server fetch 10
    "lock-registration-lease": 10.0,
    "baseline": NOTION_MAIL_CODE_BASELINE_CAP_S,
    "goto-detector": 30.0,  # goto 15 + IDLE_POLLS x POLL_S reads
    "fill-trigger": 5.0,
    "code-wait": 180.0,  # agent_login_safari.MAIL_WAIT_S (the upper bound)
    "last-poll": NOTION_MAIL_CODE_LAST_POLL_S,
    "fill-submit": 5.0,
    "archive": NOTION_MAIL_CODE_ARCHIVE_CAP_S,
    "sidebar": NOTION_MAIL_CODE_SIDEBAR_S,
    "proof": 40.0,  # _notion_check: sidebar poll 30 + server fetch 10
}
# Exactly ONE visible button with the exact label; clicked only with P.click.
NOTION_BUTTON_FN = r"""(P) => {
  const vis = (e) => !!e && e.getClientRects().length > 0;
  const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const hits = [...document.querySelectorAll('button,[role="button"],input[type="submit"]')]
    .filter((b) => vis(b) && (norm(b.innerText) === P.label || norm(b.value) === P.label));
  if (hits.length !== 1) return JSON.stringify({ ok: false, n: hits.length });
  if (P.click) hits[0].click();
  return JSON.stringify({ ok: true });
}"""
# Once-only per process (Design: "no loop back from a later step").
_NMC_ONCE = {"trigger": False, "submit": False}


def _nmc_sleep(seconds: float) -> None:
    """The poll pause of the mail-code flow (tests replace it)."""
    time.sleep(seconds)


def _nmc_clock() -> float:
    """The monotonic clock of the mail-code flow (tests replace it)."""
    return time.monotonic()


def _deadline_left() -> float | None:
    """Seconds left on the active LoginDeadline's overall clock (None: none)."""
    dl = _active_deadline()
    if dl is None or not dl.armed:
        return None
    with dl.lock:
        ends = [end for end, scope, _s in dl.deadlines if scope == "overall"]
    return min(ends) - time.monotonic() if ends else None


class _CappedRun:  # pylint: disable=too-few-public-methods
    """`subprocess.run` for the MailReader with one shared time cap: every
    call's timeout shrinks to what is left, a call past the cap fails at once
    (MailReader reads that as unreadable)."""

    def __init__(self, run: Callable[..., subprocess.CompletedProcess]) -> None:
        self.run = run
        self.until: float | None = None

    def cap(self, seconds: float | None) -> None:
        """Cap the calls from now on to `seconds` together (None: uncapped)."""
        self.until = None if seconds is None else _nmc_clock() + seconds

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess:
        if self.until is not None:
            left = self.until - _nmc_clock()
            if left <= 0:
                raise subprocess.TimeoutExpired(argv, 0)
            kw["timeout"] = min(float(kw.get("timeout") or left), left)
        return self.run(argv, **kw)


def _nmc_stop(rc: int, phase: str, code: str, msg: str) -> int:
    """Record a fixed stop of the mail-code login and say it (no free text)."""
    _result_fail(phase, code)
    print(f"❌ notion (e-mail code): {msg} [{code}]", file=sys.stderr)
    return rc


def _nmc_quarantine(code: str) -> None:
    """After the submit: quarantine notion (the record says whether it held)."""
    _RESULT["credential"] = True
    try:
        _als.quarantine("notion", "submit", code)
    except Exception:  # pylint: disable=broad-exception-caught
        _RESULT["quarantined"] = False
        return
    _RESULT["quarantined"] = True


def _nmc_lock() -> contextlib.AbstractContextManager[bool | None]:
    """notion's code-mail flock (non-blocking): True held, False busy, None
    when the state dir cannot be written (shared: `_als.mail_code_lock`)."""
    lock: contextlib.AbstractContextManager[bool | None] = _als.mail_code_lock("notion")
    return lock


def _nmc_cooldown_left(now: float) -> float | None:
    """Seconds of notion's code-mail cooldown left (0: none); None when the
    cooldown file exists but cannot be read (fail closed)."""
    left = _als.mail_code_cooldown_left("notion", now)
    return None if left is None else float(left)


def _nmc_stamp(now: float) -> bool:
    """Write notion's cooldown stamp ``{"at": now}`` (atomic, 0600); False on failure."""
    return bool(_als.mail_code_stamp("notion", now))


def _nmc_page(page: Any, recipe: Any, als_s: Any) -> tuple[bool, dict | None]:
    """(host ok, detector flags or None) of the login tab — booleans only."""
    try:
        host = urllib.parse.urlsplit(page.url).hostname or ""
    except Exception:  # pylint: disable=broad-exception-caught
        return True, None
    if host not in NOTION_MAIL_CODE_HOSTS:
        return False, None
    try:
        raw = page.evaluate("() => " + als_s.detector_js(recipe, recipe.sentinel))
    except Exception:  # pylint: disable=broad-exception-caught
        return True, None
    return True, als_s.parse_page(raw, len(recipe.steps))


def _nmc_eval_ok(page: Any, js: str, params: dict[str, Any]) -> bool:
    """`js(params)` in the tab answered ``{"ok": true}``."""
    try:
        raw = page.evaluate(js, params)
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    try:
        data = json.loads(raw) if isinstance(raw, str) else None
    except ValueError:
        return False
    return isinstance(data, dict) and data.get("ok") is True


_NMC_FILL_WHY = ("", "field", "stick", "button", "eval")
_NMC_FILL_HOW = ("exact", "variant", "lone", "none")
_NMC_LABEL_MAX = 8


def _nmc_eval_json(page: Any, js: str, params: dict[str, Any]) -> dict | None:
    """`js(params)`'s JSON answer; None when the evaluate raised or the answer
    is not a JSON object (the tab may have navigated mid-call)."""
    try:
        raw = page.evaluate(js, params)
    except Exception:  # pylint: disable=broad-exception-caught
        return None
    try:
        data = json.loads(raw) if isinstance(raw, str) else None
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _nmc_fill_info(fill: dict | None, code: str) -> dict[str, Any]:
    """The value-free record of the code fill (tp#1633 D-a): ``why`` /
    ``how`` from fixed sets, ``clicked``, and the visible button labels —
    text only, masked again here (an "@", 4+ digits or the code)."""
    if fill is None:
        return {"why": "eval", "how": "none", "clicked": False, "labels": []}
    why = fill.get("why") or ""
    how = fill.get("how") or "none"
    labels = []
    raw = fill.get("labels")
    for label in raw[:_NMC_LABEL_MAX] if isinstance(raw, list) else []:
        text = str(label)[:40]
        if "@" in text or re.search(r"\d{4,}", text) or (code and code in text):
            text = "<masked>"
        labels.append(_journal_redact(text, 40))
    return {
        "why": why if why in _NMC_FILL_WHY else "eval",
        "how": how if how in _NMC_FILL_HOW else "none",
        "clicked": fill.get("clicked") is True,
        "labels": labels,
    }


def _notion_mail_code_login(port: int) -> int:  # pylint: disable=too-many-return-statements
    """`login notion -M`: Design steps 1–3 (warm probe, preconditions under
    the per-site flock), then the owned tab under registration + lease."""
    import agent_login_safari as als_s  # pylint: disable=import-outside-toplevel

    _result_set(route="mail-code", phase_hint="recipe")
    expected = _notion_expected_email()
    _deadline_step("notion:warm-probe")
    res = _notion_check(port, expected)
    _result_set(server=res["server"], proof=res["proof"])
    if res["verdict"] == "valid":
        if res["identity"] == "match":
            _result_set(route="already")
            print("✓ Already logged into Notion (app.notion.com).")
            return 0
        if res["identity"] == "mismatch":
            return _nmc_stop(
                2, "client-proof", "wrong_account", "logged in as ANOTHER account"
            )
        return _nmc_stop(
            2, "client-proof", "indeterminate", "logged in, account unproven"
        )
    if res["verdict"] != "invalid":
        return _nmc_stop(
            2, "client-proof", "indeterminate", "could not tell if logged in"
        )
    if _als.quarantined("notion") is not None:
        return _nmc_stop(
            2,
            "precheck",
            "quarantined",
            "quarantined — release with agent-login.py -Q notion",
        )
    with _nmc_lock() as held:
        if held is None:
            return _nmc_stop(2, "precheck", "state_unwritable", "no state dir")
        if not held:
            return _nmc_stop(
                BUSY_RC, "precheck", "busy", "another e-mail-code login runs"
            )
        left = _nmc_cooldown_left(time.time())
        if left is None:
            return _nmc_stop(
                2, "precheck", "state_unwritable", "the cooldown file is unreadable"
            )
        if left > 0:
            return _nmc_stop(
                2,
                "precheck",
                "cooldown",
                f"a code mail went out < 15 min ago (retry in {int(left) + 1}s)",
            )
        if not expected:
            return _nmc_stop(
                2,
                "precheck",
                "identity_unconfigured",
                f"no notion.expected_email in {OVERRIDES_HINT}",
            )
        himalaya = shutil.which("himalaya")
        if not himalaya:
            return _nmc_stop(2, "precheck", "himalaya_missing", "himalaya not on PATH")
        entry, _why = _safari_overrides("notion")
        capped = _CappedRun(subprocess.run)
        reader = als_s.MailReader(
            himalaya,
            account=str(entry.get("mailbox") or "") or None,
            run=capped,
            env=dict(als_s.NOTION_MAIL_ENV),
        )
        try:
            with _owned_background_page(port) as page:
                with _interaction_lease("login notion"):
                    return _nmc_owned(port, page, reader, capped, expected, als_s)
        except OwnedTabError as exc:
            return _nmc_stop(2, "precheck", "indeterminate", f"no tab ({exc})")


def _nmc_owned(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-return-statements
    port: int,
    page: Any,
    reader: Any,
    capped: _CappedRun,
    expected: str,
    als_s: Any,
) -> int:
    """Design steps 4–7 in the owned tab under the lease."""
    recipe = als_s.RECIPES["notion"]
    step = recipe.steps[0]
    _deadline_step("notion:baseline")
    capped.cap(NOTION_MAIL_CODE_BASELINE_CAP_S)
    baseline = als_s.mail_baseline(reader, step)
    capped.cap(None)
    if baseline is None:
        return _nmc_stop(
            2,
            "precheck",
            "mailbox_unreadable",
            "the mailbox cannot be read (EPFL grant: epfl_oauth.py auth) — "
            "nothing sent",
        )
    _deadline_step("notion:login-page")
    try:
        page.goto(
            recipe.start_url,
            wait_until="domcontentloaded",
            timeout=NOTION_MAIL_CODE_GOTO_S * 1000,
        )
    except Exception:  # pylint: disable=broad-exception-caught
        return _nmc_stop(2, "recipe", "recipe_stuck", "the login page did not load")
    flags, rc = _nmc_wait_page(page, recipe, als_s, need="user")
    if flags is None:
        return rc
    if flags["sentinel"]:  # logged in after all: nothing to send
        return _nmc_proof(port, page, reader, expected, None)
    if not _nmc_eval_ok(
        page, als_s.EMAIL_FILL_FN, {"field": step.email_field, "email": expected}
    ):
        return _nmc_stop(2, "recipe", "recipe_stuck", "the e-mail field did not fill")
    if not _nmc_eval_ok(
        page, NOTION_BUTTON_FN, {"label": step.trigger, "click": False}
    ):
        return _nmc_stop(
            2, "recipe", "recipe_stuck", f"no single {step.trigger!r} button"
        )
    left = _deadline_left()
    wait_s = als_s.MAIL_WAIT_S
    if left is not None:
        wait_s = min(wait_s, left - NOTION_MAIL_CODE_PROOF_RESERVE_S)
    if wait_s < 2 * als_s.MAIL_POLL_S:
        return _nmc_stop(2, "recipe", "timeout", "no time left for the code wait")
    if not _nmc_stamp(time.time()):
        return _nmc_stop(
            2, "precheck", "state_unwritable", "the cooldown stamp cannot be written"
        )
    if _NMC_ONCE["trigger"]:
        return _nmc_stop(2, "recipe", "internal", "the trigger ran already")
    _NMC_ONCE["trigger"] = True
    _deadline_step("notion:trigger")
    _result_set(triggered=True)
    if not _nmc_eval_ok(page, NOTION_BUTTON_FN, {"label": step.trigger, "click": True}):
        return _nmc_stop(
            2, "recipe", "recipe_stuck", f"the {step.trigger!r} click failed"
        )
    return _nmc_code(port, page, reader, capped, baseline, expected, wait_s, als_s)


def _nmc_wait_page(
    page: Any, recipe: Any, als_s: Any, need: str
) -> tuple[dict | None, int]:
    """Read the tab until it shows `need` (or the sentinel): (flags, 0), or
    (None, rc) after a fixed stop — tab moved, Albert's stop, or
    ``IDLE_POLLS`` reads without a known element (never a reload)."""
    idle = 0
    while True:
        host_ok, flags = _nmc_page(page, recipe, als_s)
        stop = _nmc_page_stop(host_ok, flags, als_s)
        if stop:
            return None, stop
        if flags is not None and (flags[need] or flags["sentinel"]):
            return flags, 0
        idle += 1
        if idle >= als_s.IDLE_POLLS:
            return None, _nmc_stop(
                2, "recipe", "recipe_stuck", "the login page shows no known step"
            )
        _nmc_sleep(als_s.POLL_S)


def _nmc_page_stop(host_ok: bool, flags: dict | None, als_s: Any) -> int:
    """The rc of a page that must stop the flow (0: none)."""
    if not host_ok:
        return _nmc_stop(2, "recipe", "tab_moved", "the tab left the Notion hosts")
    for flag in als_s.ALBERT_STOPS if flags is not None else ():
        if flags is not None and flags[flag]:
            return _nmc_stop(
                NEEDS_ALBERT_RC,
                "recipe",
                f"needs_albert_{flag}",
                f"Notion shows a {flag.replace('_', ' ')} — needs Albert, no retry",
            )
    return 0


def _nmc_code(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-return-statements
    port: int,
    page: Any,
    reader: Any,
    capped: _CappedRun,
    baseline: Any,
    expected: str,
    wait_s: float,
    als_s: Any,
) -> int:
    """Design steps 7–8: wait for ONE new signed code (two polls agree) and
    the code field, then fill + submit it ONCE."""
    step = als_s.RECIPES["notion"].steps[0]
    recipe = als_s.RECIPES["notion"]
    _deadline_step("notion:code-wait")
    capped.cap(wait_s + NOTION_MAIL_CODE_LAST_POLL_S)
    end = _nmc_clock() + wait_s
    last: str | None = None
    idle = 0
    while True:
        host_ok, flags = _nmc_page(page, recipe, als_s)
        stop = _nmc_page_stop(host_ok, flags, als_s)
        if stop:
            return stop
        known = flags is not None and (
            flags["user"] or flags["code"] or flags["sentinel"]
        )
        idle = 0 if known else idle + 1
        if idle >= als_s.IDLE_POLLS:
            return _nmc_stop(
                2, "recipe", "recipe_stuck", "the code page shows no known step"
            )
        got, why = als_s.find_code(reader, baseline, step, expected)
        if why not in ("", "no_mail"):
            # after the trigger: never a fall-through code (a mail went out)
            return _nmc_stop(2, "recipe", "email_code", "no single new code mail")
        if got is not None and got == last and flags is not None and flags["code"]:
            break
        last = got
        if _nmc_clock() >= end:
            if last is not None:
                return _nmc_stop(
                    2, "recipe", "recipe_stuck", "the code field never showed"
                )
            return _nmc_stop(2, "recipe", "email_code", "no code mail within the wait")
        _nmc_sleep(als_s.MAIL_POLL_S)
    capped.cap(None)
    return _nmc_submit(port, page, reader, capped, got, expected, als_s)


def _nmc_submit(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    port: int,
    page: Any,
    reader: Any,
    capped: _CappedRun,
    code: str,
    expected: str,
    als_s: Any,
) -> int:
    """Design steps 8–9: the phase hint, fill + submit ONCE, archive."""
    step = als_s.RECIPES["notion"].steps[0]
    if _NMC_ONCE["submit"]:
        return _nmc_stop(2, "submit", "internal", "the submit ran already")
    _NMC_ONCE["submit"] = True
    # From here a deadline expiry quarantines notion (`_result_timeout`).
    _result_set(phase_hint=NOTION_MAIL_CODE_HINT, site="notion", credential=True)
    _deadline_step("notion:submit")
    params = {
        "otp": als_s._OTP_FIELD,  # pylint: disable=protected-access
        "code": code,
        "submit": step.submit,
        "alts": list(als_s.CODE_SUBMIT_VARIANTS),
    }
    try:
        fill = _nmc_eval_json(page, als_s.CODE_FILL_FN, params)
        info = _nmc_fill_info(fill, code)
    finally:
        params.clear()
    # tp#1633 D-a: why the fill went the way it did, value-free.
    _result_set(code_fill=info)
    _journal_note(
        code_fill_why=info["why"] or "ok",
        code_fill_how=info["how"],
        code_fill_labels=" | ".join(info["labels"]) or "(none)",
    )
    if fill is not None and fill.get("ok") is not True:
        # the field was missing or kept no value: nothing was submitted
        reader.sources = {}
        _nmc_quarantine("email_code")
        return _nmc_stop(
            2, "submit", "email_code", f"the code did not fill ({info['why']})"
        )
    if not info["clicked"]:
        # no single submit button (or the tab moved mid-fill): Notion may
        # submit on the 6th character — the sidebar proof decides.
        print(
            f"ℹ notion: no code button clicked ({info['why']}; labels: "
            f"{', '.join(info['labels']) or 'none'}) — waiting for the page",
            file=sys.stderr,
        )
    _deadline_step("notion:archive")
    capped.cap(NOTION_MAIL_CODE_ARCHIVE_CAP_S)
    try:
        archived = reader.archive(code)
    finally:
        capped.cap(None)
    _result_set(mail_archived=archived)
    return _nmc_proof(port, page, reader, expected, True)


def _notion_session_cookie(page: Any) -> bool:
    """The tab's context holds Notion's ``token_v2`` (name only, the value
    is never kept)."""
    try:
        cookies = page.context.cookies([NOTION_APP_ORIGIN])
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    held = any(c.get("name") == "token_v2" for c in cookies)
    cookies.clear()
    return held


def _nmc_tab_server(page: Any, expected: str) -> dict[str, str]:
    """The server probe (`NOTION_SERVER_JS`) in the login tab itself, only
    on app.notion.com (its same-origin fetch); ``{}`` when it cannot run
    (the tab mid-navigation, another host)."""
    try:
        if urllib.parse.urlsplit(page.url).hostname != NOTION_APP_HOST:
            return {}
        raw = page.evaluate(
            NOTION_SERVER_JS,
            {
                "expected": expected,
                "verified": _notion_probe_verified(),
                "mine": _notion_user_id(page),
            },
        )
    except Exception:  # pylint: disable=broad-exception-caught
        return {}
    if not isinstance(raw, dict) or raw.get("server") not in NOTION_SERVER_VERDICTS:
        return {}
    ident = raw.get("identity")
    return {
        "server": str(raw["server"]),
        "identity": ident if ident in ("match", "mismatch") else "unknown",
    }


def _nmc_session_wait(page: Any, expected: str) -> dict[str, str]:
    """The post-submit wait, within ``NOTION_MAIL_CODE_SIDEBAR_S`` (B3):
    until the login tab shows the sidebar (``{"sidebar": "yes"}``), or the
    session cookie is set AND the server probe in the tab answers valid
    (its ``server`` / ``identity``). A fresh session's first loads are slow
    (B10 canary 3: the sidebar never showed within 45 s and the fresh-tab
    check came back indeterminate, a minute later valid) — the server, not
    the sidebar, is the authority. ``{}`` when neither showed in time."""
    end = _nmc_clock() + NOTION_MAIL_CODE_SIDEBAR_S
    while True:
        left = end - _nmc_clock()
        if left <= 0:
            return {}
        chunk = min(NOTION_MAIL_CODE_SESSION_POLL_S, left)
        if _notion_wait_for_login(page, timeout_s=chunk, poll_s=1.0):
            return {"sidebar": "yes"}
        # a probe starts only when its fetch (10 s abort) fits the cap
        if end - _nmc_clock() >= NOTION_MAIL_CODE_TAB_PROBE_S and (
            _notion_session_cookie(page)
        ):
            got = _nmc_tab_server(page, expected)
            if got.get("server") == "valid":
                return got
        _nmc_sleep(min(1.0, max(0.0, end - _nmc_clock())))


def _nmc_proof(
    port: int, page: Any, reader: Any, expected: str, submitted: bool | None
) -> int:
    """Design step 10: wait for the session (sidebar, or cookie + server
    valid in the login tab), then the server proof with the account in a
    fresh tab; anything but valid + match after a submit quarantines."""
    del reader
    _deadline_step("notion:proof")
    tab = _nmc_session_wait(page, expected)
    res = _notion_check(port, expected)
    if (
        res["verdict"] == "indeterminate"
        and tab.get("server") == "valid"
        and tab.get("identity") == "match"
    ):
        # the fresh tab could not tell, the login tab's server probe could:
        # Notion's server said valid for the expected account (D8)
        _result_set(proof_source="login-tab")
        res = {**res, "verdict": "valid", "proof": "server", "server": "valid"}
        res["identity"] = "match"
    left = _deadline_left()
    if (
        submitted
        and res["verdict"] == "indeterminate"
        and (left is None or left >= NOTION_MAIL_CODE_RECHECK_MIN_S)
    ):
        _deadline_step("notion:proof-recheck")
        _result_set(proof_rechecked=True)
        _nmc_sleep(NOTION_MAIL_CODE_RECHECK_PAUSE_S)
        res = _notion_check(port, expected)
    _result_set(
        server=res["server"], proof=res["proof"], sentinel=bool(res.get("sentinel"))
    )
    if res["verdict"] == "valid" and res["identity"] == "match":
        _result_set(route="mail-code", phase="ok", code="ok")
        _record_login_event("notion", "mail-code")
        print("✅ notion: logged in headlessly (e-mail code) — route: mail-code")
        return 0
    code = "wrong_account" if res["identity"] == "mismatch" else "login_failed"
    if submitted:
        _nmc_quarantine(code)
    return _nmc_stop(
        2,
        "submit" if submitted else "client-proof",
        code,
        "the login did not prove (workspace + account)",
    )


# ---------------------------------------------------------------------------
# Guided login (`assisted-login`, plans-done/PLAN_focus-free-browser_DONE.md Phase 3)
# ---------------------------------------------------------------------------
# ONE human entry: `browser.py assisted-login SITE` (agent-login.py -g SITE calls
# it), confirmed by typing the site name on /dev/tty — no terminal, no start.
#
#   B (primary): an OWNED background tab on the login URL, shown to Albert by
#     bin/login_viewer.py — a loopback relay that streams the headless tab into
#     a dedicated, extension-free Brave app window (without Brave: the default
#     browser) and forwards his input. On success the record's state turns
#     ``succeeded`` and the relay ends the view with a final "logged in" line. The
#     browser stays headless the whole time.
#   A (fallback, -a or offered when B cannot do the login): `switch headed`
#     under the same transaction, the old window flow, `switch headless` in a
#     finally. The only path that shows a window.
#
# Both run inside `_maintenance`, the transaction that makes the guided login
# the browser's only user: registered long-lived clients are PAUSED (SIGSTOP of
# their process group via the register-exec wrapper), the registry gate is
# taken exclusively, unregistered CDP peers refuse the start (-f overrides),
# the maintenance record (owner nonce, mode, owned targets, paused clients,
# 10 s heartbeat) is written, then the gate is released so the transaction's
# own `browser.py` children (they carry $CLAUDE_BROWSER_MAINTENANCE) can
# register — everybody else's new registration refuses (exit 2) until the
# record is gone. The interaction lease is held throughout. On ANY exit:
# owned targets closed → headless ensured → record cleared → clients resumed,
# every step journaled. A detached watchdog (`maintenance-watchdog`) does the
# same if the owner dies or hangs.

GUIDED_TOTAL_S = 15 * 60
GUIDED_IDLE_S = 5 * 60
GUIDED_PROBE_EVERY_S = 5.0
# How long a paused client has to confirm (its wrapper writes paused: true).
PAUSE_ACK_S = 5.0
WATCHDOG_POLL_S = 2.0
# How long the relay gets, after a successful login, to show its final line in
# the view and exit by itself (it polls the record every 0.5 s).
VIEWER_FINAL_S = 3.0
VIEWER_PY = Path(__file__).resolve().parent / "login_viewer.py"
# The dedicated, extension-free Brave profile the viewer opens in.
VIEWER_PROFILE_DIR = CACHE_DIR / "viewer-profile"
BRAVE_APP = Path("/Applications/Brave Browser.app")
# login_viewer.py's exit code for "this login needs a real window" (an
# unsupported surface, or Albert pressed "Use a window instead").
VIEWER_FALLBACK_RC = 5
# Where B starts for the built-in sites (broker sites: their login_url).
GUIDED_START_URLS = {
    "anthropic": CLAUDE_LOGIN_URL,
    "openai": CHATGPT_ADMIN_URL,
    "console": CONSOLE_LOGIN_URL,
    "slack": SLACK_WORKSPACE_URL,
    "notion": NOTION_LOGIN_URL,
    "switch": SWITCH_ORIGIN + SWITCH_LOGIN_PATH,
    "switch-engines": SWITCH_ENGINES_ORIGIN + SWITCH_LOGIN_PATH,
    "m365": M365_TEAMS_URL,
}
# Built-in sites whose own `login SITE` flow is the window flow of path A.
GUIDED_BUILTIN_WINDOW = frozenset(
    {"anthropic", "openai", "slack", "notion", "switch", "switch-engines", "m365"}
)
# Test hooks, honoured ONLY with CLAUDE_BROWSER_CACHE_DIR set (a disposable
# browser): extra sites from a JSON file, and the viewer URL written to a file
# instead of opening a window.
TEST_SITES_ENV = "CLAUDE_BROWSER_TEST_SITES"
TEST_VIEWER_URL_ENV = "CLAUDE_BROWSER_TEST_VIEWER_URL_FILE"
WATCHDOG_NONCE_LEN = 16


class MaintenanceRefused(RuntimeError):
    """The guided login cannot start (see the message); nothing was changed."""


@dataclass
class Maintenance:
    """A live guided-login transaction (what `_maintenance` yields)."""

    nonce: str
    site: str
    mode: str
    port: int
    owned: list[str] = dataclasses.field(default_factory=list)
    paused: list[dict] = dataclasses.field(default_factory=list)
    # What the transaction is, in words (the pause line; `_revert_tx` sets it).
    label: str = "the guided login"

    def note(self, **fields: object) -> None:
        """Merge `fields` into the record (a failed write only warns)."""
        try:
            if not _maint_update(self.nonce, **fields):
                print("⚠ the maintenance record is not ours any more", file=sys.stderr)
        except OSError as exc:
            print(f"⚠ could not update the maintenance record: {exc}", file=sys.stderr)

    def add_owned(self, tid: str) -> None:
        """Record a target this guided login owns (closed on every exit)."""
        if tid and tid not in self.owned:
            self.owned.append(tid)
            self.note(owned_targets=list(self.owned))

    def drop_owned(self, tid: str) -> None:
        """Forget an owned target that is gone."""
        if tid in self.owned:
            self.owned.remove(tid)
            self.note(owned_targets=list(self.owned))

    def set_mode(self, mode: str) -> None:
        """Switch the record between B and A (A: `switch headed` is allowed)."""
        self.mode = mode
        self.note(mode=mode)
        _journal("maintenance", phase="mode", site=self.site, mode=mode)


def _osc8(url: str, text: str) -> str:
    """OSC 8 hyperlink (invisible where unsupported)."""
    return f"\x1b]8;;{url}\x1b\\{text}\x1b]8;;\x1b\\"


def _test_mode() -> bool:
    """True only for a disposable browser (CLAUDE_BROWSER_CACHE_DIR set)."""
    return bool(os.environ.get("CLAUDE_BROWSER_CACHE_DIR"))


def _test_sites() -> dict[str, dict]:
    """Test-hook sites ({name: {login_url, check_url, logged_in_selector}})."""
    path = os.environ.get(TEST_SITES_ENV, "")
    if not path or not _test_mode():
        return {}
    data = _read_json_dict(Path(path)) or {}
    return {str(k): v for k, v in data.items() if isinstance(v, dict)}


def _test_site_logged_in(port: int, site: str, entry: dict) -> int:
    """`logged-in` for a test-hook site: its sentinel on its check URL."""
    url = str(entry.get("check_url") or "")
    sel = str(entry.get("logged_in_selector") or "")
    if not (url and sel):
        ok = False
    else:  # a fresh owned tab, like every built-in check (tp#845)
        ok = bool(
            _with_background_page(
                port, url, lambda page: _broker_wait_sentinel(page, sel)
            )
        )
    if ok:
        print(f"✓ Logged into {site} (checked {_tab_hint(url)}).")
        return 0
    print(f"Not logged into {site} (checked {_tab_hint(url)}).", file=sys.stderr)
    return 2


def _test_site_obj(site: str, entry: dict) -> "Site":
    """A Site for a test-hook entry (login = needs Albert, like every human site)."""

    def login(_port: int) -> int:
        print(f"needs Albert: agent-login.py -g {site}", file=sys.stderr)
        return NEEDS_ALBERT_RC

    return Site(
        name=site,
        aliases=(),
        blurb="test site (CLAUDE_BROWSER_TEST_SITES)",
        login=login,
        logged_in=functools.partial(_test_site_logged_in, site=site, entry=entry),
    )


def _static_site_name(site: str) -> str | None:
    """The built-in site `site` names (aliases resolved), or None."""
    key = site.strip().lower()
    for s in _sites():
        if key == s.name or key in s.aliases:
            return s.name
    return None


def _guided_start_url(site: str, override: str | None) -> str | None:
    """Where the guided login starts: -u, a test site, built-in, broker; or None."""
    if override:
        return override
    key = site.strip().lower()
    test = _test_sites().get(key)
    if test is not None:
        return str(test.get("login_url") or "") or None
    name = _static_site_name(key)
    if name is not None:
        return GUIDED_START_URLS.get(name)
    try:
        entry = _broker_site(key)
    except BrokerUnavailable:
        entry = None
    if entry is None or entry.get("refused"):
        return None
    return str(entry.get("login_url") or entry.get("check_url") or "") or None


def _self_run(
    port: int,
    *args: str,
    capture: bool = True,
    timeout: float | None = 120.0,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run this browser.py with `args` (inherits the owner token); never raises."""
    argv = [sys.executable, str(Path(__file__).resolve()), "--cdp-port", str(port)]
    try:
        return subprocess.run(
            [*argv, *args],
            check=False,
            capture_output=capture,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            env=None if env is None else {**os.environ, **env},
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", "timed out")
    except OSError as exc:
        return subprocess.CompletedProcess(args, 1, "", str(exc))


def _guided_probe(port: int, site: str) -> bool:
    """`logged-in SITE` — the site's own positive check, ALWAYS in a fresh
    background tab (never a picked one: it could be the owned login tab)."""
    res = _self_run(
        port, "logged-in", site, timeout=90.0, env={PROBE_BACKGROUND_ENV: "1"}
    )
    return res.returncode == 0


def _guided_open_owned(tx: Maintenance, url: str) -> str | None:
    """`open -N URL` (background, raw CDP) → the new owned target id, recorded."""
    res = _self_run(tx.port, "open", "-N", url, timeout=60.0)
    tid = next(
        (
            line.split("=", 1)[1].strip()
            for line in (res.stdout or "").splitlines()
            if line.startswith("target=")
        ),
        "",
    )
    if res.returncode != 0 or not tid:
        print(
            f"❌ could not open the login tab (open -N exit {res.returncode})",
            file=sys.stderr,
        )
        return None
    tx.add_owned(tid)
    return tid


# `_close_owned_targets`: how long the closing re-list may poll, and the budget
# the guided-login transaction (and its watchdog) give it.
CLOSE_OWNED_CONFIRM_S = 2.0
MAINT_CLOSE_BUDGET_S = 30.0


def _port_refuses(port: int, timeout: float) -> bool:
    """True when nothing listens on the CDP port (the browser is down)."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return False
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def _close_owned_targets(
    port: int,
    ids: Sequence[str],
    *,
    budget_s: float = 30.0,
    journal_event: str | None = "maintenance",
) -> tuple[list[str], bool]:
    """Close every still-open owned target (raw CDP) → ``(gone, confirmed)``.

    One monotonic deadline (`budget_s`) covers it all; each HTTP/websocket
    call gets at most 3 s of what is left. Never closes the last page target:
    a blank keep-alive goes first (tp#317). Afterwards ``/json/list`` is read
    again (polled up to CLOSE_OWNED_CONFIRM_S): ``confirmed`` = none of `ids`
    is listed any more. A browser that refuses connections is down — every
    id is gone. `journal_event` None = no journal line.
    """
    ids = list(ids)
    if not ids:
        return [], True
    deadline = time.monotonic() + budget_s

    def cap() -> float:
        return max(0.05, min(3.0, deadline - time.monotonic()))

    ws_url = _browser_ws_url(port, timeout=cap())
    if ws_url is None:
        down = _port_refuses(port, cap())
        if journal_event is not None:
            _journal(journal_event, phase="close_owned", owned=len(ids), down=down)
        return (list(ids), True) if down else ([], False)
    for tid in ids:
        if time.monotonic() >= deadline:
            break
        listing = _cdp_get(port, "/json/list", timeout=cap())
        if not isinstance(listing, list):
            continue  # cannot apply the keep-alive rule blind: leave it
        pages = [t for t in listing if isinstance(t, dict) and t.get("type") == "page"]
        if not any(t.get("id") == tid for t in pages):
            continue
        if len(pages) <= 1:
            _cdp_create_background_target(ws_url, "about:blank", cap())
        _cdp_close_target(port, tid, cap(), ws_url=ws_url)
    gone, confirmed = _confirm_targets_gone(port, ids, deadline)
    if journal_event is not None:
        _journal(
            journal_event,
            phase="close_owned",
            closed=len(gone),
            owned=len(ids),
            confirmed=confirmed,
        )
    return gone, confirmed


def _confirm_targets_gone(
    port: int, ids: Sequence[str], deadline: float
) -> tuple[list[str], bool]:
    """Re-read ``/json/list`` until none of `ids` is listed (bounded)."""
    stop = min(deadline, time.monotonic() + CLOSE_OWNED_CONFIRM_S)
    while True:
        left = max(0.25, min(3.0, deadline - time.monotonic()))
        listing = _cdp_get(port, "/json/list", timeout=left)
        if isinstance(listing, list):
            listed = {t.get("id") for t in listing if isinstance(t, dict)}
            gone = [tid for tid in ids if tid not in listed]
            if len(gone) == len(ids):
                return gone, True
        else:
            gone = []
        if time.monotonic() >= stop:
            return gone, False
        time.sleep(0.1)


def _ensure_headless(port: int) -> bool:
    """`switch headless` when the browser is headed: one retry, loud on failure."""
    for attempt in (1, 2):
        if _browser_mode(port) != "headed":
            return True
        print("▶ hiding the Chromium window again (switch headless) …")
        if cmd_switch(port, "headless") == 0:
            return True
        print(f"❌ switch headless failed (attempt {attempt}/2)", file=sys.stderr)
        if attempt == 1:
            time.sleep(2)
    print(
        "❌ the shared Chromium is still HEADED after the guided login. Every "
        "browser.py command will try to revert it; fix it now: browser.py switch "
        "headless   (-f if an unregistered client blocks it)",
        file=sys.stderr,
    )
    return False


# --- pause protocol (transaction side) ----------------------------------------


def _client_validated(pid: object, lstart: object) -> bool:
    """`pid` still runs with start time `lstart` (never a bare number)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if not lstart:
        return False
    return _pid_alive(pid) and _proc_lstart(pid) == lstart


def _pause_targets(nonce: str) -> list[dict]:
    """Live `register-exec` registrations that are not this transaction's own.

    Refuses (`MaintenanceRefused`) when a long-lived wrapper from before the
    pause protocol is registered (no ``kind``; any tool but browser.py's own
    one-shot commands): it cannot be paused and would hold the gate forever.
    """
    live = _registry_live_clients()
    legacy = [
        rec for rec in live if not rec.get("kind") and rec.get("tool") != "browser.py"
    ]
    if legacy:
        pids = ", ".join(f"{r.get('tool')} pid {r.get('pid')}" for r in legacy)
        raise MaintenanceRefused(
            f"registered client(s) from before the guided-login pause protocol: "
            f"{pids}.\n   Restart the Claude sessions that run the Playwright "
            "MCP (or stop those pids), then retry."
        )
    return [
        rec
        for rec in live
        if rec.get("kind") == "exec" and rec.get("maintenance") != nonce
    ]


def _pause_acked(entry: dict) -> bool:
    rec = _read_json_dict(CLIENTS_DIR / f"{entry.get('nonce')}.json")
    return bool(rec and rec.get("paused"))


def _pause_clients(tx: Maintenance) -> None:
    """SIGUSR1 every validated long-lived client; wait for each to confirm.

    The entry goes into the record BEFORE the signal, so a crash right after
    still lets the watchdog resume it. A registration whose pid/start time
    cannot be validated is never signalled — the start refuses instead.
    """
    for rec in _pause_targets(tx.nonce):
        if not _client_validated(rec.get("pid"), rec.get("pid_start_time")):
            raise MaintenanceRefused(
                f"cannot validate the registered client {_describe_client(rec)} "
                "(pid/start time) — not signalling it"
            )
        entry = {
            k: rec.get(k)
            for k in (
                "nonce",
                "pid",
                "pid_start_time",
                "tool",
                "child_pid",
                "child_pgid",
                "child_start_time",
            )
        }
        tx.paused.append(entry)
        tx.note(paused=list(tx.paused))
        os.kill(int(rec["pid"]), signal.SIGUSR1)
        _journal(
            "maintenance",
            phase="pause",
            site=tx.site,
            client=rec.get("tool"),
            client_pid=rec.get("pid"),
        )
    deadline = time.monotonic() + PAUSE_ACK_S
    pending = list(tx.paused)
    while pending and time.monotonic() < deadline:
        time.sleep(0.1)
        pending = [p for p in pending if not _pause_acked(p)]
    if pending:
        names = ", ".join(f"{p.get('tool')} pid {p.get('pid')}" for p in pending)
        raise MaintenanceRefused(f"client(s) did not confirm the pause: {names}")
    if tx.paused:
        print(f"⏸  paused {len(tx.paused)} registered client(s) for {tx.label}")


def _resume_clients(paused: Sequence[dict]) -> list[str]:
    """Resume every paused client; the ones that could not be signalled.

    Preferred: SIGUSR2 to the validated wrapper (it retakes the gate, then
    SIGCONTs its child's group). Wrapper gone: the child group is an ORPHAN —
    unregistered, it would fail every later switch closed — so it is stopped
    (`_kill_orphan_group`: validated leader only, SIGTERM, SIGKILL after 5 s).
    Anything else is left alone and reported.
    """
    problems: list[str] = []
    for p in paused:
        how = "gone"
        try:
            if _client_validated(p.get("pid"), p.get("pid_start_time")):
                os.kill(int(p["pid"]), signal.SIGUSR2)
                how = "wrapper"
            else:
                how = _kill_orphan_group(p)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            how = f"error:{type(exc).__name__}"
        if how not in ("wrapper", "terminated", "killed"):
            problems.append(f"{p.get('tool')} pid {p.get('pid')}: {how}")
        _journal("maintenance", phase="resume", client=p.get("tool"), how=how)
    return problems


# --- the transaction ----------------------------------------------------------


def _spawn_watchdog(port: int, nonce: str) -> int | None:
    """Start the detached recovery watchdog (own session, no stdio); its pid."""
    argv = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--cdp-port",
        str(port),
        "maintenance-watchdog",
        "-n",
        nonce[:WATCHDOG_NONCE_LEN],
    ]
    env = {k: v for k, v in os.environ.items() if k != MAINTENANCE_ENV}
    try:
        proc = subprocess.Popen(  # pylint: disable=consider-using-with
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            env=env,
        )
    except OSError as exc:
        print(f"⚠ could not start the guided-login watchdog: {exc}", file=sys.stderr)
        return None
    return proc.pid


def _maint_take_gate(tx: Maintenance, stack: contextlib.ExitStack, force: bool) -> None:
    """Gate EX → unregistered-peer check → interaction lease → state active → gate."""
    gate = _gate_acquire(fcntl.LOCK_EX, REGISTRY_EX_WAIT_S)
    if gate is None:
        raise MaintenanceRefused(_gate_busy("start a guided login"))
    try:
        if _is_up(tx.port):
            verdict = _unknown_clients_verdict(tx.port)
            if verdict is not None and not force:
                raise MaintenanceRefused(
                    f"{verdict}\n   Stop them (or register them via register-exec), "
                    "or re-run with -f/--force (agent-login.py -g "
                    f"{tx.site} -F); they keep running, unpaused."
                )
            if verdict is not None:
                print(f"⚠ --force: guided login anyway — {verdict}", file=sys.stderr)
        try:
            stack.enter_context(_interaction_lease(f"guided login {tx.site}"))
        except SystemExit as exc:
            raise MaintenanceRefused(str(exc.code)) from None
        tx.note(state="active")
    finally:
        _gate_release(gate)


@contextlib.contextmanager
def _maintenance(
    site: str, mode: str = "B", *, port: int = DEFAULT_CDP_PORT, force: bool = False
) -> Iterator[Maintenance]:
    """THE guided-login transaction (B and A); yields the live `Maintenance`.

    Order: record (state ``preparing``; new foreign registrations refuse from
    here on) → watchdog → pause registered long-lived clients → gate EX
    (bounded; refusal names the holders) → unregistered-peer check (refuse
    unless `force`) → interaction lease → state ``active`` → gate released (our
    own children register with the token) → the block. Exit, whatever the
    cause: close owned targets → `switch headless` if headed → lease released
    → record cleared → clients resumed. Raises `MaintenanceRefused` /
    `HeadedLeaseBusy` when it cannot start (everything undone).
    """
    _journal_parent_chain()
    _journal("maintenance", phase="start", site=site, mode=mode)
    tx: Maintenance | None = None
    problems: list[str] = []
    result = "exception"
    old_held = os.environ.get("CLAUDE_BROWSER_LEASE_HELD")
    try:
        with _maint_record(site, mode, state="preparing", port=port) as nonce:
            tx = Maintenance(nonce, site, "B" if mode == "B" else "A", port)
            with contextlib.ExitStack() as stack:
                try:
                    wd_pid = _spawn_watchdog(port, nonce)
                    # Its start time lets agent-login -S's backstop tell a
                    # dead watchdog from a reused pid.
                    tx.note(
                        watchdog_pid=wd_pid,
                        watchdog_start_time=_proc_lstart(wd_pid) if wd_pid else None,
                    )
                    _pause_clients(tx)
                    _maint_take_gate(tx, stack, force)
                    # Lease held, foreign registrations refused: reap what dead
                    # owners left before the login starts (tp#845).
                    _reap_quietly(port, "guided login start")
                    # The lease is ours: children that take it must not wait on us.
                    os.environ["CLAUDE_BROWSER_LEASE_HELD"] = "1"
                    yield tx
                    result = "ok"
                finally:
                    if old_held is None:
                        os.environ.pop("CLAUDE_BROWSER_LEASE_HELD", None)
                    else:
                        os.environ["CLAUDE_BROWSER_LEASE_HELD"] = old_held
                    _close_owned_targets(
                        port, list(tx.owned), budget_s=MAINT_CLOSE_BUDGET_S
                    )
                    tx.owned.clear()
                    if not _ensure_headless(port):
                        problems.append("still headed")
    finally:
        if tx is not None:
            problems += _resume_clients(tx.paused)
        for line in problems:
            print(f"❌ guided-login cleanup: {line}", file=sys.stderr)
        _journal(
            "maintenance", phase="end", site=site, result=result, problems=len(problems)
        )


# --- the lease-less headless revert -------------------------------------------


def _revert_tx(
    port: int,
    *,
    force: bool = False,
    gate_wait_s: float | None = None,
    relaunch: bool = False,
) -> int:
    """Switch a headed browser WITHOUT a live lease back to headless, as a short
    maintenance transaction (record purpose ``revert``).

    The preflight revert, `up` and a human/agent `switch headless` all come
    here. Order: record (site ``revert``, mode B — never allows headed; new
    foreign registrations exit 75 naming the revert; a second revert gets
    `HeadedLeaseBusy`) → re-check headed → when there are registered
    long-lived clients: unregistered peers refuse unless `force` (before
    anything is paused), the recovery watchdog, then pause them (validated
    SIGUSR1, exactly as `_maintenance`; a pre-protocol wrapper refuses) →
    `cmd_switch headless` as the record's owner (gate EX, the unregistered-peer
    check again, re-check under the gate) → record cleared → clients resumed
    (SIGUSR2 to the validated wrapper). A paused wrapper has dropped its shared
    gate, so the switch no longer waits for an MCP server that never drains;
    the watchdog's recovery reverts in the same order.

    Returns the switch's exit code; 0 when nothing headed was left; BUSY_RC
    when another live maintenance record exists (nothing touched, nothing
    printed — the caller words it); 1 when the transaction refused.

    ``relaunch`` (tp#1663): the same transaction stops and relaunches a
    HEADLESS browser that a launchd job started (`_browser_launchd_rooted`),
    so the new one inherits this terminal's Local Network grant; 0 when it is
    no longer launchd-rooted.
    """
    tx: Maintenance | None = None
    rc = 1
    extra: dict[str, object] = {"relaunch": True} if relaunch else {}
    _journal("revert_tx", phase="start", forced=force, **extra)
    try:
        with _maint_record(
            REVERT_SITE,
            "B",
            purpose=REVERT_PURPOSE,
            until_s=REVERT_UNTIL_S,
            port=port,
        ) as nonce:
            tx = Maintenance(
                nonce,
                REVERT_SITE,
                "B",
                port,
                label="the terminal relaunch" if relaunch else "the headless revert",
            )
            if relaunch and _browser_launchd_rooted(port) is None:
                print("✓ Shared browser relaunched from a terminal meanwhile.")
                rc = 0
            elif not relaunch and _browser_mode(port) != "headed":
                print("✓ Shared browser already HEADLESS (reverted meanwhile).")
                rc = 0
            else:
                rc = _revert_tx_switch(tx, force, gate_wait_s, relaunch)
    except HeadedLeaseBusy:
        rc = BUSY_RC
    except (MaintenanceRefused, HeadedLeaseError) as exc:
        rc = _fail(f"headless revert refused: {exc}")
    finally:
        problems = _resume_clients(tx.paused) if tx is not None else []
        for line in problems:
            print(f"❌ headless-revert cleanup: {line}", file=sys.stderr)
        _journal(
            "revert_tx",
            phase="end",
            result=rc,
            paused=len(tx.paused) if tx is not None else 0,
            problems=len(problems),
            **extra,
        )
    return rc


def _revert_tx_switch(
    tx: Maintenance, force: bool, gate_wait_s: float | None, relaunch: bool = False
) -> int:
    """`_revert_tx`'s body, holding the record: pause, then switch headless
    (``relaunch``: stop + relaunch headless)."""
    if _pause_targets(tx.nonce):
        # Refuse an unregistered peer BEFORE freezing anybody: without this a
        # stray client would make every preflight pause and resume the MCP.
        verdict = _unknown_clients_verdict(tx.port)
        if verdict is not None and not force:
            return _fail(_switch_unknown_refusal(verdict))
        wd_pid = _spawn_watchdog(tx.port, tx.nonce)
        tx.note(
            watchdog_pid=wd_pid,
            watchdog_start_time=_proc_lstart(wd_pid) if wd_pid else None,
        )
        _pause_clients(tx)
    extra = {"relaunch": True} if relaunch else {}
    return cmd_switch(tx.port, "headless", force, gate_wait_s, revert=True, **extra)


# --- watchdog -----------------------------------------------------------------


def cmd_maintenance_watchdog(port: int, nonce: str) -> int:
    """Recover a guided login whose owner died or hung; exit when it ends normally.

    Polls the record every WATCHDOG_POLL_S. Gone or another owner's → done
    (exit 0). Not live any more (owner pid dead / reused / heartbeat older
    than MAINTENANCE_HUNG_S) → recover: close the owned targets, switch a
    headed browser back to headless, clear the record (compare-before-
    release), resume the paused clients — in that order: a resumed wrapper
    retakes the gate shared, which would make the revert's exclusive gate
    wait for a client that never drains.
    """
    prefix = nonce[:WATCHDOG_NONCE_LEN]
    if len(prefix) < 8:
        return _fail("maintenance-watchdog: -n/--nonce is too short")
    while True:
        rec = _read_json_dict(MAINTENANCE_FILE)
        if rec is None or not str(rec.get("owner_nonce", "")).startswith(prefix):
            return 0
        state = _headed_lease_state(rec)
        if state != "live":
            return _watchdog_recover(port, rec, state)
        time.sleep(WATCHDOG_POLL_S)


def _watchdog_recover(port: int, rec: dict, state: str) -> int:
    """The watchdog's recovery (see `cmd_maintenance_watchdog`)."""
    _journal("watchdog_recover", phase="start", reason=state, site=rec.get("site"))
    owned = [str(t) for t in rec.get("owned_targets") or [] if isinstance(t, str)]
    closed, _confirmed = (
        _close_owned_targets(port, owned, budget_s=MAINT_CLOSE_BUDGET_S)
        if owned
        else ([], True)
    )
    # The dead owner's `login` children may have left ledgered tabs: reap them
    # holding the gate exclusively (raw CDP only — never registers, tp#845).
    gate = _gate_acquire(fcntl.LOCK_EX, REAP_GATE_WAIT_S)
    if gate is not None:
        try:
            _reap_quietly(port, "watchdog")
        finally:
            _gate_release(gate)
    reverted: object = "headless"
    if _browser_mode(port) == "headed":
        with _stdout_to_stderr():
            reverted = cmd_switch(port, "headless", revert=True)
    # tp#1468: the dead login may have left a team cookie, and `sweep-access`
    # stood down (busy) while its record lived: sweep (raw CDP, no
    # registration) BEFORE the record goes and the clients resume.
    sweep = _access_team_sweep_cdp(port, "watchdog recovery", quiet=True)
    with _stdout_to_stderr():
        _sweep_access_record(port, sweep, quiet=True, why="watchdog recovery")
    with _maint_locked(5.0):
        cur = _read_json_dict(MAINTENANCE_FILE)
        if cur is not None and cur.get("owner_nonce") == rec.get("owner_nonce"):
            MAINTENANCE_FILE.unlink(missing_ok=True)
    paused = [p for p in rec.get("paused") or [] if isinstance(p, dict)]
    problems = _resume_clients(paused)
    _journal(
        "watchdog_recover",
        phase="end",
        reason=state,
        site=rec.get("site"),
        closed=len(closed),
        owned=len(owned),
        revert=reverted,
        access_sweep=sweep.status,
        resumed=len(paused) - len(problems),
        problems=len(problems),
    )
    return 0


# --- B: remote viewer -----------------------------------------------------------


def _open_viewer_window(url: str) -> str:
    """Show the viewer URL to Albert: a dedicated, extension-free Brave app window.

    Test hook (disposable browser only): write the URL to a file instead.
    Without Brave (the normal case on a Mac that does not have it): the
    default browser (`open URL`), announced with an ℹ️ line — that profile is
    not a dedicated one. Returns how it was opened.
    """
    test_file = os.environ.get(TEST_VIEWER_URL_ENV, "")
    if test_file and _test_mode():
        fd = os.open(test_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(url + "\n")
        return "test-file"
    if BRAVE_APP.exists():
        VIEWER_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "open",
                "-na",
                str(BRAVE_APP),
                "--args",
                f"--user-data-dir={VIEWER_PROFILE_DIR}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                f"--app={url}",
            ],
            check=False,
        )
        return "brave"
    print("ℹ️  opening the login view in your default browser", file=sys.stderr)
    subprocess.run(["open", url], check=False)
    return "default"


def _start_viewer(tx: Maintenance, tid: str) -> subprocess.Popen:
    """bin/login_viewer.py on the owned target, as a REGISTERED long-lived client."""
    argv = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--cdp-port",
        str(tx.port),
        "register-exec",
        "-t",
        "login-viewer",
        "--",
        sys.executable,
        str(VIEWER_PY),
        "-c",
        f"http://127.0.0.1:{tx.port}",
        "-t",
        tid,
        "-A",
        "-j",
        "-E",
        "-i",
        str(int(GUIDED_IDLE_S)),
        "-M",
        str(MAINTENANCE_FILE),
    ]
    return subprocess.Popen(  # pylint: disable=consider-using-with
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True
    )


def _pump_lines(stream: Any, out: "queue.Queue[dict | None]") -> None:
    """Reader thread: the relay's JSON lines → `out`; None at EOF."""
    try:
        for line in stream:
            with contextlib.suppress(ValueError):
                obj = json.loads(line)
                if isinstance(obj, dict):
                    out.put(obj)
    finally:
        out.put(None)


def _stop_viewer(relay: subprocess.Popen) -> None:
    """SIGTERM the relay's wrapper (forwarded to the relay), then make sure."""
    if relay.poll() is None:
        with contextlib.suppress(OSError):
            relay.send_signal(signal.SIGTERM)
        try:
            relay.wait(10)
        except subprocess.TimeoutExpired:
            relay.kill()
            relay.wait(5)


@dataclass
class _ViewerRun:
    """What the B loop learned from the relay's events."""

    surface: str = ""
    end: str = ""
    connected: bool = False


def _viewer_event(tx: Maintenance, run: _ViewerRun, ev: dict) -> None:
    """Act on one relay event (owned target, popup closed, surface, viewer)."""
    kind = ev.get("ev")
    tid = str(ev.get("target") or "")
    if kind == "owned":
        tx.add_owned(tid)
        print("ℹ️  following a popup of the login tab in the viewer")
    elif kind == "released":
        tx.drop_owned(tid)
    elif kind == "surface":
        run.surface = str(ev.get("reason") or "unsupported prompt")
    elif kind == "viewer":
        run.connected = bool(ev.get("connected"))
    elif kind == "end":
        run.end = str(ev.get("reason") or "")


def _guided_b(tx: Maintenance, site: str, url: str, deadline: float) -> tuple[str, str]:
    """Path B; ``(outcome, why)`` with outcome ok | fallback | fail | timeout."""
    tid = _guided_open_owned(tx, url)
    if tid is None:
        return "fail", "could not open the login tab"
    relay = _start_viewer(tx, tid)
    events: queue.Queue[dict | None] = queue.Queue()
    threading.Thread(
        target=_pump_lines,
        args=(relay.stdout, events),
        daemon=True,
        name="viewer-events",
    ).start()
    try:
        try:
            first = events.get(timeout=30)
        except queue.Empty:
            first = None
        if not first or "url" not in first:
            return "fail", "the viewer relay did not start"
        url_v = str(first["url"])
        how = _open_viewer_window(url_v)
        print(
            f"👤 Log in to {site} in the login view ({how}): "
            f"{_osc8(url_v, 'open the login view')} — it closes by itself when "
            f"you are logged in (max {GUIDED_TOTAL_S // 60} min, "
            f"{GUIDED_IDLE_S // 60} min without the view open)."
        )
        del url_v, first
        outcome, why = _viewer_loop(tx, site, relay, events, deadline)
        if outcome == "ok":
            _viewer_success(tx, relay)
        return outcome, why
    finally:
        _stop_viewer(relay)


def _viewer_success(tx: Maintenance, relay: subprocess.Popen) -> None:
    """Let the relay close the view with a final "logged in" line.

    The record's state becomes ``succeeded``; the relay polls the record every
    0.5 s, shows ``✅ Logged in to SITE — you can close this tab`` in the view
    and exits by itself. It gets VIEWER_FINAL_S for that, then `_stop_viewer`
    and the transaction's normal cleanup (owned targets → headless → lease →
    record → resume) run as before.
    """
    tx.note(state="succeeded")
    with contextlib.suppress(subprocess.TimeoutExpired):
        relay.wait(VIEWER_FINAL_S)


def _viewer_loop(
    tx: Maintenance,
    site: str,
    relay: subprocess.Popen,
    events: "queue.Queue[dict | None]",
    deadline: float,
) -> tuple[str, str]:
    """B's wait: relay events, a `logged-in` probe every GUIDED_PROBE_EVERY_S."""
    run = _ViewerRun()
    next_probe = time.monotonic() + GUIDED_PROBE_EVERY_S
    while time.monotonic() <= deadline:
        try:
            ev = events.get(timeout=0.5)
        except queue.Empty:
            ev = {}
        if ev is None:  # the relay ended
            return _viewer_ended(tx, site, relay.wait(), run)
        if ev:
            _viewer_event(tx, run, ev)
        if time.monotonic() >= next_probe:
            if _guided_probe(tx.port, site):
                return "ok", ""
            next_probe = time.monotonic() + GUIDED_PROBE_EVERY_S
    return "timeout", f"no login within {GUIDED_TOTAL_S // 60} min"


def _viewer_ended(
    tx: Maintenance, site: str, rc: int, run: _ViewerRun
) -> tuple[str, str]:
    """Why the relay ended: a surface (→ fallback), the login done, or a failure."""
    if rc == VIEWER_FALLBACK_RC or run.surface:
        return "fallback", run.surface or run.end or "the viewer asked for a window"
    if _guided_probe(tx.port, site):
        return "ok", ""
    return "fail", f"the login view ended: {run.end or f'exit {rc}'}"


# --- A: the window --------------------------------------------------------------


def _activate_owned(tx: Maintenance, tid: str) -> None:
    """Bring the owned login tab to the front of the shown window (lease only)."""
    if not _headed_lease_held():
        _journal("bring_to_front", command="guided-login", skipped="no-lease")
        return
    ws_url = _browser_ws_url(tx.port)
    if ws_url is None:
        return
    _journal("bring_to_front", command="guided-login", origin="owned-target")
    _cdp_ws_call(ws_url, "Target.activateTarget", {"targetId": tid}, 3.0)


def _guided_a(
    tx: Maintenance, site: str, url: str | None, deadline: float
) -> tuple[str, str]:
    """Path A: headed under the record (mode A), the window flow, headless after."""
    tx.set_mode("A")
    try:
        print("▶ showing the shared Chromium window (guided login) …")
        if _self_run(tx.port, "switch", "headed", capture=False).returncode != 0:
            return "fail", "browser.py switch headed failed"
        if _static_site_name(site) in GUIDED_BUILTIN_WINDOW:
            # The site's own `login` window flow (it waits for Albert itself).
            left = max(60.0, deadline - time.monotonic())
            rc = _self_run(
                tx.port, "login", site, capture=False, timeout=left
            ).returncode
            if _guided_probe(tx.port, site):
                return "ok", ""
            return "fail", f"browser.py login {site} exit {rc}"
        return _guided_a_tab(tx, site, url, deadline)
    finally:
        _close_owned_targets(tx.port, list(tx.owned), budget_s=MAINT_CLOSE_BUDGET_S)
        tx.owned.clear()
        tx.note(owned_targets=[])
        # A `login SITE` child killed by its timeout left its owned tab in its
        # ledger: we hold the lease and strangers get 75 — reap it (tp#845).
        _reap_quietly(tx.port, "guided login")
        _ensure_headless(tx.port)


def _guided_a_tab(
    tx: Maintenance, site: str, url: str | None, deadline: float
) -> tuple[str, str]:
    """A for a site without a window flow: an owned tab, in front, probed."""
    if not url:
        return "fail", f"no login URL known for {site} (pass -u URL)"
    tid = _guided_open_owned(tx, url)
    if tid is None:
        return "fail", "could not open the login tab"
    _activate_owned(tx, tid)
    print(
        f"👤 In the Chromium window: log in to {site}. Waiting up to "
        f"{max(0, int(deadline - time.monotonic()) // 60)} min …"
    )
    while time.monotonic() < deadline:
        time.sleep(GUIDED_PROBE_EVERY_S)
        if _guided_probe(tx.port, site):
            return "ok", ""
    return "timeout", f"no login within {GUIDED_TOTAL_S // 60} min"


# --- the command ------------------------------------------------------------------


class _Tty:
    """The controlling terminal (/dev/tty), read and written unbuffered.

    Not a text file object: a tty is not seekable, which `open(…, "r+")`
    requires. A context manager that closes the fd.
    """

    def __init__(self, fd: int) -> None:
        self.fd = fd

    def __enter__(self) -> "_Tty":
        return self

    def __exit__(self, *_exc: object) -> None:
        with contextlib.suppress(OSError):
            os.close(self.fd)

    def ask(self, prompt: str) -> str:
        """Write `prompt`, read one line; the stripped answer ('' on EOF)."""
        os.write(self.fd, prompt.encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = os.read(self.fd, 1024)
            if not chunk:
                break
            buf += chunk
        return buf.decode("utf-8", "replace").strip()


def _open_tty() -> _Tty | None:
    """The controlling terminal, or None when there is none (agents, launchd)."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR)
    except OSError:
        return None
    return _Tty(fd)


def _tty_ask(tty: Any, prompt: str) -> str:
    """Ask on the terminal; the stripped answer ('' on EOF)."""
    return str(tty.ask(prompt))


GUIDED_NO_TTY = (
    "❌ assisted-login needs your terminal: it is the human entry for a guided "
    "login (agent-login.py -g SITE) and asks you to confirm. Agents cannot start it."
)


@dataclass(frozen=True)
class GuidedRequest:
    """What `assisted-login` was asked for."""

    site: str
    url: str | None = None
    window: bool = False  # -a: straight to the window (A)
    force: bool = False  # -f: past unregistered CDP clients


def cmd_assisted_login(port: int, req: GuidedRequest) -> int:
    """Guided login for SITE: B (remote view) first, A (window) as fallback.

    Exit 0 logged in (or already was), 1 an error (incl. a failed cleanup and
    a failed Access team-cookie sweep, ``access_team_sweep_failed``),
    2 refused (no terminal, not confirmed, busy) or still not logged in,
    130 cancelled with Ctrl-C.

    No `LoginDeadline` on purpose: a guided login waits for Albert (bounded by
    GUIDED_TOTAL_S/GUIDED_IDLE_S instead), and its `login`/`logged-in`
    children inherit the owner token, so they stay unarmed too (tp#843).
    """
    tty = _open_tty()
    if tty is None:
        print(GUIDED_NO_TTY, file=sys.stderr)
        return 2
    rc = 1
    try:
        with tty:
            rc = _assisted_login_tty(tty, port, req)
    finally:
        # tp#1466: Albert's own login may have passed Cloudflare Access in the
        # shared browser; its team session goes — on every exit, an exception
        # included (after the transaction ended, so the sweep's registration
        # is not refused as busy).
        sweep = _access_team_sweep(port, f"assisted-login {req.site.strip().lower()}")
    return _access_team_verdict(rc, sweep)


def _guided_instance_gate(key: str, port: int) -> int | None:
    """WS5 gate of a guided login of a non-static site: it must be a broker
    item listed under its own id (an alias is refused: name the site id) in
    THIS browser instance. Exit 2 when it cannot be confirmed — never a
    guided login that skipped the gate."""
    try:
        entry = _broker_site(key)
        alias_of = None if entry is not None else _broker_alias_target(key)
    except BrokerUnavailable as exc:
        return _broker_fail(
            2,
            f"{key}: cannot confirm its browser instance — the login broker does "
            f"not answer ({exc}); nothing started.",
        )
    if alias_of is not None:
        return _broker_fail(
            2,
            f"{key} is an alias — start the guided login with the site id: "
            f"browser.py assisted-login {alias_of}",
        )
    if entry is None:
        return _broker_fail(
            2,
            f"{key}: not a built-in site and not listed by the login broker — "
            "nothing started.",
        )
    if _is_fill_only(entry):
        return _broker_fail(
            2,
            f"{key}: a fill-only login broker item — nothing to log in here; "
            f"fill it into Albert's Safari: {_fill_only_hint(key, entry)}",
        )
    return _instance_gate(key, entry, port, "assisted-login")


def _assisted_precheck(tty: Any, port: int, req: GuidedRequest) -> int | None:
    """Before the transaction: a start URL, a running browser, already logged
    in, the typed confirmation. An exit code, or None to go ahead. A broker
    item of another browser instance is refused first (WS5: the login would
    land in a browser where its sibling account lives)."""
    key = req.site.strip().lower()
    if not _is_static_site(key):
        wrong = _guided_instance_gate(key, port)
        if wrong is not None:
            return wrong
    start = _guided_start_url(req.site, req.url)
    if start is None and _static_site_name(req.site) not in GUIDED_BUILTIN_WINDOW:
        print(
            f"❌ no login URL known for {req.site!r}; pass -u/--url URL",
            file=sys.stderr,
        )
        return 2
    if not _is_up(port) and (up_rc := cmd_up(port)) != 0:
        return UNRESPONSIVE_RC if up_rc == UNRESPONSIVE_RC else 1
    if _guided_probe(port, req.site):
        print(
            f"✅ {req.site}: the shared Chromium is already logged in — nothing to do"
        )
        return 0
    # The human gate is the controlling terminal itself (agents have none);
    # the prompt only confirms intent: Enter (or the site name) starts,
    # anything else cancels.
    answer = _tty_ask(
        tty,
        f"Guided login for {req.site}: press Enter to start "
        "(type anything else to cancel): ",
    )
    if answer.strip() and answer.strip().lower() != req.site.strip().lower():
        print("❌ not confirmed — nothing started", file=sys.stderr)
        return 2
    return None


def _assisted_login_tty(tty: Any, port: int, req: GuidedRequest) -> int:
    """`assisted-login` once the terminal is open (see `cmd_assisted_login`)."""
    rc = _assisted_precheck(tty, port, req)
    if rc is not None:
        return rc
    start = _guided_start_url(req.site, req.url)
    deadline = time.monotonic() + GUIDED_TOTAL_S
    began = time.time()
    try:
        with _maintenance(
            req.site, "A" if req.window else "B", port=port, force=req.force
        ) as tx:
            if req.window:
                outcome, why = _guided_a(tx, req.site, start, deadline)
            else:
                outcome, why = _guided_b(tx, req.site, str(start or ""), deadline)
                if outcome == "fallback":
                    outcome, why = _offer_window(tty, tx, start, deadline, why)
    except (MaintenanceRefused, HeadedLeaseError) as exc:
        print(f"❌ guided login refused: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("❌ guided login cancelled — cleaned up", file=sys.stderr)
        return 130
    rc = _guided_report(req.site, outcome, why)
    if rc == 0:
        _record_guided_event(_static_site_name(req.site) or req.site, began)
    return rc


def _record_guided_event(site: str, began: float) -> None:
    """WS1b: a guided login that ended logged in is a real login Albert did —
    recorded once, at the transaction layer: skipped when an inner flow (a
    site's own window flow, in this or a child process) already logged an
    event for `site` since the transaction `began`."""
    key = site.strip().lower()
    if any(float(e.get("ts", 0)) >= began for e in _load_login_events(key)):
        return
    _record_login_event(key, "guided")


def _offer_window(
    tty: Any, tx: Maintenance, start: str | None, deadline: float, why: str
) -> tuple[str, str]:
    """B could not finish: close its tabs, ask for the window (A) on the terminal."""
    print(f"⚠ the login view cannot finish this login: {why}")
    _close_owned_targets(tx.port, list(tx.owned), budget_s=MAINT_CLOSE_BUDGET_S)
    for tid in list(tx.owned):
        tx.drop_owned(tid)
    answer = _tty_ask(tty, "switch to a visible window for this login? [y/N] ")
    if answer.lower() in ("y", "yes"):
        return _guided_a(tx, tx.site, start, deadline)
    return "declined", why


def _guided_report(site: str, outcome: str, why: str) -> int:
    """The final ✅/❌ line and the exit code."""
    if outcome == "ok":
        print(f"✅ {site}: logged in — agents can use this session")
        return 0
    if outcome == "fail":
        print(f"❌ {site}: {why}", file=sys.stderr)
        return 1
    print(f"❌ {site}: still not logged in ({why or outcome})", file=sys.stderr)
    return 2


def _broker_site_obj(site: str) -> "Site":
    """A dynamic registry entry for a broker-only site."""
    return Site(
        name=site,
        aliases=(),
        blurb="login broker (Bitwarden agent-logins)",
        login=functools.partial(_broker_login, site=site),
        logged_in=functools.partial(_broker_logged_in, site=site),
    )


# ---------------------------------------------------------------------------
# Site registry — generic multi-site login (facade over per-site functions)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Site:
    """One loginnable site. CSCS reuses the existing cmd_cscs_* functions verbatim
    (facade — zero behaviour change); claude.ai uses the assisted functions above.
    `login`/`logged_in` take the CDP port; `store_creds`/`forget_creds` take none
    (None when the site has no stored-credential flow, e.g. claude.ai)."""

    name: str
    aliases: tuple[str, ...]
    blurb: str
    login: Callable[[int], int]
    logged_in: Callable[[int], int]
    store_creds: Callable[[], int] | None = None
    forget_creds: Callable[[], int] | None = None


def _sites() -> list[Site]:
    """The registry. Defined as a function so it can reference module functions
    declared above without forward-reference juggling."""
    return [
        Site(
            name="cscs",
            aliases=("portal", "cscs.ch"),
            blurb="CSCS portal (Keycloak user/password/TOTP; caches a DRF token)",
            login=cmd_cscs_login,
            logged_in=cmd_token,  # exit 0 logged-in / 2 not — and refreshes token
            store_creds=cmd_cscs_store_creds,
            forget_creds=cmd_cscs_forget_creds,
        ),
        Site(
            name="anthropic",
            aliases=("claude", "claude.ai", "claude-ai"),
            blurb=(
                "claude.ai Team admin (assisted email-code login; no token; "
                "logged-in = billing page, private instance: session)"
            ),
            login=cmd_anthropic_login,
            logged_in=cmd_anthropic_logged_in,
        ),
        Site(
            name="openai",
            aliases=("chatgpt", "chatgpt.com", "oai"),
            blurb="chatgpt.com Business admin (assisted Google-SSO login; no token)",
            login=cmd_openai_login,
            logged_in=cmd_openai_logged_in,
        ),
        Site(
            name="console",
            aliases=("platform.claude.com", "claude-console", "anthropic-console"),
            blurb="Claude Console billing (your own e-mail-code / Google-SSO login; "
            "read-only)",
            login=cmd_console_login,
            logged_in=cmd_console_logged_in,
        ),
        Site(
            name="slack",
            aliases=("slack.com", "app.slack.com"),
            blurb="app.slack.com (assisted login; `slack-session` prints xoxc+d creds)",
            login=cmd_slack_login,
            logged_in=cmd_slack_logged_in,
        ),
        Site(
            name="notion",
            aliases=("notion.so", "app.notion.com", "notion.com"),
            blurb="app.notion.com (assisted e-mail-code / SSO login; no token)",
            login=cmd_notion_login,
            logged_in=cmd_notion_logged_in,
        ),
        Site(
            name="m365",
            aliases=(
                "teams",
                "microsoft",
                "epfl-m365",
                "sharepoint",
                "teams.cloud.microsoft",
                "office365",
            ),
            blurb="EPFL Microsoft 365 / Teams (Entra ID SSO; assisted login, "
            "Safari import; no token)",
            login=cmd_m365_login,
            logged_in=cmd_m365_logged_in,
        ),
        Site(
            name="biopolwifi",
            aliases=("biopol", "cloudpath", "edificom"),
            blurb="Cloudpath MDU WiFi portal (env email+password via env-profile-run; "
            "SDSC Biopole units)",
            login=cmd_biopolwifi_login,
            logged_in=cmd_biopolwifi_logged_in,
            store_creds=cmd_biopolwifi_creds_retired,
            forget_creds=cmd_biopolwifi_creds_retired,
        ),
        Site(
            name="switch",
            aliases=("switch-cloud", "cloud.switch.ch", "scp"),
            blurb="Switch Cloud Portal (edu-ID SSO click, assisted fallback; no token)",
            login=cmd_switch_login,
            logged_in=cmd_switch_logged_in,
        ),
        Site(
            name="switch-engines",
            aliases=("engines", "engines.admin.switch.ch", "switchengines"),
            blurb="SWITCHengines AdminUI (edu-ID SSO click, assisted fallback; "
            "no token)",
            login=cmd_switch_engines_login,
            logged_in=cmd_switch_engines_logged_in,
        ),
    ]


def _cscs_broker_skip_reason(entry: Mapping[str, Any] | None) -> str | None:
    """Why ``login cscs`` cannot take the broker path (None: it can)."""
    if entry is None:
        return "cscs is not in the broker's agent-logins list"
    if entry.get("refused"):
        return f"agent-logins item refused: {entry.get('reason') or '?'}"
    return None


def _cscs_keychain_fallback(site: Site, why: str) -> Site:
    """The legacy keychain `site`, saying first WHY the broker was skipped (tp#1307).

    The fallback's own error ("No CSCS credentials in the macOS keychain")
    used to be the only line, hiding the broker failure that caused it. The
    reason is said on stderr before the fallback runs and once more, broker
    first, when the fallback fails too. Exit codes are the fallback's own.
    """
    print(
        f"⚠ login cscs: broker path unavailable ({why}) — falling back to the "
        "legacy keychain login",
        file=sys.stderr,
    )
    login = site.login

    @functools.wraps(login)
    def _login(port: int) -> int:
        rc = login(port)
        if rc:
            print(
                f"❌ login cscs: broker path failed ({why}); the keychain "
                "fallback failed too (its error above)",
                file=sys.stderr,
            )
        return rc

    return dataclasses.replace(site, login=_login)


def _resolve_site(name: str, *, for_login: bool = False) -> Site:
    """Find a Site: static registry first, then the login broker's `sites` list.

    Static names win. For ``login cscs`` (`for_login`) a broker that lists cscs
    takes over the login itself (the keychain flow stays reachable only as the
    human-only ``login-cscs-assisted``). An unknown name that the broker lists
    (not refused) becomes a dynamic broker Site; anything else exits 2.
    """
    _deadline_step("resolve")
    key = name.strip().lower()
    test = _test_sites().get(key)
    if test is not None:
        return _test_site_obj(key, test)
    for site in _sites():
        if key == site.name or key in site.aliases:
            if site.name == "cscs" and for_login:
                try:
                    entry = _broker_site("cscs")
                    why = _cscs_broker_skip_reason(entry)
                except BrokerUnavailable as exc:
                    entry, why = None, f"{type(exc).__name__}: {exc}"
                if why is None:
                    return dataclasses.replace(
                        site,
                        blurb="CSCS portal via the login broker",
                        login=functools.partial(_broker_login, site="cscs"),
                    )
                return _cscs_keychain_fallback(site, why)
            return site
    reason = ""
    try:
        entry = _broker_site(key)
    except BrokerUnavailable as exc:
        entry, reason = None, f" ({exc})"
    if _is_fill_only(entry):
        _fill_only_exit(key, entry or {})
    if entry is not None and not entry.get("refused"):
        return _broker_site_obj(key)
    target = None if entry is not None or reason else _broker_alias_target(key)
    if target is not None:  # WS5: a group's default member (after ids, never before)
        _alias_fill_only_gate(key, target)
        _note_alias(key, target)
        return _broker_site_obj(target)
    if entry is not None:
        reason = f" (agent-logins item refused: {entry.get('reason') or '?'})"
    avail = "\n".join(f"  {s.name:<10} {s.blurb}" for s in _sites())
    print(
        f"❌ Unknown site: {name!r} — not whitelisted in Bitwarden agent-logins or "
        f"broker down{reason}.\nBuilt-in sites:\n{avail}",
        file=sys.stderr,
    )
    sys.exit(2)


def cmd_login(  # pylint: disable=too-many-arguments
    port: int,
    site_name: str,
    expect: str | None = None,
    *,
    result_file: str | None = None,
    scheduled: bool = False,
    candidate: str | None = None,
    refresh_only: bool = False,
    diag: bool = False,
    mail_code: bool = False,
) -> int:
    """Ensure SITE is logged in (automated or assisted, per the site).

    Bounded by a `LoginDeadline` (LOGIN_TIMEOUT_S → exit 124/125), armed before
    anything else — `_resolve_site` already talks to the broker — unless this
    process owns the live guided-login record (a guided login waits for a
    human; its children carry $CLAUDE_BROWSER_MAINTENANCE). `expect` (`-e`):
    anthropic only, see `_anthropic_login_expect`. `result_file` (`-R`): the
    phase record; `scheduled` (`-s`): the daily check's gates; `candidate`
    (`-x`): a one-shot candidate sentinel for a broker item without one;
    `refresh_only` (`-F`): renew a logged-in site's token, never log in;
    `diag` (`-G`): value-free cookie diagnostics of a broker login.
    `mail_code` (`-M`): notion's headless e-mail-code login (tp#1633).
    """
    key = site_name.strip().lower()
    _result_begin("login", key, result_file)
    _LOGIN_OPTS.update(
        scheduled=scheduled,
        candidate=candidate,
        refresh_only=refresh_only,
        diag=diag,
        mail_code=mail_code,
    )
    rc = 1
    sweep: AccessSweep | None = None
    try:
        with _login_deadline(port, "login", key, LOGIN_TIMEOUT_S, end_event="login"):
            try:
                if mail_code and (
                    expect is not None or scheduled or candidate or refresh_only
                ):
                    rc = _fail("-M/--mail-code goes alone (no -e/-s/-x/-F)")
                elif expect is not None:
                    rc = _cmd_login_expect(port, site_name, expect)
                elif candidate and (scheduled or key in _safari.SAFARI_SITES):
                    rc = _fail(
                        "-x/--try-sentinel is a manual broker login (not with -s)"
                    )
                elif refresh_only and (candidate or key in _safari.SAFARI_SITES):
                    rc = _fail("-F/--refresh-only is for broker sites, never with -x")
                else:
                    rc = _cmd_login(port, site_name)
            finally:
                # tp#1466 backstop: whatever the flow did in the shared browser
                # — logged in, failed, exited or raised — no Cloudflare Access
                # team session stays behind. (A deadline hard exit sweeps in
                # `LoginDeadline._fire`; this one is still bounded by it.)
                # The sweep never rewrites the record (a browser stop, tp#3206).
                _RESULT["_sweep"] = True
                sweep = _access_team_sweep(port, f"login {key}")
            rc = _access_team_verdict(rc, sweep)
        return rc
    except SystemExit as exc:
        if exc.code in (0, None):
            # A flow that exits "success" still owes the sweep's verdict: a
            # failed sweep must not leave as exit 0 (tp#1466).
            rc = _access_team_verdict(0, sweep) if sweep is not None else 0
            if rc != 0:
                raise SystemExit(rc) from exc
            raise
        rc = exc.code if isinstance(exc.code, int) else 1
        raise
    finally:
        _result_write(rc)


def _cmd_login_expect(port: int, site_name: str, expect: str) -> int:
    """`login SITE -e EMAIL`: only claude.ai knows which account it holds."""
    site = _resolve_site(site_name)
    if site.name != "anthropic":
        print(
            f"❌ -e/--expect-account is for anthropic only, not {site.name!r}",
            file=sys.stderr,
        )
        return 2
    _journal_note(site=site.name, flow="expect-account")
    return cmd_anthropic_login(port, expect=expect)


def _cmd_login(port: int, site_name: str) -> int:  # pylint: disable=too-many-return-statements
    """`cmd_login`'s body, under its deadline."""
    key = site_name.strip().lower()
    if _LOGIN_OPTS.get("mail_code"):  # notion only, else exit 2 (a usage stop)
        if key in _safari.SAFARI_SITES:
            _fail(f"-M/--mail-code is for notion only, not {key!r}")
            return 2
        site = _resolve_site(site_name, for_login=True)
        if site.name != "notion":
            _fail(f"-M/--mail-code is for notion only, not {site.name!r}")
            return 2
        _journal_note(site=site.name, flow="mail-code")
        return _notion_mail_code_login(port)
    if key in _safari.SAFARI_SITES:
        _journal_note(flow="safari")
        return _safari_login(port, key)
    site = _resolve_site(site_name, for_login=True)
    is_broker = (
        isinstance(site.login, functools.partial) and site.login.func is _broker_login
    )
    if _LOGIN_OPTS.get("candidate") and not is_broker:
        return _fail(
            f"-x/--try-sentinel is for plain broker sites (and cscs), not {site.name!r}"
        )
    if _LOGIN_OPTS.get("refresh_only") and not is_broker:
        return _fail(f"-F/--refresh-only is for broker sites, not {site.name!r}")
    _journal_note(site=site.name, flow="broker" if is_broker else "builtin")
    if is_broker:  # nothing sent to the broker yet (tp#3206 B2)
        _result_set(request_sent=False)
    return site.login(port)


def cmd_logged_in(
    port: int,
    site_name: str,
    *,
    result_file: str | None = None,
    sentinel: str | None = None,
) -> int:
    """Exit 0 if SITE is logged in, 2 if not (124/125: its deadline fired).

    Bounded like `cmd_login`, by LOGGED_IN_TIMEOUT_S — e.g. `logged-in cscs`
    scans the portal tab with an unbounded ``evaluate``. `result_file` (`-R`):
    the phase record; `sentinel` (`-x`): the two-sided candidate check.
    """
    key = site_name.strip().lower()
    _result_begin("logged-in", key, result_file)
    rc = 1
    try:
        with _login_deadline(port, "logged-in", key, LOGGED_IN_TIMEOUT_S):
            if sentinel:
                rc = cmd_try_sentinel(port, key, sentinel)
            elif key in _safari.SAFARI_SITES:
                rc = _safari_logged_in(port, key)
            else:
                rc = _resolve_site(site_name).logged_in(port)
        return rc
    except SystemExit as exc:
        rc = exc.code if isinstance(exc.code, int) else 1
        raise
    finally:
        _result_write(rc)


def cmd_store_creds(site_name: str) -> int:
    """Store SITE credentials in the macOS keychain (credential-based sites only)."""
    site = _resolve_site(site_name)
    if site.store_creds is None:
        return _fail(
            f"'{site.name}' uses assisted login — there are no credentials to store."
        )
    return site.store_creds()


def cmd_forget_creds(site_name: str) -> int:
    """Delete SITE credentials from the macOS keychain."""
    site = _resolve_site(site_name)
    if site.forget_creds is None:
        return _fail(f"'{site.name}' has no stored credentials to forget.")
    return site.forget_creds()


def _fail(msg: str) -> int:
    print(f"❌ {msg}", file=sys.stderr)
    return 1


# Subcommands that follow a broker item into its browser instance (WS5).
_INSTANCE_ROUTED_CMDS = frozenset({"login", "logged-in"})
# Set on the re-executed process: it never routes again.
INSTANCE_ROUTED_ENV = "CLAUDE_BROWSER_INSTANCE_ROUTED"


# The routing lookup runs before the command's deadline: short.
INSTANCE_ROUTE_TIMEOUT_S = 10.0


# ---------------------------------------------------------------------------
# Tab ownership, keep pins and the idle reaper (tp#1109, PLAN_tab-reaper.md)
# ---------------------------------------------------------------------------
# `<cache>/tabs.json` (per instance, 0600) records who opened which tab
# (`open`), when a tab was last used through browser.py (`open`, `eval`), the
# keep pins, and what `tabs`/`reap-idle` observed (first seen, a hash of the
# fragment-less URL — never the URL itself — and when it last changed). Every
# update is read-merge-write under the flock on `<cache>/tabs.lock`, always
# the INNERMOST lock (gate → lease → tabs.lock). `reap-idle` closes an
# unpinned http(s) page idle longer than the threshold, holding the interaction
# lease; never the last page of the browser, never an owned-ledger tab. Two
# modes (tp#3013): EXCLUSIVE (registry gate taken exclusively, no unknown CDP
# client) needs a fresh `attached: false` right before each close; SHARED
# (registered or unknown clients attached — a Playwright MCP attaches to every
# tab, so `attached` cannot veto) uses the longer shared threshold, counts
# full-URL and title changes as activity and spares a tab whose live `open`
# caller is still running for up to TAB_LIVE_OPENER_MAX_H.
TABSTATE_NAME = "tabs.json"
TABSTATE_LOCK_NAME = "tabs.lock"
TABSTATE_VERSION = 1
TABSTATE_LOCK_WAIT_S = 5.0
# Idle threshold of `reap-idle` (hours): env override, default and floor.
TAB_IDLE_ENV = "CLAUDE_BROWSER_TAB_IDLE_H"
TAB_IDLE_DEFAULT_H = 2.0
TAB_IDLE_FLOOR_H = 0.25
# Shared-mode threshold (hours): env override and default; never below the
# exclusive threshold (tp#3013).
TAB_IDLE_SHARED_ENV = "CLAUDE_BROWSER_TAB_IDLE_SHARED_H"
TAB_IDLE_SHARED_DEFAULT_H = 6.0
# Shared mode: a tab whose `open` caller is still alive is kept up to this idle.
TAB_LIVE_OPENER_MAX_H = 24.0
REAP_IDLE_MAX_DEFAULT = 20
# The reaper holds the registry gate for its whole pass (exclusively in
# exclusive mode, shared in shared mode after REAP_IDLE_GATE_WAIT_S for the
# exclusive try), and every client that registers while it holds the gate
# exclusively waits for it (REGISTRY_SH_WAIT_S, 15 s) — so
# gate wait + lease wait + pass stay well below that; tabs it did not reach in
# time are closed on the next run.
REAP_IDLE_DEADLINE_S = 8.0
REAP_IDLE_GATE_WAIT_S = 2.0
REAP_IDLE_LEASE_WAIT_S = 3.0
# `tabs`: the shared budget of its `performance.timeOrigin` probe round.
TABS_PROBE_BUDGET_S = 4.0
# A child of `tabs` / `reap-idle -A` (one per instance) gets this long.
TABS_CHILD_TIMEOUT_S = 150.0
# Env vars naming the agent session that runs this process, in order.
OPENER_SESSION_ENVS = (
    "CLAUDE_CODE_SESSION_ID",
    "CLAUDE_SESSION_ID",
    "CODEX_SESSION_ID",
)


class TabStateError(Exception):
    """`tabs.json` is unreadable, malformed, of an unknown version, or locked."""


def _tabstate_path() -> Path:
    return CACHE_DIR / TABSTATE_NAME


def _tabstate_empty() -> dict:
    return {"v": TABSTATE_VERSION, "targets": {}, "keep_origins": []}


def _tabstate_read() -> dict:
    """The state; a missing file is empty, anything else unusable raises."""
    path = _tabstate_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _tabstate_empty()
    except OSError as exc:
        raise TabStateError(f"{path} unreadable: {exc.strerror or exc}") from None
    try:
        data = json.loads(raw)
    except ValueError:
        raise TabStateError(f"{path} is not valid JSON") from None
    if not isinstance(data, dict) or data.get("v") != TABSTATE_VERSION:
        raise TabStateError(f"{path} has an unknown format/version")
    targets, origins = data.get("targets"), data.get("keep_origins")
    if not isinstance(targets, dict) or not isinstance(origins, list):
        raise TabStateError(f"{path} is malformed")
    if not all(isinstance(k, str) and isinstance(v, dict) for k, v in targets.items()):
        raise TabStateError(f"{path} is malformed (targets)")
    if not all(isinstance(o, str) for o in origins):
        raise TabStateError(f"{path} is malformed (keep_origins)")
    return data


@contextlib.contextmanager
def _tabstate_locked(wait_s: float = TABSTATE_LOCK_WAIT_S) -> Iterator[None]:
    """Hold the state's flock (the innermost lock of every path) for the block."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(CACHE_DIR / TABSTATE_LOCK_NAME), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if not _flock_wait(fd, fcntl.LOCK_EX, wait_s):
            raise TabStateError(f"{TABSTATE_LOCK_NAME} busy for {wait_s:g}s")
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _tabstate_update(fn: Callable[[dict], object]) -> dict:
    """Read-merge-write: `fn` edits the fresh state in place; the new state."""
    with _tabstate_locked():
        state = _tabstate_read()
        fn(state)
        _json_write_atomic(_tabstate_path(), state)
        return state


def _tabstate_try(fn: Callable[[dict], object], what: str) -> bool:
    """Best-effort `_tabstate_update` (activity, observations): warns, never raises."""
    try:
        _tabstate_update(fn)
        return True
    except (TabStateError, OSError) as exc:
        print(f"⚠ tab state not updated ({what}): {exc}", file=sys.stderr)
        return False


def _url_hash(url: object) -> str:
    """Full sha256 hex of the URL without its fragment (the URL is never stored)."""
    text = url if isinstance(url, str) else ""
    return hashlib.sha256(text.split("#", 1)[0].encode("utf-8", "replace")).hexdigest()


def _text_hash(value: object) -> str:
    """Full sha256 hex of a string as is (the full URL, a title; never stored)."""
    text = value if isinstance(value, str) else ""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _printable_id(value: str, limit: int = 64) -> str | None:
    value = value.strip()[:limit]
    return value if value and value.isprintable() else None


def _opener_identity() -> dict[str, object]:
    """Who runs this process: agent session id, cwd, agent pid, tool name."""
    session = None
    for key in OPENER_SESSION_ENVS:
        session = _printable_id(os.environ.get(key, ""))
        if session:
            break
    try:
        cwd: str | None = os.getcwd()
    except OSError:
        cwd = None
    raw_pid = os.environ.get("CLAUDE_PID", "")
    pid = int(raw_pid) if raw_pid.isdigit() else os.getppid()
    agent = os.environ.get("AI_AGENT", "").split("_", 1)[0]
    return {
        "session": session,
        "cwd": cwd,
        "pid": pid,
        "tool": _printable_id(agent, 40) or "?",
    }


def _tabstate_record_open(tid: str, url: object, keep: bool = False) -> None:
    """`open` created `tid`: record opener, creation and (optionally) the pin.

    Raises on failure — the caller decides whether that is fatal (a pin is)."""
    now = time.time()

    def edit(state: dict) -> None:
        entry = state["targets"].setdefault(tid, {})
        entry.update(
            created=now,
            via="open",
            opener=_opener_identity(),
            last_used=now,
            first_seen=entry.get("first_seen", now),
            url_h=_url_hash(url),
            last_change=now,
        )
        if keep:
            entry["keep"] = True

    _tabstate_update(edit)


def _tabstate_touch(tid: str) -> None:
    """`tid` was just used through browser.py (best effort)."""
    now = time.time()

    def edit(state: dict) -> None:
        entry = state["targets"].setdefault(tid, {})
        entry["last_used"] = now
        entry.setdefault("first_seen", now)

    _tabstate_try(edit, "last use")


def _tabstate_observe(state: dict, pages: Sequence[dict], snap_t0: float) -> None:
    """Fold one snapshot of page targets into `state` (in place).

    New targets get ``first_seen``; a changed fragment-less URL hash
    (``url_h``), full-URL hash (``full_h``, fragment included) or title hash
    (``title_h``) sets ``last_change`` (a hash seen for the first time only
    records it). ``opener`` / ``created`` / ``via`` are never rewritten. An
    entry is pruned only when it is absent from this
    snapshot AND was born (created / first seen) before the snapshot started —
    a tab `open` recorded meanwhile is kept."""
    now = time.time()
    targets: dict = state["targets"]
    seen: set[str] = set()
    for info in pages:
        tid = info.get("targetId")
        if not isinstance(tid, str) or not tid:
            continue
        seen.add(tid)
        entry = targets.setdefault(tid, {})
        entry.setdefault("first_seen", now)
        for key, digest in (
            ("url_h", _url_hash(info.get("url"))),
            ("full_h", _text_hash(info.get("url"))),
            ("title_h", _text_hash(info.get("title"))),
        ):
            if entry.get(key) != digest:
                if key in entry:
                    entry["last_change"] = now
                entry[key] = digest
    for tid in list(targets):
        if tid in seen:
            continue
        entry = targets[tid]
        born = entry.get("created", entry.get("first_seen", 0.0))
        if not isinstance(born, (int, float)) or born < snap_t0:
            del targets[tid]


def _tab_idle_s(entry: dict, now: float) -> float | None:
    """Seconds since the last local sign of use, or None without any record."""
    refs = [
        v
        for k in ("created", "last_used", "last_change", "first_seen")
        if isinstance(v := entry.get(k), (int, float)) and not isinstance(v, bool)
    ]
    return max(0.0, now - max(refs)) if refs else None


def _canonical_origin(raw: str) -> str | None:
    """``scheme://host[:port]`` of an http(s) origin; None for anything else."""
    try:
        parts = urllib.parse.urlsplit(raw.strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host or not host.isprintable():
        return None
    if parts.username or parts.password or parts.query or parts.fragment:
        return None
    if parts.path not in ("", "/"):
        return None
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def _is_http_url(url: object) -> bool:
    return isinstance(url, str) and url.split(":", 1)[0] in ("http", "https")


def _tab_pinned(state: dict, tid: str, url: object) -> str | None:
    """``"keep"`` / ``"keep-origin"`` when the tab is pinned, else None."""
    entry = state["targets"].get(tid) or {}
    if entry.get("keep") is True:
        return "keep"
    origin = _canonical_origin(_tab_hint(str(url))) if _is_http_url(url) else None
    if origin is not None and origin in state["keep_origins"]:
        return "keep-origin"
    return None


def _target_infos(port: int, budget_s: float = 3.0) -> list[dict] | None:
    """``Target.getTargets`` infos (with ``attached``) — raw CDP only; None
    when that cannot be read (no `/json/list` fallback: it lacks ``attached``)."""
    ws_url = _browser_ws_url(port, timeout=min(2.0, budget_s))
    if ws_url is None:
        return None
    res = _cdp_ws_call(ws_url, "Target.getTargets", {}, budget_s)
    infos = (res.result or {}).get("targetInfos") if res.status == "ok" else None
    if res.error or not isinstance(infos, list):
        return None
    return [i for i in infos if isinstance(i, dict)]


def _owned_ledger_tids(infos: Sequence[dict]) -> set[str] | None:
    """Every tab an owned-tab ledger names (any owner state), marker entries
    resolved through `infos`, plus their page descendants; None when a
    ledger cannot be read (then nothing may be reaped)."""
    directory = _owned_dir()
    if not directory.is_dir():
        return set()
    by_url = {i.get("url"): i.get("targetId") for i in infos}
    tids: set[str] = set()
    for stem in _ledger_stems(directory):
        path = directory / f"{stem}.json"
        if not path.exists():
            continue
        rec = _read_json_dict(path)
        if rec is None:
            return None
        for entry in rec.get("entries") or []:
            if not isinstance(entry, dict):
                return None
            tid, marker = entry.get("tid"), entry.get("marker")
            if isinstance(tid, str) and tid:
                tids.add(tid)
            elif isinstance(marker, str) and marker:
                found = by_url.get(_owned_marker_url(marker))
                if isinstance(found, str):
                    tids.add(found)
    tids.update(t for t, _p, _d in _page_descendants(infos, sorted(tids)))
    return tids


def _fmt_dur(seconds: object) -> str:
    """``45s`` / ``12m`` / ``3.4h`` / ``2d3h``; ``-`` for no value."""
    if not isinstance(seconds, (int, float)) or isinstance(seconds, bool):
        return "-"
    s = max(0.0, float(seconds))
    if s < 60:
        return f"{s:.0f}s"
    if s < 3600:
        return f"{s / 60:.0f}m"
    if s < 86400:
        return f"{s / 3600:.1f}h"
    return f"{int(s // 86400)}d{int(s % 86400 // 3600)}h"


def _tab_time_origins(port: int, tids: Sequence[str]) -> dict[str, float]:
    """``performance.timeOrigin`` (epoch s) per answering tab — diagnostic only.

    Read-only ``Runtime.evaluate`` on each target's own websocket, threads
    under one shared budget (like `_probe_targets`); a tab that does not
    answer is simply missing from the result."""
    listing = _cdp_get(port, "/json/list", timeout=2.0)
    if not isinstance(listing, list):
        return {}
    ws_by_id = {
        t.get("id"): t.get("webSocketDebuggerUrl")
        for t in listing
        if isinstance(t, dict) and isinstance(t.get("webSocketDebuggerUrl"), str)
    }
    slots: dict[str, list[CdpResult]] = {}
    threads: list[threading.Thread] = []
    for tid in list(tids)[:PROBE_MAX_TARGETS]:
        ws_url = ws_by_id.get(tid)
        if not ws_url:
            continue
        slot: list[CdpResult] = []
        slots[tid] = slot
        th = threading.Thread(
            target=lambda w=ws_url, s=slot: s.append(
                _cdp_ws_call(
                    w,
                    "Runtime.evaluate",
                    {"expression": "performance.timeOrigin", "returnByValue": True},
                    TABS_PROBE_BUDGET_S,
                )
            ),
            daemon=True,
        )
        th.start()
        threads.append(th)
    deadline = time.monotonic() + TABS_PROBE_BUDGET_S + 0.5
    for th in threads:
        th.join(timeout=max(0.0, deadline - time.monotonic()))
    out: dict[str, float] = {}
    for tid, slot in slots.items():
        res = slot[0] if slot else None
        value = ((res.result or {}).get("result") or {}).get("value") if res else None
        if res and res.status == "ok" and isinstance(value, (int, float)):
            out[tid] = float(value) / 1000.0
    return out


def _tabs_collect(port: int, *, probe: bool, full_urls: bool) -> dict:
    """`tabs -1 -j`'s document for THIS instance (also what the fan-out reads)."""
    doc: dict[str, object] = {"instance": INSTANCE or "default", "port": port}
    if not _is_up(port):
        doc["up"] = False
        return doc
    doc["up"] = True
    snap_t0 = time.time()
    infos = _target_infos(port)
    if infos is None:
        doc["error"] = "could not read the target list (Target.getTargets)"
        return doc
    pages = [i for i in infos if i.get("type") == "page"]
    loaded = (
        _tab_time_origins(port, [str(p.get("targetId")) for p in pages])
        if probe
        else {}
    )
    warnings: list[str] = []
    try:
        state = _tabstate_update(lambda s: _tabstate_observe(s, pages, snap_t0))
    except (TabStateError, OSError) as exc:
        warnings.append(f"tab state: {exc}")
        try:
            state = _tabstate_read()
        except TabStateError:
            state = _tabstate_empty()
    owned = _owned_ledger_tids(infos)
    if owned is None:
        warnings.append("an owned-tab ledger is unreadable")
        owned = set()
    now = time.time()
    rows = []
    for info in pages:
        tid = str(info.get("targetId") or "")
        url = info.get("url")
        entry = state["targets"].get(tid) or {}
        opener = entry.get("opener") if isinstance(entry.get("opener"), dict) else None
        rows.append(
            {
                "id": tid,
                "url": (url if isinstance(url, str) else "")
                if full_urls
                else _tab_hint(str(url or "")),
                "title": _tab_title(info.get("title"), url),
                "opener": opener,
                "via": entry.get("via"),
                "created": entry.get("created"),
                "first_seen": entry.get("first_seen"),
                "loaded": loaded.get(tid),
                "idle_s": _tab_idle_s(entry, now),
                "keep": _tab_pinned(state, tid, url),
                "attached": bool(info.get("attached")),
                "owned": tid in owned,
            }
        )
    clients = [
        {
            "tool": rec.get("tool"),
            "pid": rec.get("pid"),
            "purpose": _journal_redact(rec.get("purpose") or "", 80),
            "session": rec.get("session"),
        }
        for rec in _registry_live_clients()
        if rec.get("pid") != os.getpid()  # not this listing's own registration
    ]
    doc.update(
        now=now,
        tabs=rows,
        clients=clients,
        keep_origins=list(state["keep_origins"]),
        warnings=warnings,
    )
    return doc


def _tab_opener_cell(opener: object) -> str:
    if not isinstance(opener, dict) or not opener.get("session"):
        if isinstance(opener, dict) and opener.get("cwd"):
            return f"pid {opener.get('pid')} {Path(str(opener['cwd'])).name}"
        return "unknown"
    cwd = opener.get("cwd")
    where = Path(str(cwd)).name or "/" if cwd else "?"
    return f"{str(opener['session'])[:8]} {where}"


def _tabs_render(docs: Sequence[dict]) -> None:
    """The human `tabs` table, one block per instance."""
    for doc in docs:
        name = f"{doc.get('instance')} (CDP {doc.get('port')})"
        if not doc.get("up"):
            print(f"{name}: down")
            continue
        if doc.get("error"):
            print(f"{name}: ❌ {doc['error']}")
            continue
        tabs = doc.get("tabs") or []
        now = float(doc.get("now") or time.time())
        print(f"{name}: {len(tabs)} tab(s)")
        for c in doc.get("clients") or []:
            sess = str(c.get("session") or "")[:8] or "?"
            print(
                f"   client: {c.get('tool')} pid {c.get('pid')} session {sess} — {c.get('purpose')}"
            )
        for origin in doc.get("keep_origins") or []:
            print(f"   keep origin: {origin}")
        for w in doc.get("warnings") or []:
            print(f"   ⚠ {w}")
        if tabs:
            print(
                f"   {'ID':<8}  {'OPENER':<22}  {'AGE':>6}  {'LOADED':>6}  "
                f"{'IDLE':>6}  FLAGS / TITLE → ORIGIN"
            )
        for t in tabs:
            if t.get("created"):
                age = _fmt_dur(now - float(t["created"]))
            elif t.get("first_seen"):
                age = "≥" + _fmt_dur(now - float(t["first_seen"]))
            else:
                age = "-"
            loaded = _fmt_dur(now - float(t["loaded"])) if t.get("loaded") else "-"
            flags = [
                f
                for f in (
                    t.get("keep"),
                    "attached" if t.get("attached") else None,
                    "owned" if t.get("owned") else None,
                )
                if f
            ]
            flag_s = f"[{','.join(flags)}] " if flags else ""
            print(
                f"   {str(t.get('id'))[:8]:<8}  {_tab_opener_cell(t.get('opener'))[:22]:<22}  "
                f"{age:>6}  {loaded:>6}  {_fmt_dur(t.get('idle_s')):>6}  "
                f"{flag_s}{t.get('title')}  →  {t.get('url')}"
            )


def _fanout_pinned(args: argparse.Namespace) -> bool:
    """True when this run names ONE browser (instance env, port, cache dir)."""
    return bool(
        INSTANCE
        or getattr(args, "cdp_port_given", False)
        or os.environ.get("CLAUDE_BROWSER_CDP_PORT")
        or os.environ.get("CLAUDE_BROWSER_CACHE_DIR")
    )


def _instance_children(
    argv: Sequence[str],
) -> list[tuple[str, int, int | None, str, str]]:
    """Run ``browser.py ARGV`` once per known instance whose CDP port answers.

    ``(instance, port, rc, stdout, stderr)`` per instance; ``rc`` None = the
    instance is down (never launched). Sequential, each bounded."""
    out: list[tuple[str, int, int | None, str, str]] = []
    script = os.path.realpath(__file__)
    for inst, iport in INSTANCE_PORTS.items():
        if not _is_up(iport):
            out.append((inst, iport, None, "", ""))
            continue
        env = {**os.environ, "CLAUDE_BROWSER_INSTANCE": inst}
        env.pop("CLAUDE_BROWSER_CDP_PORT", None)
        try:
            r = subprocess.run(
                [sys.executable, script, *argv],
                env=env,
                capture_output=True,
                text=True,
                timeout=TABS_CHILD_TIMEOUT_S,
                check=False,
            )
            out.append((inst, iport, r.returncode, r.stdout, r.stderr))
        except (OSError, subprocess.TimeoutExpired) as exc:
            out.append((inst, iport, 1, "", f"❌ {inst or 'default'}: {exc}\n"))
    return out


def _worst_rc(codes: Sequence[int]) -> int:
    """Aggregate exit codes: any failure → 1, else any BUSY → 75, else 0."""
    if any(c not in (0, BUSY_RC) for c in codes):
        return 1
    return BUSY_RC if BUSY_RC in codes else 0


def _tabs_this_instance(args: argparse.Namespace, port: int) -> int:
    """`tabs` for this instance alone (also the fan-out's child, `-1 -j`)."""
    try:
        release: Callable[[], object] | None = _registry_register(
            "browser.py", _purpose(), port
        )
    except SystemExit:
        if _is_up(port):
            raise  # a guided login (75) or a switch in progress
        release = None
    try:
        doc = _tabs_collect(port, probe=not args.no_probe, full_urls=args.full_urls)
    finally:
        if release is not None:
            release()
    if args.json:
        print(json.dumps(doc, indent=1, default=str))
    else:
        _tabs_render([doc])
    return 1 if doc.get("error") else 0


def cmd_tabs(args: argparse.Namespace, port: int) -> int:
    """`tabs`: every page tab with opener, age, load age, idle and flags."""
    if args.this_instance or _fanout_pinned(args):
        return _tabs_this_instance(args, port)
    argv = ["tabs", "-1", "-j"]
    argv += (["-f"] if args.full_urls else []) + (["-n"] if args.no_probe else [])
    docs: list[dict] = []
    codes: list[int] = []
    for inst, iport, rc, stdout, stderr in _instance_children(argv):
        name = inst or "default"
        if rc is None:
            docs.append({"instance": name, "port": iport, "up": False})
            continue
        codes.append(rc)
        try:
            docs.append(json.loads(stdout))
        except ValueError:
            line = (stderr.strip().splitlines() or [f"exit {rc}"])[-1][:200]
            docs.append({"instance": name, "port": iport, "up": True, "error": line})
    if args.json:
        print(json.dumps(docs, indent=1, default=str))
    else:
        _tabs_render(docs)
    return _worst_rc(codes)


def _keep_resolve(
    arg: str, pages: Sequence[dict], state: dict
) -> tuple[str | None, str]:
    """``(tid, "")`` for a full target id or a unique ≥ 8-char prefix of a
    listed tab (a full id also matches a pinned entry of a gone tab), else
    ``(None, why)``."""
    ids = [str(p.get("targetId") or "") for p in pages]
    if arg in ids or arg in state["targets"]:
        return arg, ""
    if len(arg) < 8:
        return None, f"{arg!r}: give a full target id or at least 8 characters of one"
    hits = [i for i in ids if i.startswith(arg)]
    if len(hits) == 1:
        return hits[0], ""
    if not hits:
        return None, f"{arg!r}: no tab with that target id"
    return None, f"{arg!r}: matches {len(hits)} tabs — give more characters"


def _keep_list(port: int) -> int:
    """`keep -l` (and bare `keep`): the pinned tabs and origins."""
    try:
        state = _tabstate_read()
    except TabStateError as exc:
        return _fail(str(exc))
    listing = {str(t.get("id")): t for t in _page_targets(port)} if _is_up(port) else {}
    pinned = [t for t, e in state["targets"].items() if e.get("keep") is True]
    for tid in pinned:
        t = listing.get(tid)
        print(f"keep: {_label_of(t) if t else _id8(tid) + '  (gone)'}")
    for origin in state["keep_origins"]:
        print(f"keep origin: {origin}")
    if not pinned and not state["keep_origins"]:
        print("No pinned tabs or origins.")
    return 0


def _keep_targets(
    tids: Sequence[str], origins: Sequence[str], pages: Sequence[dict], state: dict
) -> tuple[list[str], list[str]] | None:
    """The resolved ``(tids, canonical origins)``, or None after a ❌ line."""
    canon: list[str] = []
    for raw in origins:
        c = _canonical_origin(raw)
        if c is None:
            print(
                "❌ not an http(s) origin (scheme://host[:port] only): "
                f"{_tab_hint(raw)}",
                file=sys.stderr,
            )
            return None
        canon.append(c)
    resolved: list[str] = []
    for arg in tids:
        tid, why = _keep_resolve(arg, pages, state)
        if tid is None:
            print(f"❌ {why}", file=sys.stderr)
            for p in pages:
                label = _target_label(p.get("url"), p.get("title"), p.get("targetId"))
                print(f"   {label}", file=sys.stderr)
            return None
        resolved.append(tid)
    return resolved, canon


def cmd_keep(
    port: int,
    tids: Sequence[str],
    origins: Sequence[str],
    *,
    release: bool,
    list_only: bool,
) -> int:
    """`keep`: pin tabs (by id) or whole origins so `reap-idle` never closes them."""
    if list_only or (not tids and not origins):
        return _keep_list(port)
    pages = [
        {"targetId": t.get("id"), "url": t.get("url"), "title": t.get("title")}
        for t in (_page_targets(port) if _is_up(port) else [])
    ]
    try:
        state = _tabstate_read()
    except TabStateError as exc:
        return _fail(str(exc))
    got = _keep_targets(tids, origins, pages, state)
    if got is None:
        return 2
    resolved, canon = got
    now = time.time()

    def edit(st: dict) -> None:
        for tid in resolved:
            entry = st["targets"].setdefault(tid, {"first_seen": now})
            if release:
                entry.pop("keep", None)
            else:
                entry["keep"] = True
        for origin in canon:
            if release:
                st["keep_origins"] = [o for o in st["keep_origins"] if o != origin]
            elif origin not in st["keep_origins"]:
                st["keep_origins"].append(origin)

    try:
        _tabstate_update(edit)
    except (TabStateError, OSError) as exc:
        return _fail(f"pin NOT recorded: {exc}")
    verb = "released" if release else "kept"
    by_id = {str(p.get("targetId")): p for p in pages}
    for tid in resolved:
        p = by_id.get(tid)
        label = _target_label(p.get("url"), p.get("title"), tid) if p else _id8(tid)
        print(f"✅ {verb}: {label}")
    for origin in canon:
        print(f"✅ {verb} origin: {origin}")
    return 0


def _tab_idle_threshold_h(cli: float | None) -> float:
    """The idle threshold in hours: CLI, else env, else default; ≥ the floor."""
    if cli is None:
        try:
            cli = float(os.environ.get(TAB_IDLE_ENV, "") or TAB_IDLE_DEFAULT_H)
        except ValueError:
            cli = TAB_IDLE_DEFAULT_H
    if not 0 < cli < float("inf"):
        cli = TAB_IDLE_DEFAULT_H
    return max(TAB_IDLE_FLOOR_H, cli)


def _tab_idle_shared_threshold_h(exclusive_h: float) -> float:
    """The shared-mode threshold in hours: env, else default; never below the
    exclusive threshold `exclusive_h` (so `-I` raises it, never lowers it)."""
    try:
        shared = float(
            os.environ.get(TAB_IDLE_SHARED_ENV, "") or TAB_IDLE_SHARED_DEFAULT_H
        )
    except ValueError:
        shared = TAB_IDLE_SHARED_DEFAULT_H
    if not 0 < shared < float("inf"):
        shared = TAB_IDLE_SHARED_DEFAULT_H
    return max(TAB_IDLE_FLOOR_H, shared, exclusive_h)


REAP_MODE_EXCLUSIVE = "exclusive"
REAP_MODE_SHARED = "shared"


@dataclass(frozen=True)
class ReapIdlePolicy:
    """How one `reap-idle` pass decides: its mode and idle threshold (s)."""

    mode: str
    min_idle_s: float

    @property
    def shared(self) -> bool:
        """Shared mode: `attached` is no veto, the live-opener bound applies."""
        return self.mode == REAP_MODE_SHARED


def _reap_idle_policy(mode: str, exclusive_h: float) -> ReapIdlePolicy:
    """The policy of `mode` for the exclusive threshold `exclusive_h` (hours)."""
    hours = (
        _tab_idle_shared_threshold_h(exclusive_h)
        if mode == REAP_MODE_SHARED
        else exclusive_h
    )
    return ReapIdlePolicy(mode, hours * 3600.0)


def _tab_opener_live(entry: dict) -> bool:
    """True while the process `open` recorded as this tab's opener still runs.

    The recorded pid (``CLAUDE_PID``, else the caller's parent) must be alive
    and must have started no later than the tab was created — a recycled pid
    starts after it. Dead, reused or unreadable = False."""
    opener, created = entry.get("opener"), entry.get("created")
    if not isinstance(opener, dict):
        return False
    pid = opener.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    if not isinstance(created, (int, float)) or isinstance(created, bool):
        return False
    if not _pid_alive(pid):
        return False
    started = _lstart_epoch(_proc_lstart(pid))
    return started is not None and started <= created


@dataclass
class ReapIdleRun:
    """What one `reap-idle` pass decided and did."""

    closed: list[str] = dataclasses.field(default_factory=list)
    would: list[str] = dataclasses.field(default_factory=list)
    failed: list[str] = dataclasses.field(default_factory=list)
    skipped: dict[str, int] = dataclasses.field(default_factory=dict)
    policy: ReapIdlePolicy | None = None
    note: str = ""

    def skip(self, why: str) -> None:
        """Count one tab skipped for `why`."""
        self.skipped[why] = self.skipped.get(why, 0) + 1


def _reap_idle_decide(
    pages: Sequence[dict],
    state: dict,
    owned: set[str],
    policy: ReapIdlePolicy,
    run: ReapIdleRun,
) -> list[tuple[dict, float]]:
    """The close candidates (info, idle s), longest idle first; skips counted.

    Shared mode: `attached` is no veto (a Playwright client attaches to every
    tab), and a tab whose `open` caller still runs is kept up to
    TAB_LIVE_OPENER_MAX_H idle."""
    now = time.time()
    cands: list[tuple[dict, float]] = []
    for info in pages:
        tid, url = str(info.get("targetId") or ""), info.get("url")
        entry = state["targets"].get(tid) or {}
        if not _is_http_url(url):
            run.skip("not http(s)")
        elif tid in owned:
            run.skip("owned")
        elif _tab_pinned(state, tid, url):
            run.skip("pinned")
        elif not policy.shared and info.get("attached") is not False:
            run.skip("attached")
        elif (idle := _tab_idle_s(entry, now)) is None or idle < policy.min_idle_s:
            run.skip("recent")
        elif (
            policy.shared
            and idle < TAB_LIVE_OPENER_MAX_H * 3600.0
            and _tab_opener_live(entry)
        ):
            run.skip("live opener")
        else:
            cands.append((info, idle))
    cands.sort(key=lambda c: -c[1])
    return cands


def _reap_idle_recheck(  # pylint: disable=too-many-return-statements
    cur: dict | None,
    info: dict,
    pages: Sequence[dict],
    state: dict,
    policy: ReapIdlePolicy,
) -> str | None:
    """Why the fresh view of a candidate forbids its close, or None.

    Re-reads presence, the URL hash (shared mode: also the full URL and the
    title), the pin, the idle time from the re-read state (an `eval` touch
    since the decision spares the tab) and the last-page rule."""
    tid = str(info.get("targetId"))
    if cur is None:
        return "gone"
    if not policy.shared and cur.get("attached") is not False:
        return "attached"
    if _url_hash(cur.get("url")) != _url_hash(info.get("url")):
        return "changed"
    if policy.shared and (
        _text_hash(cur.get("url")) != _text_hash(info.get("url"))
        or _text_hash(cur.get("title")) != _text_hash(info.get("title"))
    ):
        return "changed"
    if _tab_pinned(state, tid, cur.get("url")):
        return "pinned"
    idle = _tab_idle_s(state["targets"].get(tid) or {}, time.time())
    if idle is None or idle < policy.min_idle_s:
        return "recent"
    if len(pages) <= 1:
        return "last page"
    return None


@dataclass
class _ReapIdleCtx:
    """What every close of one `reap-idle` pass shares."""

    port: int
    ws_url: str
    run: ReapIdleRun
    left: Callable[[], float]
    policy: ReapIdlePolicy


def _reap_idle_close_one(ctx: _ReapIdleCtx, info: dict, idle: float) -> None:
    """Re-check `info` under the state lock against a fresh snapshot; close it."""
    tid = str(info.get("targetId"))
    label = _target_label(info.get("url"), info.get("title"), tid)
    with _tabstate_locked():
        state = _tabstate_read()
        fresh = _target_infos(ctx.port, budget_s=max(0.1, min(3.0, ctx.left())))
        if fresh is None:
            ctx.run.failed.append(label)
            print(f"❌ failed (target list unreadable): {label}", file=sys.stderr)
            return
        pages = [i for i in fresh if i.get("type") == "page"]
        cur = next((p for p in pages if p.get("targetId") == tid), None)
        why = _reap_idle_recheck(cur, info, pages, state, ctx.policy)
        if why is not None:
            ctx.run.skip(why)
            return
        attached = bool((cur or {}).get("attached"))
        budget = max(0.1, min(2.0, ctx.left()))
        if not _cdp_close_target(ctx.port, tid, budget, ws_url=ctx.ws_url):
            ctx.run.failed.append(label)
            print(f"❌ failed: {label}", file=sys.stderr)
            return
        entry = state["targets"].pop(tid, None) or {}
        _json_write_atomic(_tabstate_path(), state)
    opener = entry.get("opener") if isinstance(entry.get("opener"), dict) else {}
    _journal(
        "tab_reaped",
        origin=_tab_hint(str(info.get("url") or "")),
        target=_id8(tid),
        idle_s=int(idle),
        session=(opener or {}).get("session"),
        mode=ctx.policy.mode,
        attached=attached,
    )
    ctx.run.closed.append(label)
    print(f"✓ closed (idle {_fmt_dur(idle)}): {label}")


def _reap_idle_pass(
    port: int, *, dry_run: bool, policy: ReapIdlePolicy, max_n: int
) -> tuple[int, ReapIdleRun]:
    """One pass over this instance; the caller holds the coordination (real run)."""
    deadline = time.monotonic() + REAP_IDLE_DEADLINE_S
    run = ReapIdleRun(policy=policy)
    snap_t0 = time.time()
    infos = _target_infos(port)
    ws_url = _browser_ws_url(port)
    if infos is None or ws_url is None:
        print("❌ could not read the target list — closed nothing.", file=sys.stderr)
        return 1, run
    owned = _owned_ledger_tids(infos)
    if owned is None:
        print("❌ an owned-tab ledger is unreadable — closed nothing.", file=sys.stderr)
        return 1, run
    pages = [i for i in infos if i.get("type") == "page"]
    try:
        if dry_run:
            state = copy.deepcopy(_tabstate_read())
            _tabstate_observe(state, pages, snap_t0)
        else:
            state = _tabstate_update(lambda s: _tabstate_observe(s, pages, snap_t0))
    except (TabStateError, OSError) as exc:
        print(f"❌ tab state unusable: {exc} — closed nothing.", file=sys.stderr)
        return 1, run
    cands = _reap_idle_decide(pages, state, owned, policy, run)
    if dry_run:
        for info, idle in cands:
            label = _target_label(
                info.get("url"), info.get("title"), info.get("targetId")
            )
            run.would.append(label)
            print(f"would close (idle {_fmt_dur(idle)}): {label}")
        return 0, run
    ctx = _ReapIdleCtx(
        port, ws_url, run, lambda: max(0.0, deadline - time.monotonic()), policy
    )
    for info, idle in cands[:max_n]:
        label = _target_label(info.get("url"), info.get("title"), info.get("targetId"))
        if ctx.left() <= 0:
            run.failed.append(label)
            print(f"❌ failed (deadline): {label}", file=sys.stderr)
            continue
        try:
            _reap_idle_close_one(ctx, info, idle)
        except (TabStateError, OSError) as exc:
            run.failed.append(label)
            print(f"❌ failed ({exc}): {label}", file=sys.stderr)
    for _extra in cands[max_n:]:
        run.skip("over -m")
    return (1 if run.failed else 0), run


def _reap_idle_fanout(argv: list[str]) -> int:
    """`reap-idle -A`: one child per running instance, output tagged, rc aggregated."""
    codes: list[int] = []
    for inst, _iport, rc, stdout, stderr in _instance_children(argv):
        if rc is None:
            continue
        tag = f"[{inst or 'default'}] "
        for line in stdout.splitlines():
            print(tag + line)
        for line in stderr.splitlines():
            print(tag + line, file=sys.stderr)
        codes.append(rc)
    return _worst_rc(codes)


def _reap_idle_coordinated(
    port: int, *, idle_h: float, max_n: int, quiet: bool
) -> tuple[int, ReapIdleRun | None]:
    """The real pass, always under the interaction lease (tp#3013).

    EXCLUSIVE mode when the registry gate is taken exclusively within
    REAP_IDLE_GATE_WAIT_S and no unknown CDP client is attached; SHARED mode
    otherwise — with the gate held shared (bounded wait, else 75) when the
    exclusive attempt failed, or keeping the exclusive hold when only unknown
    clients are attached. An unverifiable client inventory or a maintenance
    record (before and after the gate) is 75."""
    busy = "⏸ busy: a guided-login maintenance record exists — not reaping."
    if MAINTENANCE_FILE.exists():
        print(busy)
        return BUSY_RC, None
    mode = REAP_MODE_EXCLUSIVE
    gate = _gate_acquire(fcntl.LOCK_EX, REAP_IDLE_GATE_WAIT_S)
    if gate is None:
        mode = REAP_MODE_SHARED
        gate = _gate_acquire(fcntl.LOCK_SH, REAP_IDLE_GATE_WAIT_S)
        if gate is None:
            if not quiet:
                print(
                    "⏸ busy: the registry gate is held exclusively (down/switch/"
                    "another reaper) — not reaping."
                )
            return BUSY_RC, None
    try:
        unknown = _unknown_cdp_clients(port)
        if unknown is None:
            if not quiet:
                print(
                    "⏸ busy: cannot verify who is attached to the CDP port "
                    "(lsof missing or failed) — not reaping."
                )
            return BUSY_RC, None
        if unknown:
            mode = REAP_MODE_SHARED
        if MAINTENANCE_FILE.exists():
            print(busy)
            return BUSY_RC, None
        policy = _reap_idle_policy(mode, idle_h)
        with _interaction_lease("reap-idle", wait_s=REAP_IDLE_LEASE_WAIT_S):
            rc, run = _reap_idle_pass(port, dry_run=False, policy=policy, max_n=max_n)
    finally:
        _gate_release(gate)
    if rc in (0, 1):
        _reap_idle_stamp_write(mode, len(run.closed))
    return rc, run


# --- the starved-reaper alarm (tp#3013 B3) -------------------------------------------

# Every completed real `reap-idle` pass (rc 0 or 1, either mode) writes this stamp;
# a full `reap` alarms when neither it nor the browser start is fresher than this.
REAP_IDLE_STAMP_NAME = "reap-idle.stamp"
REAP_IDLE_STARVED_S = 24 * 3600.0


def _reap_idle_stamp_path() -> Path:
    return CACHE_DIR / REAP_IDLE_STAMP_NAME


def _reap_idle_stamp_write(mode: str, closed: int) -> None:
    """``{"ts", "mode", "closed"}`` → `<cache>/reap-idle.stamp`, atomically.
    A write failure is a ⚠ only: the alarm it would starve is the visible part."""
    data = {"ts": time.time(), "mode": mode, "closed": closed}
    try:
        _json_write_atomic(_reap_idle_stamp_path(), data)
    except OSError as exc:
        print(f"⚠ could not write the reap-idle stamp: {exc}", file=sys.stderr)


def _reap_idle_stamp_read() -> dict:
    """The stamp as a dict; ``{}`` when missing, unreadable or malformed."""
    try:
        data = json.loads(_reap_idle_stamp_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _browser_process_start() -> float | None:
    """The browser's process start (epoch s): `PID_FILE`'s pid + `_proc_lstart`;
    None when the file, the pid or the process is missing."""
    try:
        pid = int((CACHE_DIR / PID_FILE.name).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if pid <= 1:
        return None
    return _lstart_epoch(_proc_lstart(pid))


def _reap_idle_starved(now: float | None = None) -> str | None:
    """The alarm line when no `reap-idle` pass completed for REAP_IDLE_STARVED_S,
    measured from max(stamp ts, browser process start); None when fresh or when
    neither reference is known. The caller checks the browser is up."""
    stamp = _reap_idle_stamp_read()
    raw = stamp.get("ts")
    ts = (
        float(raw)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool)
        else None
    )
    refs = [r for r in (ts, _browser_process_start()) if r is not None]
    if not refs:
        return None
    age = (time.time() if now is None else now) - max(refs)
    if age <= REAP_IDLE_STARVED_S:
        return None
    last = stamp.get("mode") if ts is not None else None
    _journal(
        "reap_idle_starved",
        age_s=round(age),
        last_mode=str(last) if last else "never",
    )
    return (
        f"reap-idle has not completed a pass for {_fmt_dur(age)} "
        f"(last: {last or 'never'})"
    )


def _reap_idle_observe_gated(port: int) -> bool:
    """The observation half of a gated `reap-idle` (rc 75, tp#3013).

    One fresh target list folded into tabs.json (`_tabstate_observe`, under
    tabs.lock) so new tabs get ``first_seen`` and changes ``last_change``
    even while the closing pass cannot run. Closes nothing, takes no lease
    and no gate; bounded by `_target_infos`'s budget and the tabs.lock wait.
    True when the state was written."""
    snap_t0 = time.time()
    infos = _target_infos(port)
    if infos is None:
        return False
    pages = [i for i in infos if i.get("type") == "page"]
    return _tabstate_try(
        lambda s: _tabstate_observe(s, pages, snap_t0), "observation while gated"
    )


def _gate_probe_free() -> bool:
    """True when nobody holds the registry gate right now: one non-blocking
    exclusive try, released at once; creates and writes nothing."""
    try:
        fd = os.open(str(REGISTRY_GATE), os.O_RDONLY)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    else:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


def _reap_idle_probe_mode(port: int) -> tuple[str, str]:
    """The mode a real run would use now, and a note when it would be busy.

    A read-only probe for `-n`: a non-blocking gate try (released at once)
    and the unknown-client inventory; no lock is kept, nothing is written."""
    note = ""
    if MAINTENANCE_FILE.exists():
        note = "a real run would exit 75 now (maintenance record)"
    unknown = _unknown_cdp_clients(port, prune_stale=False)
    if unknown is None:
        note = note or "a real run would exit 75 now (cannot verify CDP clients)"
    free = _gate_probe_free()
    mode = REAP_MODE_EXCLUSIVE if free and unknown == [] else REAP_MODE_SHARED
    return mode, note


def cmd_reap_idle(  # pylint: disable=too-many-arguments
    port: int,
    *,
    dry_run: bool,
    idle_h: float | None,
    max_n: int,
    all_instances: bool,
    quiet: bool,
) -> int:
    """`reap-idle`: close unpinned http(s) tabs idle past the threshold."""
    if all_instances and not _fanout_pinned_env():
        argv = ["reap-idle", "-m", str(max_n)]
        argv += (["-n"] if dry_run else []) + (["-q"] if quiet else [])
        argv += ["-I", str(idle_h)] if idle_h is not None else []
        return _reap_idle_fanout(argv)
    exclusive_h = _tab_idle_threshold_h(idle_h)
    if not _is_up(port):
        if not quiet:
            print("✅ browser is down — nothing to reap.")
        return 0
    if dry_run:
        mode, note = _reap_idle_probe_mode(port)
        rc, run = _reap_idle_pass(
            port,
            dry_run=True,
            policy=_reap_idle_policy(mode, exclusive_h),
            max_n=max_n,
        )
        run.note = note
        _reap_idle_summary(run, dry_run=True, quiet=False)
        return rc
    rc, maybe = _reap_idle_coordinated(
        port, idle_h=exclusive_h, max_n=max_n, quiet=quiet
    )
    if rc == BUSY_RC:
        _reap_idle_observe_gated(port)
    if maybe is not None:
        _reap_idle_summary(maybe, dry_run=False, quiet=quiet)
    return rc


def _fanout_pinned_env() -> bool:
    """`reap-idle -A` in a run already pinned to ONE browser acts on it alone."""
    return bool(
        INSTANCE
        or os.environ.get("CLAUDE_BROWSER_CDP_PORT")
        or os.environ.get("CLAUDE_BROWSER_CACHE_DIR")
    )


def _reap_idle_mode_text(policy: ReapIdlePolicy | None) -> str:
    """`` (shared mode, idle ≥ 6.0h)`` for the summary; empty without a policy."""
    if policy is None:
        return ""
    return f" ({policy.mode} mode, idle ≥ {_fmt_dur(policy.min_idle_s)})"


def _reap_idle_summary(run: ReapIdleRun, *, dry_run: bool, quiet: bool) -> None:
    skips = ", ".join(f"{n} {why}" for why, n in sorted(run.skipped.items()))
    mode = _reap_idle_mode_text(run.policy)
    if dry_run:
        print(
            f"✅ dry run{mode}: {len(run.would)} tab(s) would be closed"
            + (f"; kept: {skips}" if skips else "")
            + (f"; {run.note}" if run.note else "")
        )
    elif run.closed or run.failed or not quiet:
        mark = "❌" if run.failed else "✅"
        print(
            f"{mark} closed {len(run.closed)} idle tab(s)"
            + (f", {len(run.failed)} failed" if run.failed else "")
            + mode
            + (f"; kept: {skips}" if skips else "")
        )


# --- `reap`: the umbrella (tp#1759) ------------------------------------------------

# One overall deadline; a step not started before it is reported skipped.
REAP_TOTAL_S = 75.0
# `up` spawns a detached `reap -o -q` at most this often per instance (stamp mtime).
REAP_AFTER_UP_INTERVAL_S = 600.0
REAP_AFTER_UP_STAMP = "reap-after-up.stamp"
REAP_AFTER_UP_LOG = "reap-after-up.log"


@dataclass
class ReapOpts:
    """The `reap` flags one pass needs."""

    dry_run: bool = False
    quiet: bool = False
    idle_h: float | None = None
    orphans_only: bool = False


def _reap_step_owned(port: int, opts: ReapOpts) -> int:
    """Dead owners' tabs + orphan markers (`_reap_owned`). A dry run is a pure
    read (`_reap_owned_preview`): no registration, no lease, no lock or ledger
    file created, kept or deleted (it closes nothing)."""
    report = _reap_owned(port, dry_run=opts.dry_run, coordinated=opts.dry_run)
    if report.busy:
        if not opts.quiet:
            print("✅ owned tabs: another reaper is running — nothing to do")
        return 0
    if not opts.quiet:
        for stem, state in report.skipped.items():
            print(f"   {stem}: owner {state} — left alone")
    if opts.dry_run:
        for tid in report.would_close:
            print(f"would close: dead owner's tab {_id8(tid)}")
    else:
        for tid in report.closed:
            print(f"✓ closed dead owner's tab {_id8(tid)}")
    failed = _reap_orphans_print(report.orphans, dry_run=opts.dry_run)
    if report.left:
        print(
            f"❌ {len(report.left)} tab(s) of dead owners still open "
            "(journal: reap_owned)",
            file=sys.stderr,
        )
        failed = True
    if not opts.quiet:
        n = len(report.would_close if opts.dry_run else report.closed)
        m = len(report.orphans.would if opts.dry_run else report.orphans.closed)
        verb = "would close" if opts.dry_run else "closed"
        print(
            f"{'❌' if failed else '✅'} owned tabs: {len(report.owners)} dead "
            f"owner(s), {verb} {n} tab(s) and {m} orphan marker(s)"
        )
    return 1 if failed else 0


def _reap_step_blank(port: int, opts: ReapOpts) -> int:
    """The blank trim (`_blank_trim_pass`); a real run registers and holds
    the interaction lease, a dry run is a pure read."""
    if opts.dry_run:
        run = _blank_trim_pass(port, dry_run=True)
    else:
        release = _registry_register("browser.py", _purpose(), port)
        try:
            with _interaction_lease("reap-blank", wait_s=REAP_IDLE_LEASE_WAIT_S):
                run = _blank_trim_pass(port, dry_run=False)
        finally:
            release()
    for warning in run.warnings:
        print(f"⚠ {warning}", file=sys.stderr)
    for label in run.would if opts.dry_run else run.closed:
        print(
            f"would close: blank {label}" if opts.dry_run else f"✓ closed blank {label}"
        )
    for label in run.failed:
        print(f"❌ failed: blank {label}", file=sys.stderr)
    if run.error:
        print(f"❌ {run.error}", file=sys.stderr)
    bad = bool(run.error or run.failed)
    if not opts.quiet:
        n = len(run.would if opts.dry_run else run.closed)
        scope = " (restricted: NTP + startup blank only)" if run.restricted else ""
        verb = "would close" if opts.dry_run else "closed"
        print(f"{'❌' if bad else '✅'} blank tabs: {verb} {n}{scope}")
    return 1 if bad else 0


def _reap_step_idle(port: int, opts: ReapOpts) -> int:
    """`reap-idle` for this instance, its own rules unchanged; then the
    starved-reaper alarm (tp#3013 B3): a real full `reap` on an up browser
    whose `reap-idle` has not completed a pass for 24 h prints ❌ (even under
    `-q`) and fails this step. `reap -o` never runs this step."""
    rc = cmd_reap_idle(
        port,
        dry_run=opts.dry_run,
        idle_h=opts.idle_h,
        max_n=REAP_IDLE_MAX_DEFAULT,
        all_instances=False,
        quiet=opts.quiet,
    )
    if opts.dry_run or not _is_up(port):
        return rc
    alarm = _reap_idle_starved()
    if alarm is None:
        return rc
    print(f"❌ {alarm}", file=sys.stderr)
    return 1


def _reap_step_mcp(port: int, opts: ReapOpts) -> int:
    """Orphaned Playwright MCP servers on this port (`_mcp_reap_pass`)."""
    run = _mcp_reap_pass(port, dry_run=opts.dry_run)
    for label in run.would if opts.dry_run else run.killed:
        print(f"would kill: {label}" if opts.dry_run else f"✓ killed {label}")
    for label in run.failed:
        print(f"❌ failed to kill: {label}", file=sys.stderr)
    if run.error:
        print(f"❌ {run.error}", file=sys.stderr)
    bad = bool(run.error or run.failed)
    if not opts.quiet:
        n = len(run.would if opts.dry_run else run.killed)
        verb = "would kill" if opts.dry_run else "killed"
        print(f"{'❌' if bad else '✅'} MCP orphans: {verb} {n}")
    return 1 if bad else 0


def _reap_run_step(
    name: str, step: Callable[[int, ReapOpts], int], port: int, opts: ReapOpts
) -> int:
    """One step, wrapped: a SystemExit (a guided login's 75, a busy lease) is
    "skipped" with 75, any other error is ❌ 1 — the next step runs either way."""
    try:
        rc = step(port, opts)
    except SystemExit as exc:
        if not opts.quiet:
            why = str(exc.code).strip().splitlines()[0] if exc.code is not None else ""
            print(f"⏸ {name}: skipped ({why.lstrip('❌ ') or 'exit'})")
        return BUSY_RC
    except Exception as exc:  # pylint: disable=broad-exception-caught
        print(f"❌ {name}: {_exc_line(exc)}", file=sys.stderr)
        return 1
    if rc == BUSY_RC and not opts.quiet:
        print(f"⏸ {name}: skipped (busy)")
    return rc


def _reap_this_instance(port: int, opts: ReapOpts) -> int:
    """Every step in order, each with its own budget, all under REAP_TOTAL_S;
    exit aggregated 1 > 75 > 0."""
    if not _is_up(port):
        if not opts.quiet:
            print("✅ browser is down — nothing to reap.")
        return 0
    stop = time.monotonic() + REAP_TOTAL_S
    steps: list[tuple[str, Callable[[int, ReapOpts], int]]] = [
        ("owned tabs", _reap_step_owned),
        ("blank tabs", _reap_step_blank),
        ("idle tabs", _reap_step_idle),
        ("MCP orphans", _reap_step_mcp),
    ]
    codes: list[int] = []
    for name, step in steps[:1] if opts.orphans_only else steps:
        if time.monotonic() >= stop:
            if not opts.quiet:
                print(f"⏸ {name}: skipped (overall {REAP_TOTAL_S:g}s deadline)")
            codes.append(BUSY_RC)
            continue
        codes.append(_reap_run_step(name, step, port, opts))
    return _worst_rc(codes)


def cmd_reap(port: int, opts: ReapOpts, *, all_instances: bool) -> int:
    """`reap`: dead owners' tabs + orphan markers → blank trim → `reap-idle` →
    orphaned MCP servers (`-o`: the first step only)."""
    if all_instances and not _fanout_pinned_env():
        argv = ["reap"] + (["-n"] if opts.dry_run else [])
        argv += (["-q"] if opts.quiet else []) + (["-o"] if opts.orphans_only else [])
        argv += ["-I", str(opts.idle_h)] if opts.idle_h is not None else []
        return _reap_idle_fanout(argv)
    return _reap_this_instance(port, opts)


def _reap_after_up(port: int) -> bool:
    """After a successful `up`: spawn a detached `reap -o -q` (own session,
    output to REAP_AFTER_UP_LOG) so `up` never waits on it — at most once per
    REAP_AFTER_UP_INTERVAL_S per instance (the stamp's mtime). True when spawned."""
    stamp = CACHE_DIR / REAP_AFTER_UP_STAMP
    try:
        if time.time() - stamp.stat().st_mtime < REAP_AFTER_UP_INTERVAL_S:
            return False
    except FileNotFoundError:
        pass
    except OSError:
        return False
    argv = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--cdp-port",
        str(port),
        "reap",
        "-o",
        "-q",
    ]
    env = {k: v for k, v in os.environ.items() if k != MAINTENANCE_ENV}
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        stamp.touch()
        with open(CACHE_DIR / REAP_AFTER_UP_LOG, "w", encoding="utf-8") as log:
            subprocess.Popen(  # pylint: disable=consider-using-with
                argv,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
                env=env,
            )
    except OSError as exc:
        print(f"⚠ could not start the reap after `up`: {exc}", file=sys.stderr)
        return False
    return True


def _instance_pinned(args: argparse.Namespace) -> bool:
    """This process is pinned to ONE browser: an explicit non-default
    instance, any `--cdp-port` on the command line (`_self_run` always passes
    one), a CDP port or cache dir override, a guided login's child, or a run
    that was already routed. A pinned run is never re-executed into another
    instance — the gate refuses it with ``wrong_instance``."""
    return bool(
        INSTANCE
        or getattr(args, "cdp_port_given", False)
        or os.environ.get("CLAUDE_BROWSER_CDP_PORT")
        or os.environ.get("CLAUDE_BROWSER_CACHE_DIR")
        or os.environ.get("CLAUDE_BROWSER_MAINTENANCE")
        or os.environ.get(INSTANCE_ROUTED_ENV)
        or args.cdp_port != INSTANCE_PORTS[INSTANCE]
    )


def _instance_route(args: argparse.Namespace) -> str | None:
    """The browser instance `login`/`logged-in SITE` must run in when it is
    not this one and this run may follow it (`_instance_pinned`), else None
    (static sites, broker down or slow, an unlisted site: the command
    reports). One short `sites` request; the re-run looks up on its own."""
    site = getattr(args, "site", None)
    if (
        args.cmd not in _INSTANCE_ROUTED_CMDS
        or not site
        or _instance_pinned(args)
        or _is_static_site(str(site).strip().lower())
    ):
        return None
    key = str(site).strip().lower()
    try:  # its own id, else the alias's member (the re-run says so itself)
        _broker_sites(timeout=INSTANCE_ROUTE_TIMEOUT_S)
        entry = _broker_site(key) or _broker_site(_broker_alias_target(key) or "")
    except BrokerUnavailable:
        entry = None
    inst = _identity.instance_of(entry) if entry is not None else INSTANCE
    return inst if inst != INSTANCE and inst in INSTANCE_PORTS else None


def _reexec_in_instance(inst: str) -> None:
    """Run this very command again in browser instance `inst` (never returns)."""
    print(
        f"↪ {' '.join(sys.argv[1:3])}: the item lives in the {inst} browser "
        f"instance — running it as {_instance_prefix(inst)}browser.py …",
        file=sys.stderr,
    )
    sys.stderr.flush()
    sys.stdout.flush()
    env = {**os.environ, "CLAUDE_BROWSER_INSTANCE": inst, INSTANCE_ROUTED_ENV: "1"}
    script = os.path.realpath(__file__)
    os.execve(sys.executable, [sys.executable, script, *sys.argv[1:]], env)


def main() -> int:
    """Parse, bootstrap, and dispatch; a timed-out Playwright attach is a ❌ line."""
    args = parse_args()
    _ensure_cmd_deps(args.cmd)
    # WS5: `login`/`logged-in` of a broker item that lives in a role instance
    # (admin/alt) run there — before any registration, gate or journal entry
    # of THIS instance. A pinned run is refused by the gate instead.
    inst = _instance_route(args)
    if inst is not None:
        _reexec_in_instance(inst)
    if (
        os.environ.get(INSTANCE_ROUTED_ENV)
        and args.cdp_port != INSTANCE_PORTS[INSTANCE]
    ):
        # A routed re-run drives its instance's own browser, nothing else.
        return _broker_fail(
            2,
            f"routed into the {INSTANCE or 'default'} browser instance, but the "
            f"run names CDP port {args.cdp_port} — refusing (wrong_instance).",
        )
    # Say what we are doing BEFORE anything attaches over CDP: this is the
    # `purpose` every client registration reports to whoever waits on the gate.
    site = getattr(args, "site", None)
    _set_purpose(f"{args.cmd} {site}" if site else str(args.cmd))
    _journal_set_argv(args)
    try:
        # Headless invariant (tp#836): a headed browser without a live
        # guided-login lease is reverted BEFORE the command takes any gate
        # (best effort: a failed revert warns, the command still runs).
        _preflight(str(args.cmd), args.cdp_port)
        return _journaled_dispatch(args, args.cdp_port)
    except BrowserAttachTimeout as exc:
        return _fail(str(exc))


# Subcommands whose start and end go to the journal, keyed to their event name.
_JOURNALED_CMDS = {
    "up": "up",
    "switch": "switch",
    "down": "down",
    "login": "login",
    "cscs-login": "login",
    "login-cscs-assisted": "login",
    "assisted-login": "guided_login",
}


# Unjournaled commands that may raise the window (`_bring_to_front`): their
# parent chain is collected up front so the raise event can carry it.
_JOURNAL_RAISING_CMDS = frozenset({"doctor"})


def _journal_cmd_fields(args: argparse.Namespace) -> dict[str, object]:
    """The event-specific journal fields of a journaled subcommand."""
    if args.cmd == "up":
        return {"mode": _desired_mode()}
    # Both overrides, as given: `-f` (forced) and `-F` (force_maintenance).
    flags: dict[str, object] = {
        "forced": bool(getattr(args, "force", False)),
        "force_maintenance": bool(getattr(args, "force_maintenance", False)),
    }
    if args.cmd == "switch":
        rec = _lifecycle_read()
        return {"from": rec.get("mode") if rec else None, "to": args.mode, **flags}
    if args.cmd == "down":
        return flags
    if args.cmd == "login-cscs-assisted":
        return {"site": "cscs", "flow": "cscs-assisted"}
    return {"site": "cscs" if args.cmd == "cscs-login" else str(args.site)}


def _journaled_dispatch(args: argparse.Namespace, port: int) -> int:
    """`_dispatch`, with a start and an end journal event for lifecycle/login.

    The end event carries the exit code (or the exception's class name), the
    wall-clock duration and whatever the command noted via `_journal_note`
    (e.g. a login's flow). A ``sys.exit`` inside a command is recorded with
    its code and re-raised unchanged.
    """
    event = _JOURNALED_CMDS.get(str(args.cmd))
    if event is not None or args.cmd in _JOURNAL_RAISING_CMDS:
        _journal_parent_chain()  # now, before any gate/lease is held
    if event is None:
        return _dispatch(args, port)
    try:
        fields = _journal_cmd_fields(args)
    except Exception:  # pylint: disable=broad-exception-caught
        fields = {}
    _journal(event, phase="start", **fields)
    t0 = time.monotonic()
    result: object = "exception"
    try:
        rc = _dispatch(args, port)
        result = rc
        return rc
    except SystemExit as exc:
        code = exc.code
        result = 0 if code is None else code if isinstance(code, int) else 1
        raise
    except BaseException as exc:
        result = f"exception:{type(exc).__name__}"
        raise
    finally:
        _journal(
            event,
            phase="end",
            **{
                **fields,
                **_JOURNAL_NOTES,
                "result": result,
                "duration_ms": int((time.monotonic() - t0) * 1000),
            },
        )


def _dispatch(args: argparse.Namespace, port: int) -> int:  # pylint: disable=too-many-statements
    """Run the chosen subcommand."""
    # A flat `if args.cmd == …: return cmd_…(…)` chain: one branch and one return
    # per subcommand, each forwarding a different argument set. A dispatch table
    # would need a per-command adapter lambda — more indirection, not less.
    # pylint: disable=too-many-return-statements,too-many-branches
    if args.cmd == "up":
        rc = cmd_up(port)
        if rc == 0 and os.environ.get(TEST_NO_LAUNCH_ENV) != "1":
            _reap_after_up(port)
        return rc
    if args.cmd == "status":
        if args.availability:
            return cmd_status_availability(port)
        if args.probe:
            return cmd_status(port, args.full_urls, probe=True)
        return cmd_status(port, args.full_urls)
    if args.cmd == "close-hung":
        return cmd_close_hung(port, assume_yes=args.yes)
    if args.cmd == "close":
        return cmd_close(
            port,
            args.urls,
            args.ids,
            dry_run=args.dry_run,
            wait_s=args.wait,
            deadline_s=args.deadline,
        )
    if args.cmd == "switch":
        return cmd_switch(
            port,
            args.mode,
            args.force,
            force_maintenance=getattr(args, "force_maintenance", False),
        )
    if args.cmd == "clients":
        return cmd_clients(port)
    if args.cmd == "journal":
        return cmd_journal(args.lines, args.event, args.json)
    if args.cmd == "doctor":
        return cmd_doctor(port)
    if args.cmd == "cookie-rollback":
        return cmd_cookie_rollback(port, args.backup, args.list)
    if args.cmd == "register-exec":
        return cmd_register_exec(port, args.tool, args.cmd_, direct=args.direct)
    if args.cmd == "down":
        return cmd_down(port, args.force, getattr(args, "force_maintenance", False))
    if args.cmd == "open":
        return cmd_open(
            port,
            args.url,
            reuse=args.reuse,
            new=args.new,
            keep=args.keep,
            wait_s=args.wait,
        )
    if args.cmd == "tabs":
        return cmd_tabs(args, port)
    if args.cmd == "keep":
        return cmd_keep(
            port,
            args.tids,
            args.origins or [],
            release=args.release,
            list_only=args.list,
        )
    if args.cmd == "reap-idle":
        return cmd_reap_idle(
            port,
            dry_run=args.dry_run,
            idle_h=args.idle_hours,
            max_n=args.max,
            all_instances=args.all_instances,
            quiet=args.quiet,
        )
    if args.cmd == "sweep-access":
        return cmd_sweep_access(
            port,
            all_instances=args.all_instances,
            quiet=args.quiet,
            dry_run=args.dry_run,
            scheduled=args.scheduled,
        )
    if args.cmd == "eval":
        return cmd_eval(
            port, args.js, args.url, timeout_s=args.timeout, target=args.target
        )
    if args.cmd == "eval-fresh":
        return cmd_eval_fresh(port, args.url, args.js, timeout_s=args.timeout)
    if args.cmd == "reap-owned":
        return cmd_reap_owned(port, dry_run=args.dry_run)
    if args.cmd == "reap":
        opts = ReapOpts(
            dry_run=args.dry_run,
            quiet=args.quiet,
            idle_h=args.idle_hours,
            orphans_only=args.orphans_only,
        )
        return cmd_reap(port, opts, all_instances=args.all_instances)
    if args.cmd == "token":
        return cmd_token(port)
    if args.cmd == "slack-session":
        return cmd_slack_session(port)
    # Generic multi-site commands.
    if args.cmd == "login":
        expect = getattr(args, "expect_account", None)
        extra: dict[str, Any] = {}
        if getattr(args, "result_file", None):
            extra["result_file"] = args.result_file
        if getattr(args, "scheduled", False):
            extra["scheduled"] = True
        if getattr(args, "try_sentinel", None):
            extra["candidate"] = args.try_sentinel
        if getattr(args, "refresh_only", False):
            extra["refresh_only"] = True
        if getattr(args, "diag", False):
            extra["diag"] = True
        if getattr(args, "mail_code", False):
            extra["mail_code"] = True
        if expect is not None:
            return cmd_login(port, args.site, expect=expect, **extra)
        return cmd_login(port, args.site, **extra)
    if args.cmd == "logged-in":
        return cmd_logged_in(
            port,
            args.site,
            result_file=getattr(args, "result_file", None),
            sentinel=getattr(args, "try_sentinel", None),
        )
    if args.cmd == "login-log":
        return cmd_login_log(args.site)
    if args.cmd == "store-creds":
        return cmd_store_creds(args.site)
    if args.cmd == "forget-creds":
        return cmd_forget_creds(args.site)
    # Login broker (sessions for Bitwarden agent-logins sites).
    if args.cmd == "broker-sites":
        return cmd_broker_sites()
    if args.cmd == "logout":
        return cmd_broker_logout(port, args.site)
    if args.cmd == "import-safari":
        return cmd_import_safari(
            port,
            args.site,
            dry_run=args.dry_run,
            result_file=args.result_file,
            agent=args.agent_login,
            prove_only=args.prove_only,
        )
    if args.cmd == "login-cscs-assisted":
        return cmd_login_cscs_assisted(port)
    if args.cmd == "assisted-login":
        return cmd_assisted_login(
            port,
            GuidedRequest(args.site, args.url, args.fallback_window, args.force),
        )
    if args.cmd == "maintenance-watchdog":
        return cmd_maintenance_watchdog(port, args.nonce)
    # CSCS aliases (back-compat; cscs-api.py depends on these names).
    if args.cmd == "cscs-login":
        return cmd_login(port, "cscs")
    if args.cmd == "cscs-store-creds":
        return cmd_store_creds("cscs")
    if args.cmd == "cscs-forget-creds":
        return cmd_forget_creds("cscs")
    return 2


if __name__ == "__main__":
    args_ns = parse_args()  # parse first so -h is instant (no venv/import cost)
    _ensure_cmd_deps(args_ns.cmd)
    sys.exit(main())
