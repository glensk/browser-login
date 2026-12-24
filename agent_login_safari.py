"""An AGENT's login in Albert's own Safari (WS1b, PLAN_ws1b-durability.md D1–D3).

Albert, 2026-10-11: the assisted logins (galaxus-de, notion, openai, slack and
the Safari marketplace sites) are done by agents in his Safari — never a
`-g` to-do for him. `agent-login.py -L SITE` drives his Safari through
mac-services' ``safari.py`` (credentials come from the login broker's
``safari_fill`` op for items Albert opted in, else from his unlocked
Vaultwarden tab — never through this process's argv or output), then copies
the session into the shared Chromium (``browser.py import-safari``).

This module is the Safari side: the recipes (data), the page detector (a
fixed JS that returns booleans only), the step machine, the mail-code reader
and the interactive gate. Only Albert's stops are his: a CAPTCHA, an SMS
code, a push / security-key approval — and the one Touch ID touch of a fix
the agent starts. A locked vault is NOT his: the agent onboards the item into
the broker (``broker-add.py ITEM -Y`` / ``-Z``) or runs ``vault-touchid
unlock-safari -a main`` itself (``vault_locked``). Everything else is the
agent's.

Safety rules (each one tested):

* Explicit and attended only: `-L` refuses inside a LaunchAgent
  (``AGENT_LOGIN_SCHEDULED``), on a locked console and when nobody used the
  Mac for ``IDLE_MAX_S`` (`interactive_gate`) — a Safari login never runs on
  an unattended Mac.
* The login runs in a NEW Safari window addressed by its window id
  (``safari.py --new-window`` / ``--handle``); every fill, click and read also
  names the host the tab must be on (``--expect-host``, re-checked by
  safari.py in the page right before it acts). Without those safari.py
  features nothing is driven (``safari_py_outdated``).
* Every credential / SSO / code step runs at most once per run; a failure
  after one may have submitted something and quarantines the site.
* Albert's turn (tp#1644, `AlbertWait` / `SiteStop.wait_s`): a recipe may
  wait for his Touch ID / push approval in the same window — read-only
  polls, nothing typed, no submit retried. Past the wait the run ends with
  its needs-Albert code and leaves the window open; the e-mail step alone
  quarantines nothing.
* A safari.py run that overstays its budget gets SIGTERM (safari.py clears
  the clipboard on it, feature ``sigterm_clear``), then SIGKILL; after a
  killed credential step this process clears the clipboard itself.
* An SMS code the phone reader has (tp#2775, `Machine.phone`, only sites in
  ``agent_login_sms.SMS_SITES``) is submitted at most once per run: a fill
  call without a clear answer counts as submitted. Albert is asked to type
  it only when the run says why, never while the site may still verify.
* safari.py's free text (page text, candidates, error messages) is never
  stored or printed: only fixed codes, validated hosts and booleans leave.
* safari.py is the fixed mac-services path (``DEFAULT_SAFARI_PY``: the
  mac-services checkout from the code-root registry at its fixed home path,
  else the legacy vault path; see ``repo_resolver``); neither
  ``$SAFARI_PY_BIN``, ``XDG_CONFIG_HOME`` nor ``PATH`` can redirect a
  credential step outside a pytest run (``PYTEST_CURRENT_TEST``).

Headless Notion (tp#1633, Albert 2026-11-03): Notion's mail-code step may also
run in the shared Chromium (``browser.py login notion -M``) — no Safari
window, no focus loss, and NOT behind `interactive_gate`, so it also runs
while Albert is away. Notion only; every other recipe stays attended-only.
The same rules hold there: the trigger and the code submit run at most once
per run, a failure after the submit quarantines notion, only a NEW,
DKIM-signed code mail addressed to the expected e-mail counts, and himalaya
runs with `NOTION_MAIL_ENV` (a dead EPFL grant stops instead of opening a
browser). browser.py drives a Playwright page with the function forms
`EMAIL_FILL_FN` / `CODE_FILL_FN` (the values travel as the evaluate
argument, never in the script text).
"""

from __future__ import annotations

# One module for the whole Safari side (recipes, runner, gate, detector, mail
# codes, step machine): they share one contract and are tested together.
# pylint: disable=too-many-lines
import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from email.utils import getaddresses
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import repo_resolver
from agent_login_state import state_dir
from broker.attended import (
    IDLE_MAX_S,
    Run,
    attended,
    console_state,
    idle_seconds,
)

if TYPE_CHECKING:
    from agent_login_sms import PhoneSms

SAFARI_PY_ENV = "SAFARI_PY_BIN"
# mac-services' bin/safari.py (`repos path mac-services`); `pinned`: the registry at
# its fixed home path, so no environment variable can redirect it.
DEFAULT_SAFARI_PY = (
    repo_resolver.repo_dir("mac-services", "home/mac-services", pinned=True)
    / "bin/safari.py"
)
# Local, private (0600, outside the public repo): per site the vault item when
# its name is ambiguous in Albert's own vault, the Google account to pick, the
# expected account an import must prove, the himalaya mailbox, and whether the
# Notion server probe was verified live (L0).
OVERRIDE_FILE = Path.home() / ".config" / "agent-login" / "safari-logins.json"
OVERRIDE_STR_KEYS = frozenset(
    {
        "item",
        "account",
        "expected_email",
        "expected_team_id",
        "expected_tenant_id",
        "expected_user_id",
        "expected_workspace_id",
        "mailbox",
    }
)
OVERRIDE_BOOL_KEYS = frozenset({"notion_probe_verified"})
SCHEDULED_ENV = "AGENT_LOGIN_SCHEDULED"
# Tests (conftest) pin the safari.py feature set: a comma list, or "none".
FEATURES_ENV = "AGENT_LOGIN_SAFARI_FEATURES"

# What any Safari-DRIVING run needs from safari.py (its `--capabilities`):
# a new window addressed by its id, the in-page host check, the clipboard
# clear on SIGTERM.
BASE_FEATURES = frozenset(
    {
        "open",
        "tabs",
        "eval",
        "handle",
        "new_window",
        "close",
        "expect_host",
        "sigterm_clear",
    }
)
STEP_FEATURES = {
    "user": "user_only",
    "login": "login",
    "otp": "otp",
    "click": "click",
    "account": "account_pick",
    "mail_code": "click",
    "magic_link": "click",  # tp#1644 B16: e-mail, trigger, then an eval
}
# tp#1644 B12: the safari.py options that name a fill step's fields (`Step.fields`).
FIELD_OPTS = frozenset({"--user-field", "--pass-field", "--otp-field"})
# Steps that send a credential, an SSO choice or a code: at most once per run;
# a failure after one quarantines the site.
CREDENTIAL_KINDS = frozenset(
    {"user", "login", "otp", "account", "mail_code", "magic_link"}
)
# tp#1644 B16: the steps that read Albert's mailbox (a code, or a magic link
# opened in the login window) — the shared cooldown, the baseline, the mail env.
MAIL_KINDS = frozenset({"mail_code", "magic_link"})
# tp#1644: of those, the steps that send more than the e-mail address — an
# Albert wait that runs out after the e-mail step alone quarantines nothing.
SECRET_KINDS = CREDENTIAL_KINDS - {"user"}
# Steps whose secret travels through the clipboard (safari.py -L / -O).
CLIPBOARD_KINDS = frozenset({"user", "login", "otp"})

POLL_S = 3.0
MAX_POLLS = 40  # ~2 min of page reads, plus the steps' own waits
IDLE_POLLS = 4  # this many reads with nothing to do = stuck
# tp#1643: after the code submit, a page still showing the code field waits
# this long for the sentinel (mirrors the headless sidebar wait)
POST_SUBMIT_S = 30.0
# Outcome.stuck: the fixed reasons a run ended `recipe_stuck`
STUCK_REASONS = frozenset(
    {
        "no_step_for_host",
        "step_conditions_unmet",
        "page_unreadable",
        "code_field",
        "after_submit",
        "max_polls",  # tp#1644: MAX_POLLS page reads, none ended the run
        # tp#1644 B19: safari.py refused the self-submitting code page's
        # fill (exit 2) BEFORE the code went in — nothing was typed there
        "code_not_filled",
    }
)
# tp#1644 Outcome.moved: why a run ended `safari_tab_moved` — the listing was
# no list, the login window held another tab count than one, or its one tab
# was on no https host of the recipe (Slack's /ssb/redirect desktop hand-off
# left both 2026-11 runs there without saying where)
MOVED_REASONS = frozenset({"no_listing", "tab_count", "off_recipe_host"})
# tp#1644 Outcome.moved_to: a plain path word / a URL scheme word (moved_hint)
_PLAIN_SEGMENT = re.compile(r"^[A-Za-z][A-Za-z_.-]{0,31}$")
_SCHEME_WORD = re.compile(r"^[a-z][a-z0-9+.-]{0,15}$")
# tp#1644 Outcome.failed_op: the safari.py operation whose failure ended a run
# (`click` also covers a mail-code trigger click, `eval` a fill in the page)
FAILED_OPS = frozenset(
    {"open", "tabs", "user", "login", "otp", "click", "account", "eval", "close"}
)
# tp#1928 Outcome.failed_flag: the safari.py flag the failed call ran with
# (its argv's first word; a `user` step runs `--login … --user-only`)
SAFARI_FLAGS = frozenset(
    {"--open", "--tabs", "--login", "--otp", "--click", "--eval", "--close"}
)
MAIL_WAIT_S = 180.0
MAIL_POLL_S = 5.0
# The himalaya environment of the headless Notion path: a dead EPFL grant
# raises in epfl_oauth.py instead of opening a browser sign-in (focus loss).
NOTION_MAIL_ENV = {"SDSC_EMAIL_NO_AUTO_AUTH": "1"}
# safari.py's worst case per call (its defaults): the vault lock (60 s), the
# vault search (10 s) and two copies (menu 3 s + clipboard 5 s each), the
# TOTP window (6 s), the page wait (`--wait`, 20 s), the submit enable (3 s)
# and its reaction (5 s) — about 125 s. On a slow Mac each of its AppleScript
# calls takes up to 30 s before safari.py gives up itself (tp#2775: a `--login`
# took 205 s, an `--open` 80 s, `--status` makes up to four calls): the limits
# lie above that, so safari.py ends on its own terms and says why.
WAIT_S = 20
CREDENTIAL_TIMEOUT_S = 300.0
ACTION_TIMEOUT_S = 150.0  # status / open / click / eval / tabs / close
TERM_GRACE_S = 8.0  # SIGTERM → SIGKILL (safari.py's signal path takes ~6 s)

HOST_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"
)
_OTP_FIELD = (
    'input[autocomplete="one-time-code"],input[name="code"],input[name="otp"],'
    'input[inputmode="numeric"]'
)
# `~=`: autocomplete is a token list (Galaxus: "username webauthn").
_USER_FIELD = (
    'input[type="email"],input[autocomplete~="username"],input[name="username"],'
    'input[name="email"]'
)
_PASSWORD = 'input[type="password"]'
# A form that shows BOTH fields (a one-page login; Safari supports `:has`).
# The detector does NOT evaluate this as a plain selector: a step whose `when`
# is ONE_PAGE_FORM runs only when one visible form holds a VISIBLE password
# field AND a VISIBLE user field. Auth0's identifier page carries a hidden
# password-manager helper (`input[type=password]`, no name, not rendered) in
# the same form as the e-mail field — that page is not one-page (tutti, L2).
ONE_PAGE_FORM = (
    'form:has(input[type="password"]):has(input[type="email"],'
    'input[autocomplete~="username"],input[name="username"],input[name="email"])'
)
# The Google account chooser lists accounts as [data-identifier] rows; the
# password page shows the chosen account as a chip with the same attribute —
# never "pick" there.
GOOGLE_CHOOSER = "[data-identifier]"


@dataclass(frozen=True)
class Step:  # pylint: disable=too-many-instance-attributes
    """One step of a recipe; it runs when the tab is on `host` and `when` is
    visible and `unless` is not (empty `when` = always).

    `trigger` is the button that STARTS something (a click step's target, the
    mail-code step's "send me a code"); `submit` the button that SENDS what
    was filled (password, TOTP, the mail code)."""

    kind: str  # user | login | otp | click | account | mail_code | magic_link
    host: str
    trigger: str = ""
    submit: str = ""
    when: str = ""
    unless: str = ""
    no_user: bool = False  # login: the page shows the password field only
    # mail_code: the e-mail field filled with the expected address (from the
    # override file) before the trigger; the mail's senders, subjects, code.
    # magic_link (tp#1644 B16): the same, `code_re` matching the LINK — it is
    # opened in the login window (never argv, never printed).
    email_field: str = ""
    senders: tuple[str, ...] = ()
    code_re: str = ""
    subjects: tuple[str, ...] = ()
    # A page that does not offer this step's element (safari.py refuses, exit
    # 2, before anything is copied) skips the step instead of stopping the run.
    optional: bool = False
    # tp#1644: a step kind that must have run first (a TOTP step only after
    # the password step, never before).
    after: str = ""
    # tp#1644 B12: the fields this step fills, as (safari.py option, CSS
    # selector) pairs (`FIELD_OPTS`; none = safari.py's default fields).
    fields: tuple[tuple[str, str], ...] = ()
    # tp#1644: a post-login prompt click's words for its prompt — a click
    # that ran says one ▶ line naming it ('' = silent; a prompt that did not
    # show says nothing).
    prompt: str = ""
    # tp#1644 B15: a safari.py feature this step needs beyond its kind's
    # (`STEP_FEATURES`): CSCS's code split into one-digit boxes needs
    # `split_otp` — an older safari.py would fill one box after the password
    # was sent ('' = none).
    needs: str = ""
    # tp#1644 B19: an otp step on a page that submits itself once the code
    # is in (CSCS's six boxes): safari.py fills without `--submit` (a click
    # next to the page's own submit could send the code twice); a fill that
    # answered — ok, or exit 1 with the code in the page (the page went on
    # under safari.py's second fill call) — counts as submitted: the run
    # waits for the sentinel (`POST_SUBMIT_S`), never types it again.
    self_submits: bool = False


@dataclass(frozen=True)
class SiteStop:
    """tp#1644: a site's own Albert stop (a push / passkey / SMS page the
    generic detector does not name): `text` (a JS regex, case-insensitive)
    on the page text, only after a step of kind `after` ran ('' = any time),
    on a page of shape `page` (``fieldless`` = no password / user / code
    field, ``code`` = a code field, ``any``); the run ends with `code`
    (its `stop_rc`). `wait_s` > 0 (tp#1644): the run first waits that long
    in the same window for Albert to approve (read-only polls, nothing
    typed) and goes on when the page moves on; past it, `code`."""

    code: str
    text: str
    after: str = ""
    page: str = "fieldless"  # fieldless | code | any
    wait_s: float = 0.0


@dataclass(frozen=True)
class AlbertWait:
    """tp#1644: after a step of kind `after` ran, a page where no step runs
    (and no stop shows) is Albert's turn — a passkey / Touch ID sheet over
    a loader, a push to approve. The run waits up to `seconds` (read-only
    polls, nothing typed, the window kept open) and goes on when the page
    moves on; past it, `code` (its `stop_rc`) with the window left open.
    `what` names his action in the one line the wait prints."""

    after: str
    seconds: float
    code: str
    what: str


# The action a site stop's wait names (`SiteStop.wait_s`), by its code.
WAIT_WHAT = {
    "needs_albert_push": "push approval",
    "needs_albert_hardware_key": "passkey / Touch ID",
    "needs_albert_sms": "SMS code",
}


def _waits_for(stop: SiteStop | None, flag: str) -> bool:
    """tp#2761: the page's site stop `stop` is a WAIT for the very challenge
    the generic page flag `flag` names (myVisana's SMS code): the run waits
    for Albert there instead of ending at the flag."""
    return stop is not None and stop.wait_s > 0 and stop.code == f"needs_albert_{flag}"


@dataclass(frozen=True)
class Recipe:  # pylint: disable=too-many-instance-attributes
    """How an agent logs SITE in in Safari. For a broker-backed site the start
    page, the success sentinel and the vault item come from the broker
    listing (``login_url``, ``logged_in_selector``, ``name``) unless set here."""

    site: str
    hosts: tuple[str, ...]  # every host the login tab may be on
    sentinel_host: str
    steps: tuple[Step, ...] = ()
    start_url: str = ""
    sentinel: str = ""
    broker: bool = True
    import_after: bool = True  # False: Safari-only use (Ricardo)
    identity: str = ""  # built-in import's account proof (browser.py)
    stops: tuple[SiteStop, ...] = ()  # tp#1644: the site's own Albert stops
    albert_wait: AlbertWait | None = None  # tp#1644: None = stuck as before
    # tp#1644 B14: further hosts whose page proves the session with the same
    # sentinel (SWITCHengines: the OIDC callback lands on admin.switch.ch)
    proof_hosts: tuple[str, ...] = ()

    def features(self) -> frozenset[str]:
        """safari.py features this recipe needs."""
        kinds = {STEP_FEATURES[s.kind] for s in self.steps}
        return BASE_FEATURES | kinds | {s.needs for s in self.steps if s.needs}

    def proves_on(self, host: str) -> bool:
        """The sentinel counts on `host`: the sentinel host or a proof host."""
        return host == self.sentinel_host or host in self.proof_hosts


def _two_step(idp: str, *, user_submit: str, pass_submit: str) -> tuple[Step, ...]:
    """Username page, then password page (the IdP asks for the e-mail first)."""
    return (
        Step("user", idp, submit=user_submit, when=_USER_FIELD, unless=_PASSWORD),
        Step("login", idp, submit=pass_submit, when=_PASSWORD, no_user=True),
    )


def _one_or_two_step(
    idp: str, *, user_submit: str, pass_submit: str, one_page_submit: str = ""
) -> tuple[Step, ...]:
    """A page with both fields (one-page, its button `one_page_submit`,
    default `pass_submit`), else the two-step pages."""
    return (
        Step("login", idp, submit=one_page_submit or pass_submit, when=ONE_PAGE_FORM),
        *_two_step(idp, user_submit=user_submit, pass_submit=pass_submit),
    )


def _google(host: str, trigger: str, *, optional: bool = False) -> tuple[Step, ...]:
    """ "Continue with Google" on `host`, then the account chooser (optional:
    Google skips it with one account; never on the password page, whose
    account chip carries the same attribute) and the consent "Continue"."""
    return (
        Step("click", host, trigger=trigger, optional=optional),
        Step(
            "account",
            "accounts.google.com",
            when=GOOGLE_CHOOSER,
            unless=_PASSWORD,
            optional=True,
        ),
        Step(
            "click",
            "accounts.google.com",
            trigger="Continue",
            when="button",
            unless=_PASSWORD,
            optional=True,
        ),
    )


# tp#2144, Microsoft Entra ID (login.microsoftonline.com). UNVERIFIED (no L2
# read in Albert's Safari: it holds a live session): the Authenticator
# approval page (number matching or a plain approve) and the sign-in pages
# (e-mail, account picker, password, "Stay signed in?"), English / German /
# French. The sign-in stop's page heading stands on its own line.
M365_PUSH_RE = (
    r"Approve sign.?in request|Enter the number shown|Open your Authenticator app"
    r"|Anmeldeanforderung genehmigen|angezeigte Zahl ein"
    r"|Approuver la demande de connexion|Entrez le nombre affich"
)
M365_SIGNIN_RE = (
    r"Pick an account|Enter password|Stay signed in\?"
    r"|Konto ausw(ä|ae)hlen|Kennwort eingeben|Angemeldet bleiben\?"
    r"|Choisir un compte|Entrer le mot de passe|Rester connect(é|e)"
    r"|(^|\n)\s*(Sign in|Anmelden|Connexion)\s*(\n|$)"
)
# Albert's sign-in + MFA in the same window (one wait for both stops).
M365_WAIT_S = 180.0


# Labels are UNVERIFIED unless a comment says L2 read them in Albert's
# Safari; a wrong one only stops the run (`recipe_stuck`) — safari.py clicks
# exactly one visible match or nothing.
# tp#1644 B8: the six Safari-cookie recipes start on their `-s` landing page
# (the listing's `check_url`) with the listing's `logged_in_selector` as
# sentinel — the one the broker proves with — so a live session ends ok
# with zero steps.
RECIPES: dict[str, Recipe] = {
    # L2 (2026-10-13): id.galaxus.eu shows ONE form with a visible
    # emailOrUsername field (autocomplete "username webauthn"), a visible
    # password field and the submit "Weiter". The two-step fallback's labels
    # are unverified.
    "galaxus-de": Recipe(
        "galaxus-de",
        ("www.galaxus.de", "id.galaxus.eu"),
        "www.galaxus.de",
        _one_or_two_step(
            "id.galaxus.eu",
            user_submit="Weiter",
            pass_submit="Anmelden",
            one_page_submit="Weiter",
        ),
        start_url="https://www.galaxus.de/de/orders",
        sentinel='[data-testid="customer-account-button"]',
    ),
    # Same Digitec Galaxus ID software as id.galaxus.eu; UNVERIFIED (L2:
    # Albert is logged in, the IdP redirected to the shop).
    "galaxus": Recipe(
        "galaxus",
        ("www.galaxus.ch", "id.digitecgalaxus.ch"),
        "www.galaxus.ch",
        _one_or_two_step(
            "id.digitecgalaxus.ch",
            user_submit="Weiter",
            pass_submit="Anmelden",
            one_page_submit="Weiter",
        ),
        start_url="https://www.galaxus.ch/de/orders",
        sentinel='[data-testid="customer-account-button"]',
    ),
    # UNVERIFIED (L2: logged in, auth.anibis.ch redirected to the shop). Same
    # Auth0 Universal Login as tutti: expect a captcha there too.
    "anibis": Recipe(
        "anibis",
        ("www.anibis.ch", "auth.anibis.ch"),
        "www.anibis.ch",
        _one_or_two_step(
            "auth.anibis.ch", user_submit="Continuer", pass_submit="Se connecter"
        ),
        start_url="https://www.anibis.ch/fr/myads/active",
        sentinel='input[data-testid="myads-searchbox"]',
    ),
    # L2 (2026-10-13): Auth0 identifier page, submit "Einloggen" (plus an
    # aria-hidden decoy with the same label) and an Auth0 captcha that blocks
    # the submit — the detector stops on it (needs_albert_captcha). The
    # password page was never reached: "Anmelden" is UNVERIFIED.
    "tutti": Recipe(
        "tutti",
        ("www.tutti.ch", "auth.tutti.ch"),
        "www.tutti.ch",
        _one_or_two_step(
            "auth.tutti.ch", user_submit="Einloggen", pass_submit="Anmelden"
        ),
        start_url="https://www.tutti.ch/de/myads/active",
        sentinel='input[data-testid="myads-searchbox"]',
    ),
    # UNVERIFIED (L2: logged in, the IdP redirected to the shop).
    "kleinanzeigen": Recipe(
        "kleinanzeigen",
        ("www.kleinanzeigen.de", "login.kleinanzeigen.de"),
        "www.kleinanzeigen.de",
        _one_or_two_step(
            "login.kleinanzeigen.de", user_submit="Weiter", pass_submit="Einloggen"
        ),
        start_url="https://www.kleinanzeigen.de/m-meine-anzeigen.html",
        # read only (a visible logout link = logged in); never clicked
        sentinel="a#user-logout",
    ),
    # Cloudflare blocks the automated browser on Ricardo: agents work in
    # Safari itself, so the recipe only logs Safari in (no import).
    # Labels UNVERIFIED (L2: logged in, the IdP redirected to the shop).
    "ricardo": Recipe(
        "ricardo",
        ("www.ricardo.ch", "login.ricardo.ch"),
        "www.ricardo.ch",
        _one_or_two_step(
            "login.ricardo.ch", user_submit="Weiter", pass_submit="Anmelden"
        ),
        start_url="https://www.ricardo.ch/de/my-ricardo/saved/articles/",
        sentinel='button[title="Nachrichten"]',
        import_after=False,
    ),
    "openai": Recipe(
        "openai",
        ("chatgpt.com", "auth.openai.com", "accounts.google.com"),
        "chatgpt.com",
        _google("auth.openai.com", "Continue with Google"),
        start_url="https://chatgpt.com/auth/login",
        sentinel='[data-testid="accounts-profile-button"]',
        broker=False,
        identity="openai",
    ),
    # Google first; a sign-in page without the Google button falls through to
    # the e-mail code (the optional click is refused: nothing was sent).
    # L2 (2026-11-04, tp#1644 B7): the sign-in page shows the buttons
    # "Google" (data-qa base_google_login_button), "Microsoft", "Apple" and
    # the e-mail form's submit "Sign in with email" (labels are exact).
    "slack": Recipe(
        "slack",
        (
            "swiss-data-science.slack.com",
            "app.slack.com",
            "slack.com",
            "accounts.google.com",
        ),
        "app.slack.com",
        (
            *_google("swiss-data-science.slack.com", "Google", optional=True),
            Step(
                "mail_code",
                "swiss-data-science.slack.com",
                trigger="Sign in with email",
                when='input[type="email"]',
                email_field='input[type="email"]',
                senders=("no-reply@slack.com", "feedback@slack.com"),
                code_re=r"\b[A-Z0-9]{3}-[A-Z0-9]{3}\b",
                subjects=("confirmation code", "Bestätigungscode"),
            ),
        ),
        start_url="https://swiss-data-science.slack.com/",
        # L2 (B7): the logged-in client's sidebar is data-qa "channel-sidebar"
        # (hyphen); "channel_sidebar" never matched, so a login ended stuck
        sentinel='[data-qa="channel-sidebar"]',
        broker=False,
        identity="slack",
    ),
    # The e-mail code: the expected address, "Continue" (trigger), the code
    # from the mailbox, "Continue with login code" (submit).
    "notion": Recipe(
        "notion",
        ("www.notion.so", "notion.so", "app.notion.com"),
        "app.notion.com",
        (
            # L2 (2026-11-03): the login page is app.notion.com/login
            # (www.notion.so/login redirects there); one visible
            # input[type=email], one div[role=button] "Continue".
            Step(
                "mail_code",
                "app.notion.com",
                trigger="Continue",
                submit="Continue with login code",
                when='input[type="email"]',
                email_field='input[type="email"]',
                # The login code mail comes from updates.notion.so/.com (DKIM
                # d= that same host); mail.notion.so kept for older mail.
                senders=(
                    "notify@updates.notion.com",
                    "notify@updates.notion.so",
                    "notify@mail.notion.so",
                ),
                # The code stands alone on its own line: six digits (older
                # mail) or six mixed-case letters (since 2026-07).
                code_re=r"(?m)^[ \t]*([A-Za-z0-9]{6})[ \t]*$",
                subjects=("login code", "Anmeldecode"),
            ),
        ),
        start_url="https://app.notion.com/login",
        sentinel=".notion-sidebar, .notion-sidebar-switcher",
        broker=False,
        identity="notion",
    ),
    # EPFL Microsoft 365 / Teams (tp#2144). No step: nothing is typed — the
    # EPFL password is not in the vault and the MFA is Albert's. A Safari
    # holding Entra's "Stay signed in" session lands on Teams by SSO (the
    # sentinel ends the run, then the import); a sign-in page or the
    # Authenticator page waits for Albert in the same window, then ends
    # needs-Albert (exit 4).
    "m365": Recipe(
        "m365",
        ("teams.cloud.microsoft", "teams.microsoft.com", "login.microsoftonline.com"),
        "teams.cloud.microsoft",
        (),
        start_url="https://teams.cloud.microsoft/",
        # L2 (2026-11-16): the account avatar in Teams' title bar, read in
        # the logged-in shared Chromium (not yet in Albert's Safari)
        sentinel='[data-tid="me-control-avatar-trigger"]',
        broker=False,
        identity="m365",
        stops=(
            SiteStop("needs_albert_push", M365_PUSH_RE, page="any", wait_s=M365_WAIT_S),
            SiteStop(
                "needs_albert_login", M365_SIGNIN_RE, page="any", wait_s=M365_WAIT_S
            ),
        ),
    ),
}
# claude.ai: no Safari — its login is the automated magic link in the shared
# browser (`browser.py login anthropic`, ANTHROPIC_LOGIN_EMAIL); agent-login
# routes to it.
MAGIC_LINK_SITES = frozenset(
    {"anthropic", "anthropic-private", "console", "console-private"}
)

# tp#1644 B16: claude.ai / the Claude Console in Albert's SAFARI (`-L SITE -s`;
# `-L SITE` alone stays the shared browser's magic link above). The link is
# requested IN the Safari login window (the e-mail field + "Continue with
# email", browser.py's `_claude_fill_email_and_continue` labels) and opened in
# THAT window by an `--eval` file (`location.assign`, 0600) — never on a
# command line, never printed. So the route works whether or not the link is
# bound to the browser that asked for it (B17's canary shows which). The link
# carries its credential in the fragment, `#<token>:<base64 e-mail>`; the
# mail's sender domain is DMARC p=reject (browser.py `_ANTHROPIC_LOGIN_MAIL_
# SENDERS_DEFAULT`, its subjects `_CLAUDE_SUBJECT_HINTS`). One cookie scope
# holds ONE account: the work and the private site share it (agent-login's
# `SAFARI_ACCOUNT_GROUPS`); the identity read (`CLAUDE_IDENTITY_JS`) names
# which one Safari holds. UNVERIFIED (B17 reads them in Albert's Safari): both
# sentinels; the Console's e-mail page labels (the same Anthropic login SPA).
CLAUDE_LINK_RE = r"https://claude\.ai/magic-link#[A-Za-z0-9:+/=_-]+"
CONSOLE_LINK_RE = r"https://platform\.claude\.com/magic-link#[A-Za-z0-9:+/=_-]+"
ANTHROPIC_MAIL_SENDERS = ("mail.anthropic.com",)
_EMAIL_FIELD = 'input[type="email"]'


def _magic_link_step(host: str, link_re: str, subjects: tuple[str, ...]) -> Step:
    """The one step of an Anthropic magic-link recipe on `host`."""
    return Step(
        "magic_link",
        host,
        trigger="Continue with email",
        when=_EMAIL_FIELD,
        email_field=_EMAIL_FIELD,
        senders=ANTHROPIC_MAIL_SENDERS,
        code_re=link_re,
        subjects=subjects,
    )


def _claude_recipe(site: str) -> Recipe:
    return Recipe(
        site,
        ("claude.ai",),
        "claude.ai",
        (
            _magic_link_step(
                "claude.ai",
                CLAUDE_LINK_RE,
                ("secure link to Claude.ai", "log in to Claude.ai"),
            ),
        ),
        start_url="https://claude.ai/new",
        sentinel='[data-testid="user-menu-button"]',  # UNVERIFIED (B17)
        broker=False,
        import_after=False,  # the shared Chromium has its own magic link
    )


def _console_recipe(site: str) -> Recipe:
    return Recipe(
        site,
        ("platform.claude.com", "console.anthropic.com"),
        "platform.claude.com",
        (
            _magic_link_step(
                "platform.claude.com",
                CONSOLE_LINK_RE,
                ("secure link to the Claude Console",),
            ),
        ),
        start_url="https://platform.claude.com/settings/billing",
        sentinel='a[href="/settings/billing"]',  # UNVERIFIED (B17)
        broker=False,
        import_after=False,
    )


MAGIC_LINK_RECIPES: dict[str, Recipe] = {
    "anthropic": _claude_recipe("anthropic"),
    "anthropic-private": _claude_recipe("anthropic-private"),
    "console": _console_recipe("console"),
    "console-private": _console_recipe("console-private"),
}


def magic_link_email(link: str, link_re: str) -> str:
    """The account a magic link names (`#<token>:<base64 e-mail>`), lower
    case; '' when the link is not a full `link_re` match or the part does not
    decode to exactly one address (browser.py `_magic_link_email`)."""
    if not link or not re.fullmatch(link_re, link):
        return ""
    frag = link.partition("#")[2]
    if ":" not in frag:
        return ""
    b64 = frag.rsplit(":", 1)[1].rstrip("=").replace("-", "+").replace("_", "/")
    if not b64:
        return ""
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
        addr = raw.decode("utf-8").strip().lower()
    except (binascii.Error, ValueError):
        return ""
    if addr.count("@") != 1 or not addr.isprintable() or " " in addr:
        return ""
    local, _, dom = addr.partition("@")
    return addr if local and dom else ""


# tp#1644 B16: the in-Safari account read of claude.ai / the Console — the
# site's own `/api/account` (agent_login_claude's `_CLAUDE_ACCOUNT_JS`),
# compared IN the page with the expected and the other known address; only
# the verdict leaves the page (`match` / `other` = Albert's other account /
# `mismatch` = a third one / `logged_out` / `unknown`), never an address.
# Run through identity_start_js / identity_read_js (safari.py cannot await).
CLAUDE_IDENTITY_JS = r"""(P) => fetch("/api/account", { credentials: "same-origin" })
  .then((r) => {
    if (r.status === 401 || r.status === 403) return { state: "logged_out" };
    if (!r.ok) return { state: "unknown" };
    return r.json().then((a) => {
      const e = String((a && a.email_address) || "").trim().toLowerCase();
      if (!e) return { state: "unknown" };
      if (e === P.want) return { state: "match" };
      return { state: P.others.includes(e) ? "other" : "mismatch" };
    });
  })
  .catch(() => ({ state: "unknown" }))"""


# ---------------------------------------------------------------------------
# broker-backed Safari recipes (tp#1644 B10): listing row + hand-written labels
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BrokerLabels:  # pylint: disable=too-many-instance-attributes
    """What a read-only probe of the site's login page in Albert's Safari
    found (never guessed): the form's shape, the submit labels, the TOTP
    page's submit ('' = no TOTP page), the IdP host ('' = the first fill
    origin's host), the label of the listing `pre_click` element, and a
    sentinel for a listing row without one. The `*_when` / `*_unless`
    overrides replace the generic field selectors of a step; the `*_field`
    selectors name the field safari.py fills (tp#1644 B12, '' = its
    default). `post_clicks`: (label, when-selector) pairs of optional
    prompts after the password step ("Trust this browser?" → "Not now";
    zoho-desk alone answers "Trust", Albert's exception of 2026-11-09),
    each a click step on `idp` that runs only where its selector shows,
    after a step of kind `post_after` ("login"; "user" where a passkey can
    stand in for the password). `albert_wait`: the recipe's wait for Albert
    (`AlbertWait`, None = none)."""

    shape: str  # "one_page" | "two_step"
    pass_submit: str
    user_submit: str = ""  # two_step: the e-mail page's button
    otp_submit: str = ""
    idp: str = ""
    pre_click_label: str = ""
    sentinel: str = ""
    user_when: str = ""
    user_unless: str = ""
    pass_when: str = ""
    otp_when: str = ""
    user_field: str = ""
    pass_field: str = ""
    otp_field: str = ""
    post_clicks: tuple[tuple[str, str], ...] = ()
    post_after: str = "login"
    albert_wait: AlbertWait | None = None
    # tp#1644 B15: the TOTP page splits the code into one-digit boxes (the
    # code step needs safari.py's `split_otp`)
    otp_split: bool = False
    # tp#1644 B19: the code page submits itself once the code is in (CSCS):
    # the code step fills without `--submit` (`Step.self_submits`)
    otp_self_submits: bool = False


BROKER_SHAPES = frozenset({"one_page", "two_step"})
# tp#1644: the post-click selectors' prompt titles (the ▶ line after a click;
# an unlisted selector says "a post-login prompt").
POST_CLICK_PROMPTS: dict[str, str] = {
    ".trustbrowser_ui .trustbtn": "Trust this browser?",
}
# tp#1644 B13, Zoho (accounts.zoho.eu, read 2026-11-09 from the logged-out
# sign-in page's markup and its signinnew.js; Albert's Safari and the shared
# Chromium both held a live session, so no rendered identifier page): the
# step-2 password field sits pre-rendered in `#password_container.zeroheight`
# (height 0, overflow hidden — the detector's vis() counts it visible). Zoho
# drops `zeroheight` when the password step shows and adds it back for the
# TOTP / push pages, so this selector is the password step only; a
# passkey-first lookup hides the field's `.textbox_div` instead (no fill).
ZOHO_PASSWORD = '#password_container:not(.zeroheight) input[type="password"]'
ZOHO_WAIT_S = 90.0  # Albert's Touch ID / OneAuth approval (tp#1644)
# tp#1644 B15, CSCS (auth.cscs.ch, Keycloak theme `cscs-v2`; the login page
# read live in Albert's Safari 2026-11-12, the code page from the theme's
# public bundle KcPage-*.js, component for login-otp.ftl). Re-read
# 2026-11-17 after the keep-alive stalled on it (heading "Two-Factor
# Authentication", label "One-Time Code", button "Verify Code", one form
# without an id, fields: text): six visible `input[type=text]
# [inputmode=numeric]` boxes WITHOUT a maxlength, `aria-label` "Digit 1" ..
# "Digit 6" (the first also `autocomplete=one-time-code`), plus a hidden
# `#otp` its script keeps in sync. The `maxlength=1` boxes of the first read
# belong to the theme's OTHER code pages (the TOTP set-up page "Set Up
# Two-Factor Authentication", the "Verification Code" page) — that selector
# never matched this one. The page SUBMITS ITSELF once all six boxes hold a
# digit (its effect calls `form.requestSubmit()`); "Verify Code" stays
# disabled until then and while it verifies. The `when` names the boxes by
# their own labels, never the hidden field.
CSCS_CODE_BOXES = 'input[inputmode="numeric"][aria-label^="Digit "]'
# The portal (Waldur, portal.cscs.ch): the header's user-menu toggle holds
# the user's avatar (`.symbol-label`: initials or picture) when logged in, an
# `.image-placeholder` for a guest (Layout-*.js `UserMenuToggle`, Avatar-*.js,
# Image-*.js: both user avatars are `.symbol-circle > .symbol-label`). The
# second alternative holds when the toggle's aria-label is translated. A
# logged-out /profile/ never renders the header (straight to Keycloak).
# Confirmed live in Albert's Safari on /profile/ after the 2026-11-12 login:
# both alternatives match once, the guest placeholder is absent.
# tp#1644, 2026-11-18: the portal's new (Tailwind) header no longer has
# `.symbol-label`: the logged-in User menu toggle holds a `span.avatar`
# (initials fallback inside). Read live in Albert's logged-in Safari on
# /profile/: the third alternative matches once, the first two none, no
# `.image-placeholder` in the toggle (excluded all the same: a guest's).
# The old two stay for the old header.
CSCS_SENTINEL = (
    'button[aria-label="User menu"] .symbol-label,'
    "button .symbol-circle > .symbol-label,"
    'button[aria-label="User menu"]:not(:has(.image-placeholder)) .avatar'
)
# site → its labels from B11 / B13's read-only probe. No labels entry → no
# route (❌), never a guessed label.
BROKER_SAFARI_LABELS: dict[str, BrokerLabels] = {
    # One page: `#username` (type text, name username, no autocomplete) and
    # `#password`, button "Sign in"; then the six-box code page (above). The
    # anonymous /profile/ falls through to /api-auth/default/init/ →
    # auth.cscs.ch (a Kerberos 401 page that posts itself on). No SMS / push /
    # passkey / CAPTCHA up to the code page. The listing has no sentinel.
    # The code page submits itself on the sixth digit: the code step clicks
    # nothing (`otp_self_submits`).
    "cscs": BrokerLabels(
        "one_page",
        pass_submit="Sign in",
        otp_submit="Verify Code",
        idp="auth.cscs.ch",
        sentinel=CSCS_SENTINEL,
        otp_when=CSCS_CODE_BOXES,
        otp_split=True,
        otp_self_submits=True,
    ),
    # `#login_id` (autocomplete "webauthn username email", type text):
    # safari.py's default user field misses it. One `#nextbtn` reads "Next"
    # on the e-mail page and "Sign in" on the password page. No TOTP step:
    # Zoho's `#mfa_totp` is a split-digit widget, unproven with safari.py -O
    # (a TOTP page ends `step_conditions_unmet`, nothing typed). The post-login
    # prompt "Trust this browser?" (`.trustbrowser_ui`, display:none until
    # shown) is answered "Trust" — Albert's decision 2026-11-09 (tp#1644), the
    # one exception to the never-trust-a-device rule (docs/AGENTS_REFERENCE.md).
    # "Review your account details" → "Remind me later" is NOT clicked: that
    # page was not readable (its control is a span/link per the broker's
    # page_state.py, which safari.py --click may not match).
    "zoho-desk": BrokerLabels(
        "two_step",
        pass_submit="Sign in",
        user_submit="Next",
        user_when="#login_id",
        user_unless=ZOHO_PASSWORD,
        pass_when=ZOHO_PASSWORD,
        user_field="#login_id",
        pass_field="#password",
        post_clicks=(("Trust", ".trustbrowser_ui .trustbtn"),),
        # tp#1644: Albert's account is passkey-first — after the e-mail Zoho
        # shows a loader under Safari's own Touch ID sheet (no wording, no
        # field): the run waits there for his touch (or a OneAuth approval),
        # window open, then answers "Trust" and lands. The passkey path never
        # runs the password step, so the prompt counts after the e-mail step.
        post_after="user",
        albert_wait=AlbertWait(
            "user",
            ZOHO_WAIT_S,
            "needs_albert_hardware_key",
            "Touch ID / OneAuth approval",
        ),
    ),
    # tp#1644 B11: the self-hosted logins, read live (read-only, background
    # tabs) in Albert's logged-out Safari 2026-11-18. Each is ONE visible
    # form with the user field (name / autocomplete username, NPM type
    # email) and the password; the label is the submit's rendered text
    # (komga's Vuetify button renders upper-case). No CAPTCHA, no Access
    # interstitial on these hosts. An unlabelled extra button inside a form
    # (calibre, portainer, stirling: the eye toggle) never matches a label.
    "aurral": BrokerLabels("one_page", pass_submit="Sign in"),
    "calibre": BrokerLabels("one_page", pass_submit="Login"),
    "kavita-admin": BrokerLabels("one_page", pass_submit="Sign in"),
    "komga": BrokerLabels("one_page", pass_submit="SIGN IN"),
    # Nginx Proxy Manager: "Sign in"; its two-factor page (the Login chunk of
    # both installs' frontend, read 2026-11-18: input name "code",
    # autocomplete one-time-code, buttons "Cancel" type=button and "Verify"
    # type=submit) shows only for an account with 2FA on — the code step
    # runs only after the password and only where that field shows.
    "npm-nixos": BrokerLabels("one_page", pass_submit="Sign in", otp_submit="Verify"),
    "npm-raspi": BrokerLabels("one_page", pass_submit="Sign in", otp_submit="Verify"),
    "portainer-ds218": BrokerLabels("one_page", pass_submit="Login"),
    "qbittorrent": BrokerLabels("one_page", pass_submit="Login"),
    "stirling": BrokerLabels("one_page", pass_submit="Login"),
    # tp#3205 B1: Syncthing's GUI (syncthing.dom42.space), read live
    # (read-only, background tab) in Albert's logged-out Safari 2026-12-07:
    # ONE visible form "Authentication Required" with `#user` (type text,
    # name user, autocomplete username), `#password` (autocomplete
    # current-password), a "Stay logged in" checkbox (left alone) and the
    # submit "Log In" (type submit). No CAPTCHA, no Access interstitial, no
    # TOTP page.
    "syncthing-nixos": BrokerLabels("one_page", pass_submit="Log In"),
    # tp#3205 B5: Jellyfin's web client (jellyfin.dom42.space), read live
    # (read-only, background tab) in Albert's Safari 2026-12-07 through the
    # system PAC (B4: no Cloudflare Access on the way), on /web/#/login:
    # "Please sign in" with a user tile, a visible "Manual Login"
    # (`.btnManual`, the listing's pre_click) and "Forgot Password"; the
    # `form.manualLoginForm` stays hidden until "Manual Login" is clicked. It
    # holds `#txtManualName` (type text, no name, autocomplete username),
    # `#txtManualPassword` (autocomplete current-password), a "remember me"
    # checkbox (left alone), the submit "Sign In" and a cancel button. The
    # fields are named by id, pinned to the manual form. No CAPTCHA, no
    # TOTP page.
    "jellyfin": BrokerLabels(
        "one_page",
        pass_submit="Sign In",
        pre_click_label="Manual Login",
        user_field="#txtManualName",
        pass_field="#txtManualPassword",
    ),
    # tp#3205 B3: WeLib (welib.gl/account; welib.org redirects there), read
    # live (read-only, background tab) in Albert's Safari 2026-12-07 after
    # the agent logged it out (Albert's go-ahead): "Log in / Register - WeLib"
    # shows TWO visible forms. Register (`/account/register`: `#reg_email`,
    # `#nickname`, `#reg_password` autocomplete password, a consent checkbox,
    # "Register") and Log in (`/account/`, POST: `#email` type email,
    # autocomplete email; `#password` autocomplete current-password; submit
    # "Log in"). The fields are named by id, pinned to the login form. No
    # CAPTCHA, no shadow DOM, no TOTP page.
    "welib": BrokerLabels(
        "one_page",
        pass_submit="Log in",
        user_field="#email",
        pass_field="#password",
    ),
    # tp#2761, myVisana (my.visana.ch, Ergon Airlock IAM login app), read
    # live in Albert's logged-out Safari 2026-11-26 (German UI): ONE form on
    # my.visana.ch/auth-ui/…/web-login/password with `#username` (name
    # username, autocomplete username: the Versichertennummer) and
    # `#password` (autocomplete current-password), submit "Anmelden" (plus
    # unlabelled icon buttons). No CAPTCHA. The second factor is an SMS code
    # (no TOTP for private customers): `VISANA_SMS_RE` below waits for
    # Albert to type it in the same window.
    "visana": BrokerLabels("one_page", pass_submit="Anmelden"),
}

# tp#1644 B12: the sites' own Albert stops. Each regex names the challenge
# page's own wording (a request SENT / a wait for the device), never a login
# page's offer ("Sign in with a passkey", "Use GitHub Mobile"); the `after`
# step and the page shape keep it off the login form itself.
# Zoho: the OneAuth push after the password. `any` page (B13): Zoho re-adds
# the concealed `#password_container.zeroheight` on its MFA pages, so the
# detector may count a password field there; the wait wording decides. The
# B13 alternatives are Zoho's own strings (signin page i18n, 2026-11-09):
# "Accept the push notification in OneAuth to sign in", "… you received on
# OneAuth to verify", "Use Touch ID / Face ID in OneAuth to sign in".
ZOHO_PUSH_RE = (
    r"sent[^\n]{0,60}(push )?notification[^\n]{0,60}OneAuth"
    r"|OneAuth[^\n]{0,60}(approve|push notification)"
    r"|approve[^\n]{0,60}(push|notification|request)[^\n]{0,60}OneAuth"
    r"|accept the push notification[^\n]{0,60}OneAuth"
    r"|(touch|face) id in OneAuth"
)
# ... and the passkey it asks for right after the e-mail lookup. `any` page:
# Zoho keeps the concealed password field in the DOM (the detector may count
# it visible), so the wait wording itself is the condition.
ZOHO_PASSKEY_RE = (
    r"(waiting for|verifying|authenticating with) (your |the )?passkey\b"
    r"|passkey\b[^\n]{0,80}(touch id|face id|follow the (browser|on-?screen)"
    r"|your browser.s (prompt|instructions))"
)
# GitHub: the GitHub Mobile sign-in request; the webauthn passkey page.
GITHUB_MOBILE_RE = (
    r"sent[^\n]{0,60}(sign-?in request|notification)[^\n]{0,60}GitHub Mobile"
    r"|GitHub Mobile[^\n]{0,80}(sign-?in request|enter the (digits|number))"
)
# never "Sign in with a passkey" (the login page) / "Use your passkey" (the
# TOTP page's other options): the webauthn page's own wait wording only
GITHUB_PASSKEY_RE = (
    r"waiting for input from browser interaction"
    r"|when you are ready to authenticate"
    r"|authenticate with (a |your )?passkey\b"
)
# Infomaniak: an SMS code SENT (a code page; "receive a code by SMS instead"
# is an offer, no stop) and the Infomaniak app's push (fieldless).
INFOMANIAK_SMS_RE = (
    r"(sent|envoy(é|e)|gesendet)[^\n]{0,60}\bSMS\b"
    r"|\bSMS\b[^\n]{0,40}(sent|envoy(é|e)|gesendet)"
    r"|code[^\n]{0,40}(sent|envoy(é|e)|gesendet)[^\n]{0,30}\+\d[\d *•x]{5,}"
)
INFOMANIAK_PUSH_RE = (
    r"(notification|request|demande)[^\n]{0,80}(sent|envoy(é|e)|gesendet)"
    r"[^\n]{0,80}(app|application|appareil|device|Gerät)"
    r"|(confirm|validate|approve|confirmez|validez|approuvez|bestätige)[^\n]{0,60}"
    r"(on|from|in|sur|depuis|dans|in der) (the |your |votre |l.|deiner )?"
    r"(Infomaniak )?(app|application|appareil|device)\b"
)
# Smartsheet: a code page that names the code mail (no code mail sender is
# known to this route: never sent, never read).
SMARTSHEET_MAIL_RE = (
    r"(sent|emailed)[^\n]{0,60}code[^\n]{0,60}(e-?mail|inbox)"
    r"|(sent|emailed)[^\n]{0,30}(a |the )?([0-9]-digit |one-time |verification "
    r"|login |security )*code\b"
    r"|check your (e-?mail|inbox)"
    r"|enter the code (we|that was) (sent|emailed)"
)
# tp#2761, myVisana (Airlock IAM): the SMS-code page (`iamAuthMtan`, code
# field `#otp`) and the phone-number choice before it, in the login app's
# own strings (assets/airlock/i18n/{de,fr,it}.json, read 2026-11-26):
# "Anmeldung mit SMS-Code" / "Wir haben den SMS-Code an Ihre
# Mobiltelefonnummer … gesendet", "Auswahl Mobiltelefonnummer" (button "SMS
# senden"); French / Italian alike. The password page says none of them.
VISANA_SMS_RE = (
    r"Anmeldung mit SMS-Code|SMS-Code an Ihre Mobiltelefonnummer"
    r"|Auswahl Mobiltelefonnummer"
    r"|Inscription avec code SMS|code SMS (à|a) votre num(é|e)ro"
    r"|S(é|e)lection du num(é|e)ro de t(é|e)l(é|e)phone portable"
    r"|Login con codice SMS|inviato il codice SMS"
    r"|Selezione del numero di cellulare"
)
# When the run cannot fill the code itself (tp#2775), Albert reads the SMS on
# his phone and types it (the text can take a minute or two, says the page).
VISANA_SMS_WAIT_S = 240.0
# tp#2775: the phone's code in the login window (`Machine.phone`).
SMS_STOP = "needs_albert_sms"
SMS_FIRST_WAIT_S = 30.0  # after the password, before Safari is read again
SMS_FILL_TRIES = 3  # fills that found no SMS page / field: nothing typed
SMS_GRACE_READS = 2  # with POST_SUBMIT_S: page reads before Albert is asked
SMS_FIELD = f"#otp,{_OTP_FIELD}"
# site → the button that sends its code
SMS_SUBMIT = {"visana": "Anmelden"}
_TYPE_IT = "Albert, please type the SMS code in Safari"
# Why Albert is asked: PhoneSms' words, the fill's answers (`_sms_fill`) and
# `refused` (the SMS page is still there after the grace period).
SMS_ASK = {
    "no_adb": f"adb is missing on this Mac: {_TYPE_IT}",
    "unreachable": f"the Pixel is not reachable: {_TYPE_IT}",
    "unreadable": f"the SMS on the Pixel cannot be read: {_TYPE_IT}",
    "no_sms": f"no new SMS on the Pixel yet: {_TYPE_IT}",
    "no_code": f"the new SMS on the Pixel holds no clear code: {_TYPE_IT}",
    "page": f"the page was not ready for the code: {_TYPE_IT}",
    "field": f"the code field was not found: {_TYPE_IT}",
    "stick": f"the field did not keep the code: {_TYPE_IT}",
    "typed": "the code field is already filled in: Albert, please finish the login",
    "unclicked": "code filled: Albert, please press Anmelden",
    "refused": "code not accepted: Albert, please check the field and type the code",
}
# site → its own Albert stops (push / passkey / SMS pages, B12).
BROKER_SAFARI_STOPS: dict[str, tuple[SiteStop, ...]] = {
    "zoho-desk": (
        # both wait for Albert's approval in the same window first (tp#1644)
        SiteStop("needs_albert_push", ZOHO_PUSH_RE, "login", "any", ZOHO_WAIT_S),
        SiteStop(
            "needs_albert_hardware_key", ZOHO_PASSKEY_RE, "user", "any", ZOHO_WAIT_S
        ),
    ),
    "github": (
        SiteStop("needs_albert_push", GITHUB_MOBILE_RE, after="login"),
        SiteStop("needs_albert_hardware_key", GITHUB_PASSKEY_RE, after="login"),
    ),
    "infomaniak": (
        SiteStop("needs_albert_sms", INFOMANIAK_SMS_RE, "login", "code"),
        SiteStop("needs_albert_push", INFOMANIAK_PUSH_RE, after="login"),
    ),
    "smartsheet": (SiteStop("email_code_unwired", SMARTSHEET_MAIL_RE, page="code"),),
    # tp#2761: the run waits for the SMS code instead of ending at the generic
    # `sms` page flag; it comes from the phone (tp#2775), else Albert types it
    "visana": (
        SiteStop("needs_albert_sms", VISANA_SMS_RE, "login", "any", VISANA_SMS_WAIT_S),
    ),
}


def _fields(*pairs: tuple[str, str]) -> tuple[tuple[str, str], ...]:
    """The (option, selector) pairs whose selector the labels set."""
    return tuple((opt, sel) for opt, sel in pairs if sel)


def _prompt_words(when: str) -> str:
    """The ▶ line's words for a post-click on `when`: its quoted prompt
    title (`POST_CLICK_PROMPTS`), else "a post-login prompt"."""
    title = POST_CLICK_PROMPTS.get(when)
    return f'"{title}"' if title else "a post-login prompt"


def _broker_steps(labels: BrokerLabels, idp: str, pre_click: str) -> tuple[Step, ...]:
    """The login steps of `labels` on `idp`: the pre-click (a click step on
    its label, only where the listing's element shows and no password
    field), the one-page or two-step form, then the TOTP page — only after
    the password step —, then the optional post-login prompt clicks."""
    user = ("--user-field", labels.user_field)
    password = ("--pass-field", labels.pass_field)
    steps: list[Step] = []
    if pre_click:
        steps.append(
            Step(
                "click",
                idp,
                trigger=labels.pre_click_label,
                when=pre_click,
                unless=_PASSWORD,
                optional=True,
            )
        )
    if labels.shape == "one_page":
        steps.append(
            Step(
                "login",
                idp,
                submit=labels.pass_submit,
                when=labels.pass_when or ONE_PAGE_FORM,
                fields=_fields(user, password),
            )
        )
    else:
        steps += [
            Step(
                "user",
                idp,
                submit=labels.user_submit,
                when=labels.user_when or _USER_FIELD,
                unless=labels.user_unless or _PASSWORD,
                fields=_fields(user),
            ),
            Step(
                "login",
                idp,
                submit=labels.pass_submit,
                when=labels.pass_when or _PASSWORD,
                no_user=True,
                after="user",
                fields=_fields(password),
            ),
        ]
    if labels.otp_submit:
        steps.append(
            Step(
                "otp",
                idp,
                submit=labels.otp_submit,
                when=labels.otp_when or _OTP_FIELD,
                after="login",
                fields=_fields(("--otp-field", labels.otp_field)),
                needs="split_otp" if labels.otp_split else "",
                self_submits=labels.otp_self_submits,
            )
        )
    steps += [
        Step(
            "click",
            idp,
            trigger=label,
            when=when,
            after=labels.post_after,
            optional=True,
            prompt=_prompt_words(when),
        )
        for label, when in labels.post_clicks
    ]
    return tuple(steps)


def broker_recipe(
    row: dict[str, Any], labels: BrokerLabels, stops: tuple[SiteStop, ...] = ()
) -> Recipe | None:
    """The Safari recipe of a broker listing `row` with its probe `labels`
    (None: not a Safari-fillable login, or labels that do not fit it).
    hosts = the fill origins + the check_url and login_url hosts; the start
    page and sentinel host = the check_url's (a live session lands on the
    sentinel at once); Safari-only (no import); the identity = the site
    when the row names one."""
    site = str(row.get("site") or "")
    if not site or row.get("safari_fill") is not True:
        return None
    if row.get("refused") or row.get("fill_only") is True:
        return None
    check = safe_host(row.get("check_url"))
    origins = [safe_host(o) for o in row.get("fill_origins") or ()]
    if not check or "" in origins or labels.shape not in BROKER_SHAPES:
        return None
    # a prompt click names its label AND where it shows
    clicks_ok = all(label and when for label, when in labels.post_clicks)
    if (
        not clicks_ok
        or not labels.pass_submit
        or (labels.shape == "two_step" and not labels.user_submit)
    ):
        return None
    named = [*origins, check, safe_host(row.get("login_url"))]
    hosts = tuple(dict.fromkeys(h for h in named if h))
    idp = labels.idp or (origins[0] if origins else "")
    pre_click = str(row.get("pre_click") or "")
    if idp not in hosts or (pre_click and not labels.pre_click_label):
        return None
    return Recipe(
        site=site,
        hosts=hosts,
        sentinel_host=check,
        steps=_broker_steps(labels, idp, pre_click),
        start_url=str(row.get("check_url")),
        sentinel=labels.sentinel,
        broker=True,
        import_after=False,
        identity=site if row.get("identity") else "",
        stops=stops,
        albert_wait=labels.albert_wait,
    )


# ---------------------------------------------------------------------------
# SSO-click portals (tp#1644 B14): edu-ID's route first, then one click
# ---------------------------------------------------------------------------

EDUID_IDP_HOST = "login.eduid.ch"


@dataclass(frozen=True)
class SsoPortal:
    """A portal whose whole login is ONE click on its edu-ID button, run in
    Safari after the `eduid` route proved (or logged in) the IdP session
    (bin/browser.py `EduidPortal`). `form` = the sign-in form the click step
    needs (its `when`); `sentinel` = a positive logged-in proof read from
    code ('' = none known); `proof_hosts` = further hosts that page may land
    on (the OIDC callback's)."""

    host: str
    start_url: str
    form: str
    sentinel: str = ""
    proof_hosts: tuple[str, ...] = ()


@dataclass(frozen=True)
class SsoLabels:
    """What B15's read-only probe found on the portal's sign-in page: the
    edu-ID button's label, and a sentinel where code knows none."""

    trigger: str
    sentinel: str = ""


# bin/browser.py: both portals' /auth/login carries ONE form that POSTs to
# /auth/openid_connect_eduid_ch (EduidPortal). The anonymous root of
# cloud.switch.ch renders that form with HTTP 200, the engines root answers
# 302 to /auth/login: the start page is the root (a live session shows the
# portal itself; /auth/login would read as a login page either way).
EDUID_SSO_FORM = 'form[action="/auth/openid_connect_eduid_ch"]'
SSO_PORTALS: dict[str, SsoPortal] = {
    # no positive logged-in proof in code (browser.py proves by the form's
    # absence): the sentinel comes from B15's read
    "switch": SsoPortal("cloud.switch.ch", "https://cloud.switch.ch/", EDUID_SSO_FORM),
    # SWITCH_ENGINES_SENTINEL (verified 2026-11-09 in the shared Chromium);
    # the callback lands on admin.switch.ch (same navbar, same session)
    "switch-engines": SsoPortal(
        "engines.admin.switch.ch",
        "https://engines.admin.switch.ch/",
        EDUID_SSO_FORM,
        'a.dropdown-item[href$="/auth/logout"]',
        ("admin.switch.ch",),
    ),
}
# site → its button label from B15's probe. No entry → no recipe (❌), never
# a guessed label.
SSO_SAFARI_LABELS: dict[str, SsoLabels] = {}


def sso_recipe(site: str) -> Recipe | None:
    """`site`'s SSO-click recipe (None without a portal, a label or a
    sentinel): the one click on the edu-ID button where the sign-in form
    shows and no password field does — nothing is ever typed on the portal
    or on login.eduid.ch (a login form there ends the run stuck). Safari-only
    (no import: the shared Chromium has its own SSO click)."""
    portal = SSO_PORTALS.get(site)
    labels = SSO_SAFARI_LABELS.get(site)
    if portal is None or labels is None or not labels.trigger:
        return None
    sentinel = labels.sentinel or portal.sentinel
    if not sentinel:
        return None
    return Recipe(
        site=site,
        hosts=(portal.host, *portal.proof_hosts, EDUID_IDP_HOST),
        sentinel_host=portal.host,
        steps=(
            Step(
                "click",
                portal.host,
                trigger=labels.trigger,
                when=portal.form,
                unless=_PASSWORD,
            ),
        ),
        start_url=portal.start_url,
        sentinel=sentinel,
        broker=False,
        import_after=False,
        proof_hosts=portal.proof_hosts,
    )


# ---------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------

NEEDS_ALBERT_RC = 4
BUSY_RC = 75
ENV_RC = 3


@dataclass
class Outcome:  # pylint: disable=too-many-instance-attributes
    """How a Safari run ended: exit code, fixed phase/code, whether a
    credential step ran (→ quarantine on failure), the steps that ran."""

    rc: int
    code: str
    credential: bool = False
    steps: list[str] = field(default_factory=list)
    phase: str = "safari-source"
    # a window this run opened may still be open (its id was not returned)
    window_left: bool = False
    # tp#1644: an Albert wait ran out — the login window stays open on
    # purpose (his Touch ID sheet / approval may still be pending there)
    window_open: bool = False
    # the used login-code mail moved out of INBOX: ok / failed / skipped
    # ("" = no mail code was used); fixed vocabulary, never mail content
    mail_archived: str = ""
    # tp#1643: why a `recipe_stuck` ended (STUCK_REASONS, "" = not stuck)
    # and the tab host it ended on (a host from the recipe, never a URL)
    stuck: str = ""
    stuck_host: str = ""
    # tp#1644: why a `safari_tab_moved` ended (MOVED_REASONS, "" = not
    # moved) and where the tab was (`moved_hint`: https host + plain path
    # words, `<scheme>:` for any other URL, `<n> tabs` for a tab count)
    moved: str = ""
    moved_to: str = ""
    # tp#1644: the safari.py operation whose failure ended the run
    # (FAILED_OPS, "" = none) and its exit code (None = none) — fixed words
    # and a number (its message: `safari_said` below, stderr only)
    failed_op: str = ""
    safari_rc: int | None = None
    # tp#1928: the safari.py flag that call ran with (SAFARI_FLAGS, "" =
    # none or not known)
    failed_flag: str = ""
    # tp#1644 B19: that call's own words (`safari_said`: redacted, one line)
    # — printed on stderr only, never recorded
    safari_said: str = ""
    # tp#1644: what a stuck page showed (`parse_shape`: its path, title,
    # headings, button labels, form ids, field types/ids, alert texts — never
    # a field value; "" = not read)
    page: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0


# ---------------------------------------------------------------------------
# the override file
# ---------------------------------------------------------------------------


class OverrideError(ValueError):
    """The override file exists but is not what it must be."""


def override_path() -> Path:
    """``$AGENT_LOGIN_SAFARI_OVERRIDES`` (tests), else ``OVERRIDE_FILE``."""
    env = os.environ.get("AGENT_LOGIN_SAFARI_OVERRIDES")
    return Path(env) if env else OVERRIDE_FILE


def load_overrides(path: Path | None = None) -> dict[str, dict[str, Any]]:
    """``{site: {key: value}}`` of the override file ({} when absent).

    Refused (OverrideError): not a regular 0600 file of this user, not a JSON
    object of objects, an unknown key, a value of the wrong type."""
    path = path or override_path()
    try:
        st = path.lstat()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise OverrideError(f"{path}: unreadable") from exc
    if not path.is_file() or path.is_symlink():
        raise OverrideError(f"{path}: not a regular file")
    if st.st_mode & 0o077 or st.st_uid != os.getuid():
        raise OverrideError(f"{path}: must be 0600 and yours")
    data = json_object_text(path)
    if data is None:
        raise OverrideError(f"{path}: not a JSON object")
    return {str(site): _clean_entry(path, site, entry) for site, entry in data.items()}


def _clean_entry(path: Path, site: object, entry: object) -> dict[str, Any]:
    """One site's entry of the override file, validated (OverrideError)."""
    if not isinstance(entry, dict):
        raise OverrideError(f"{path}: {site!r} is not an object")
    bad = set(entry) - OVERRIDE_STR_KEYS - OVERRIDE_BOOL_KEYS
    if bad:
        raise OverrideError(f"{path}: unknown key(s) {sorted(bad)}")
    clean: dict[str, Any] = {}
    for key, value in entry.items():
        if key in OVERRIDE_BOOL_KEYS:
            if not isinstance(value, bool):
                raise OverrideError(f"{path}: {key} must be true or false")
            clean[key] = value
        elif isinstance(value, str) and value.strip():
            clean[key] = value.strip()
        else:
            raise OverrideError(f"{path}: {key} must be a non-empty string")
    return clean


def json_object_text(path: Path) -> dict | None:
    """The JSON object in `path` (None: unreadable or not an object)."""
    try:
        return json_object(path.read_text(encoding="utf-8"))
    except OSError:
        return None


# ---------------------------------------------------------------------------
# safari.py: the runner, its capabilities
# ---------------------------------------------------------------------------


def in_test_mode() -> bool:
    """True only inside a pytest run (``PYTEST_CURRENT_TEST`` set) — the one
    place the safari.py path and its feature set may be overridden."""
    return bool(os.environ.get("PYTEST_CURRENT_TEST"))


def safari_py_bin() -> str | None:
    """safari.py: mac-services' bin (``DEFAULT_SAFARI_PY``); None if it is not
    an executable file (the caller stops loudly: ``safari_py_missing``).
    ``$SAFARI_PY_BIN`` and a PATH lookup are honoured ONLY in `in_test_mode`:
    an agent's credential step never runs an executable chosen by its
    environment."""
    cands: tuple[str | None, ...] = (
        (os.environ.get(SAFARI_PY_ENV), shutil.which("safari.py"))
        if in_test_mode()
        else ()
    )
    for cand in (*cands, str(DEFAULT_SAFARI_PY)):
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    return None


@dataclass
class Reply:
    """One safari.py call: its exit code and the parsed JSON object (`data`;
    {} when there was none). `error` is safari.py's message — classified by
    `error_code`, never stored; a failed step prints it only through
    `safari_said` (tp#1644 B19, redacted). `stderr`: what safari.py wrote
    there (argparse refusals, warnings; tail only), same rule. `killed`: it
    overstayed its budget and was terminated."""

    rc: int
    data: dict[str, Any]
    error: str = ""
    killed: bool = False
    stderr: str = ""


SAFARI_SAID_MAX = 400  # chars of a failed call's message on stderr
# tp#1644 B19: a digit run that could be a code (TOTP / mail code: 4-10) or
# any longer number — masked in `safari_said`
_DIGIT_RUN = re.compile(r"\d{4,}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


def safari_said(reply: Reply) -> str:
    """tp#1644 B19: a failed safari.py call's own words for stderr — its
    JSON `error` plus its stderr tail, one line, capped. Never a code: every
    run of 4+ digits is masked; never a password: safari.py takes every
    filled value out of its messages itself (`redacted`), and nothing here
    is stored (`_failed` keeps fixed words only)."""
    parts = [reply.error.strip(), reply.stderr.strip()]
    text = " | ".join(p for p in parts if p)
    text = _CONTROL.sub(" ", text)
    text = _DIGIT_RUN.sub("«digits»", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > SAFARI_SAID_MAX:
        text = text[: SAFARI_SAID_MAX - 1] + "…"
    return text


Runner = Callable[[list[str]], Reply]


def call_timeout(args: list[str]) -> float:
    """The budget of one safari.py call (by its mode, the first argument)."""
    return (
        CREDENTIAL_TIMEOUT_S
        if args[:1] in (["--login"], ["--otp"])
        else ACTION_TIMEOUT_S
    )


# tp#2775: when the current `run_budget` ends (time.monotonic; None = no budget).
_RUN_ENDS: list[float | None] = [None]


@contextlib.contextmanager
def run_budget(seconds: float) -> Iterator[None]:
    """Within the block `run_safari_py` starts a call only when its whole
    limit still fits into `seconds` (`_fits`): a scheduled run on a slow Mac
    ends in time, and no call is cut short for it."""
    before = _RUN_ENDS[0]
    _RUN_ENDS[0] = time.monotonic() + seconds
    try:
        yield
    finally:
        _RUN_ENDS[0] = before


def _fits(args: list[str]) -> bool:
    """`args` may start under the current `run_budget`. A password needs room
    for the page reads after it too; closing a tab of ours always runs."""
    ends = _RUN_ENDS[0]
    if ends is None or args[:1] in (["--close"], ["--close-tab"]):
        return True
    after = 2 * ACTION_TIMEOUT_S if args[:1] == ["--login"] else 0.0
    return time.monotonic() + call_timeout(args) + after <= ends


def _terminate(proc: subprocess.Popen) -> None:
    """SIGTERM safari.py's process group (it clears the clipboard on it),
    then SIGKILL after ``TERM_GRACE_S``."""
    for sig, wait in ((signal.SIGTERM, TERM_GRACE_S), (signal.SIGKILL, TERM_GRACE_S)):
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, sig)
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def run_safari_py(binary: str) -> Runner:
    """A Runner calling ``binary ARGS --json`` (stdout = one JSON object),
    in its own process group, bounded by `call_timeout`."""

    def call(args: list[str]) -> Reply:
        if not _fits(args):
            return Reply(ENV_RC, {}, "timed out: no time left in this run")
        try:
            proc = subprocess.Popen(  # pylint: disable=consider-using-with
                [binary, *args, "--json"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except OSError:
            return Reply(ENV_RC, {}, "safari.py could not be run")
        try:
            out, err = proc.communicate(timeout=call_timeout(args))
        except subprocess.TimeoutExpired:
            _terminate(proc)
            return Reply(1, {}, "timeout", killed=True)
        data = json_object(out or "{}") or {}
        return Reply(
            proc.returncode,
            data,
            str(data.get("error") or ""),
            stderr=(err or "")[-2000:],
        )

    return call


def clear_clipboard() -> None:
    """Empty the clipboard (`pbcopy` < nothing): after a killed safari.py
    whose credential step may have left a secret there."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(["pbcopy"], input="", text=True, timeout=10, check=False)


def interrupted(reply: Reply) -> bool:
    """safari.py did not end on its own terms: this process killed it, or it
    died of a signal nobody here sent (exit ≥ 128 through a shell, or a
    negative Popen code) — whatever it was doing MAY have been done."""
    return reply.killed or reply.rc >= 128 or reply.rc < 0


def too_slow(reply: Reply) -> bool:
    """tp#2775: safari.py ran into a time limit — ours (killed, or not
    started any more) or its own per AppleScript call ("osascript timed
    out", Apple Events' -1712). Says nothing about Safari or the login."""
    msg = reply.error.lower()
    return reply.rc != 0 and (reply.killed or "timed out" in msg or "(-1712)" in msg)


# safari.py -L / -O asks the login broker first; its JSON names the broker's
# answer ("broker": <code>). A refusal that ended the run -> our fixed code.
# no_item / not_enabled are absent on purpose: there safari.py fell back to the
# vault tab, and the vault tab's own failure decides.
BROKER_STOPS = {
    "broker_unavailable": "broker_unavailable",
    "leakcheck_unavailable": "broker_unavailable",
    "unattended": "broker_unattended",
    "rate_limited": "broker_rate_limited",
    "held": "held",
    "origin_violation": "broker_refused",
    "refused": "broker_refused",
    "ambiguous": "broker_refused",
    "bad_request": "broker_refused",
}
# Stops that end the run for now: retry later (exit ENV_RC); the agent's own
# fixes (vault_locked, broker_refused) and the rest end with exit 2.
RETRY_LATER = frozenset(
    {
        "safari_unavailable",
        "broker_unavailable",
        "broker_unattended",
        "broker_rate_limited",
        "held",
    }
)


def stop_rc(code: str) -> int:
    """The exit code of a run that stopped with `code`."""
    if code.startswith("needs_albert_"):
        return NEEDS_ALBERT_RC
    if code == "busy":
        return BUSY_RC
    if code in RETRY_LATER:
        return ENV_RC
    return 2


# One return per class of failure.
def error_code(reply: Reply) -> str:  # pylint: disable=too-many-return-statements
    """The fixed code of a failed safari.py call (by its exit code, the
    broker's answer in its JSON and the class of its message; the message
    itself is dropped)."""
    msg = reply.error.lower()
    if reply.killed:
        return "safari_timeout"
    if interrupted(reply):
        return "safari_signal"
    broker = reply.data.get("broker")
    if isinstance(broker, str) and broker in BROKER_STOPS:
        return BROKER_STOPS[broker]
    if msg.startswith("broker_unavailable"):
        return "broker_unavailable"
    if too_slow(reply):
        return "safari_timeout"
    if reply.rc == ENV_RC:
        if "lock / login screen" in msg or "unlock" in msg:
            return "vault_locked"
        if "no safari tab url contains" in msg and "vault" in msg:
            return "vault_locked"
        if "vault tab busy" in msg:
            return "busy"
        return "safari_unavailable"
    return "recipe_stuck"


_FEATURE_CACHE: dict[tuple[str, str], frozenset[str]] = {}
# safari.py --capabilities costs a Python start (~1-4 s) and its answer is a
# constant of the file: kept on disk per (path, inode, size, mtime) (tp#1963).
FEATURE_CACHE_FILE = "safari-features.json"


def _binary_key(binary: str) -> str:
    """Which safari.py file this is: path, inode, size, mtime ("" if gone)."""
    try:
        st = Path(binary).stat()
    except OSError:
        return ""
    return f"{binary}|{st.st_ino}|{st.st_size}|{st.st_mtime_ns}"


def _disk_features(key: str) -> frozenset[str] | None:
    """The stored feature set of the safari.py file `key`; None when absent."""
    try:
        data = json.loads((state_dir() / FEATURE_CACHE_FILE).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("key") != key:
        return None
    feats = data.get("features")
    if not isinstance(feats, list):
        return None
    if not feats or not all(isinstance(f, str) for f in feats):
        return None
    return frozenset(feats)


def _store_features(key: str, feats: frozenset[str]) -> None:
    """Keep a non-empty feature set on disk (0600, atomic); best effort."""
    if not feats or not key:
        return
    path = state_dir() / FEATURE_CACHE_FILE
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".safari-features.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"key": key, "features": sorted(feats)}, fh)
            os.replace(tmp, path)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def features(call: Runner) -> frozenset[str]:
    """safari.py's feature set (``--capabilities``); empty when it has none
    (an older safari.py: nothing is driven)."""
    reply = call(["--capabilities"])
    feats = reply.data.get("features") if reply.rc == 0 else None
    if isinstance(feats, list) and all(isinstance(f, str) for f in feats):
        return frozenset(feats)
    return frozenset()


def feature_stop(call: Runner, need: frozenset[str]) -> tuple[str, frozenset[str]]:
    """('', none) when safari.py has the features `need`; else the stop code
    and what is missing: `safari_timeout` when it did not answer in time
    (tp#2775), `safari_py_outdated` when its answer lacks them."""
    replies: list[Reply] = []

    def asked(args: list[str]) -> Reply:
        replies.append(call(args))
        return replies[-1]

    missing = need - features(asked)
    if not missing:
        return "", missing
    if any(too_slow(r) for r in replies):
        return "safari_timeout", missing
    return "safari_py_outdated", missing


def status_stop(call: Runner) -> str:
    """'' when Safari runs and takes JavaScript (`--status`); else
    `safari_unavailable`, or `safari_timeout` when the Mac was too slow to
    tell twice in a row (tp#2775: read-only, so one retry is safe)."""
    for _ in range(2):
        status = call(["--status"])
        if status.rc == 0 and status.data.get("javascript") is True:
            return ""
        if not too_slow(status):
            return "safari_unavailable"
    return "safari_timeout"


def available_features() -> frozenset[str]:
    """What the installed safari.py can do (cached per binary); no safari.py =
    nothing. ``$AGENT_LOGIN_SAFARI_FEATURES`` (a comma list or ``none``) is
    honoured ONLY inside a pytest run (``PYTEST_CURRENT_TEST`` set): outside
    tests nobody can fake a capability."""
    env = os.environ.get(FEATURES_ENV)
    if env is not None and in_test_mode():
        return frozenset(f for f in env.split(",") if f and f != "none")
    binary = safari_py_bin()
    if binary is None:
        return frozenset()
    disk_key = _binary_key(binary)
    key = (binary, disk_key)
    if key not in _FEATURE_CACHE:
        feats = _disk_features(disk_key) if disk_key else None
        if feats is None:
            feats = features(run_safari_py(binary))
            _store_features(disk_key, feats)
        _FEATURE_CACHE[key] = feats
    return _FEATURE_CACHE[key]


def missing_features(site: str, have: frozenset[str] | None = None) -> frozenset[str]:
    """The safari.py features `site`'s recipe needs and the installed one
    lacks (empty: `-L` can log Safari in for `site`)."""
    recipe = RECIPES.get(site)
    if recipe is None:
        return frozenset({"recipe"})
    have = available_features() if have is None else have
    return recipe.features() - have


# ---------------------------------------------------------------------------
# the interactive gate: never on an unattended Mac
# ---------------------------------------------------------------------------

# Moved to broker/attended.py (the broker's `safari_fill` gates on it too);
# re-exported here for the existing callers.
_Run = Run


def interactive_gate(run: _Run = subprocess.run) -> str | None:
    """None when a Safari login may run now; else the fixed reason code:
    ``scheduled`` (a LaunchAgent), ``console_locked``, ``not_on_console``,
    ``console_unknown``, ``albert_idle`` (no input for ``IDLE_MAX_S``) or
    ``idle_unknown``. Fail closed: unreadable = refused.

    What it proves: SOMEONE is at this unlocked Mac and used it within
    ``IDLE_MAX_S`` — so a push, a CAPTCHA or a window in Safari meets a person
    who can see it. It does NOT prove that Albert started this run (an agent
    in his session does); the explicit invocation is that part."""
    if scheduled():
        return "scheduled"
    return attended(os.getuid(), run)


def attended_gate(run: _Run = subprocess.run) -> str | None:
    """`interactive_gate` WITHOUT its ``scheduled`` refusal — ONLY for the
    Safari keep-alive (`agent-login.py -k`, tp#1644 B19: Albert's exemption
    of 2026-11-13, limited to `agent_login_keepalive.KEEPALIVE_SITES`). The
    console must be unlocked and used within ``IDLE_MAX_S``; fail closed."""
    return attended(os.getuid(), run)


# ---------------------------------------------------------------------------
# the page detector (booleans only)
# ---------------------------------------------------------------------------

DETECTOR_JS = r"""// agent-login:detector
(() => {
  const P = __PARAMS__;
  const vis = (e) => !!e && e.getClientRects().length > 0 &&
    getComputedStyle(e).visibility !== "hidden";
  const any = (sel) => {
    if (!sel) return false;
    try { return [...document.querySelectorAll(sel)].some(vis); }
    catch (err) { return false; }
  };
  const text = (document.body ? document.body.innerText : "").slice(0, 20000);
  const path = location.pathname.toLowerCase();
  const frames = [...document.querySelectorAll("iframe")].filter(vis);
  const big = (f) => { const r = f.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
  const src = (f) => String(f.src || "");
  const challengeFrame = (f) => big(f) && (
    /recaptcha\/(api2|enterprise)\/bframe/.test(src(f)) ||
    (/recaptcha\/(api2|enterprise)\/anchor/.test(src(f)) && !/size=invisible/.test(src(f))) ||
    /hcaptcha\.com/.test(src(f)) || /challenges\.cloudflare\.com/.test(src(f)) ||
    /arkoselabs|funcaptcha/.test(src(f)));
  // Auth0 Universal Login's own captcha widget (tutti: it blocks the submit;
  // only a rendered, non-trivial widget counts — never a hidden template).
  const auth0Captcha = [...document.querySelectorAll(
    "[data-captcha-provider],#ulp-auth0-v2-captcha")].some((e) => vis(e) && big(e));
  const captcha = frames.some(challengeFrame) || auth0Captcha ||
    any("#challenge-form,#cf-challenge-running");
  const password = any('input[type="password"]');
  const user = any(P.user);
  const code = any(P.otp);
  const fieldless = !password && !user && !code;
  // A second-factor page by its STRUCTURE (a challenge / verification route,
  // no form field), the text only names which kind: an offer on a login page
  // ("use a passkey") is never a stop.
  const challengePath = /challenge|mfa|2fa|two-?factor|verif|approv|webauthn|passkey/.test(path);
  const sms = code && /\bSMS\b|text message|Textnachricht|message texte/i.test(text);
  const push = fieldless && challengePath && /check your phone|approve (the )?sign.?in|tap yes|Pr(ü|ue)fe dein (Smartphone|Telefon|Handy)|Anmeldung best(ä|ae)tigen|v(é|e)rifiez votre t(é|e)l(é|e)phone/i.test(text);
  const hardware_key = fieldless && challengePath && /security key|Sicherheitsschl(ü|ue)ssel|cl(é|e) de s(é|e)curit(é|e)/i.test(text);
  const email_code = code && !sms && /e-?mail|inbox|Posteingang|courriel/i.test(text);
  // ONE visible form holding a VISIBLE password AND a VISIBLE user field (a
  // hidden password-manager helper input never makes a page one-page).
  const visIn = (root, sel) => {
    try { return [...root.querySelectorAll(sel)].some(vis); }
    catch (err) { return false; }
  };
  const onePage = () => [...document.querySelectorAll("form")].some(
    (f) => vis(f) && visIn(f, P.password) && visIn(f, P.user));
  const steps = (P.steps || []).map((s) => ({
    when: s.when ? (s.when === P.one_page ? onePage() : any(s.when)) : true,
    unless: s.unless ? any(s.unless) : false,
  }));
  const stops = (P.stops || []).map((re) => {
    try { return new RegExp(re, "i").test(text); }
    catch (err) { return false; }
  });
  return JSON.stringify({ captcha, sms, push, hardware_key, email_code,
    password, user, code, sentinel: any(P.sentinel), steps, stops });
})()
"""

PAGE_FLAGS = (
    "captcha",
    "sms",
    "push",
    "hardware_key",
    "email_code",
    "password",
    "user",
    "code",
    "sentinel",
)
# The page stops that are Albert's, in the order they are checked.
ALBERT_STOPS = ("captcha", "sms", "push", "hardware_key")
# tp#1644: Cloudflare Access's login host (`*.dom42.space` apps): a tab there
# is Albert's login (exit 4 `needs_albert_access`), not a moved tab.
ACCESS_HOST = "cloudflareaccess.com"


def detector_js(recipe: Recipe, sentinel: str) -> str:
    """The detector for `recipe` (parameters as one JSON literal)."""
    params = {
        "sentinel": sentinel,
        "user": _USER_FIELD,
        "password": _PASSWORD,
        "one_page": ONE_PAGE_FORM,
        "otp": _OTP_FIELD,
        "steps": [{"when": s.when, "unless": s.unless} for s in recipe.steps],
        "stops": [stop.text for stop in recipe.stops],
    }
    return DETECTOR_JS.replace("__PARAMS__", json.dumps(params))


# tp#1644: a stuck page's SHAPE for the report — the labels a recipe fix
# needs, never a field value (inputs give type/id/name only; text comes from
# headings, labels, buttons, alerts and the title, each trimmed).
SHAPE_JS = r"""// agent-login:shape
(() => {
  const vis = (e) => !!e && e.getClientRects().length > 0 &&
    getComputedStyle(e).visibility !== "hidden";
  const t = (s) => String(s || "").replace(/\s+/g, " ").trim().slice(0, 60);
  const all = (sel) => [...document.querySelectorAll(sel)].filter(vis);
  const uniq = (xs) => [...new Set(xs.filter((x) => x))].slice(0, 8);
  return JSON.stringify({
    path: location.pathname.slice(0, 80),
    title: t(document.title),
    headings: uniq(all("h1,h2,h3,legend,label").map((e) => t(e.innerText))),
    buttons: uniq(all('button,input[type="submit"],input[type="button"],a[role="button"],a[id]')
      .map((e) => t(e.tagName === "INPUT" ? e.getAttribute("value") : e.innerText))),
    forms: uniq(all("form").map((e) => t(e.id || e.getAttribute("name") || "(no id)"))),
    fields: uniq(all("input,select,textarea").map((e) =>
      t((e.getAttribute("type") || e.tagName.toLowerCase()) + (e.id ? "#" + e.id : "") +
        (e.getAttribute("name") ? "[" + e.getAttribute("name") + "]" : "")))),
    alerts: uniq(all('[role="alert"],.alert,.kc-feedback-text,[id^="input-error"],.pf-m-error')
      .map((e) => t(e.innerText))),
  });
})()
"""
SHAPE_KEYS = ("path", "title", "headings", "buttons", "forms", "fields", "alerts")
_SHAPE_DROP = re.compile(r"[^\w .,:;!?()'#\[\]/@+=*-]")


def _shape_text(value: str) -> str:
    """One shape string: no control or odd characters, at most 60 chars."""
    return _SHAPE_DROP.sub("", value)[:60].strip()


def parse_shape(raw: object) -> str:
    """The shape JS's answer as ONE line (``key: a | b; …``); '' for an
    answer that is not a JSON object."""
    data = json_object(raw)
    if data is None:
        return ""
    parts: list[str] = []
    for key in SHAPE_KEYS:
        value = data.get(key)
        items = value if isinstance(value, list) else [value]
        texts = [_shape_text(v) for v in items[:8] if isinstance(v, str)]
        texts = [x for x in texts if x]
        if texts:
            parts.append(f"{key}: {' | '.join(texts)}")
    return "; ".join(parts)


def parse_page(raw: object, n_steps: int, n_stops: int = 0) -> dict[str, Any] | None:
    """The detector's answer, validated against its closed schema (None:
    anything else — counted as an unreadable page, never trusted). A
    missing ``stops`` list reads as none only for a recipe without site
    stops (tp#1644)."""
    data = json_object(raw)
    steps = data.get("steps") if data else None
    if data is None or not isinstance(steps, list) or len(steps) != n_steps:
        return None
    stops = data.get("stops", [] if n_stops == 0 else None)
    if not isinstance(stops, list) or len(stops) != n_stops:
        return None
    if not all(isinstance(hit, bool) for hit in stops):
        return None
    if not all(isinstance(data.get(key), bool) for key in PAGE_FLAGS):
        return None
    pairs = [(s.get("when"), s.get("unless")) for s in steps if isinstance(s, dict)]
    if len(pairs) != n_steps or not all(
        isinstance(w, bool) and isinstance(u, bool) for w, u in pairs
    ):
        return None
    out: dict[str, Any] = {key: data[key] for key in PAGE_FLAGS}
    out["steps"] = pairs
    out["stops"] = list(stops)
    return out


def json_object(raw: object) -> dict | None:
    """`raw` parsed as ONE JSON object (None for anything else)."""
    with contextlib.suppress(TypeError, ValueError):
        data = json.loads(raw) if isinstance(raw, str) else None
        return data if isinstance(data, dict) else None
    return None


def safe_host(url: object) -> str:
    """The lower-case host of an https URL ('' for anything else)."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    return host if parts.scheme == "https" and HOST_RE.match(host) else ""


def moved_hint(url: object) -> str:
    """tp#1644: where a tab that left the recipe is, for the report — an
    https URL's host and path, a path segment that is not a plain word
    (ids, tokens, digits) as `*`; any other URL only its scheme
    (``slack:``), never the rest (a deep link carries a login token); ''
    when not even the scheme is a plain word."""
    text = str(url or "")
    host = safe_host(text)
    if host:
        path = urlsplit(text).path
        parts = [p if _PLAIN_SEGMENT.match(p) else "*" for p in path.split("/") if p]
        return (host + "/" + "/".join(parts))[:120]
    scheme = text.split(":", 1)[0].lower() if ":" in text else ""
    return f"{scheme}:" if _SCHEME_WORD.match(scheme) else ""


# ---------------------------------------------------------------------------
# mail codes (himalaya, the pattern of browser.py's magic-link reader)
# ---------------------------------------------------------------------------

# Every folder a login mail can sit in (a server rule archives some; Gmail
# keeps everything in All Mail). A folder the account lacks is skipped — but
# only when it was already missing for the baseline: a folder that answered
# then must answer later, or old and new mail cannot be told apart.
MAIL_FOLDERS = ("INBOX", "Archive", "[Gmail]/All Mail")
# Where a used code mail goes, first readable one wins: Gmail archives by
# leaving INBOX for All Mail; other accounts have an Archive folder.
ARCHIVE_FOLDERS = ("[Gmail]/All Mail", "Archive")


def _addrs(raw: object) -> tuple[str, list[str]]:
    """(state, lower-cased addresses) of a himalaya address field; state
    ``absent`` / ``valid`` / ``malformed`` (odd input never accepts)."""
    if raw is None or raw in ("", [], {}):
        return "absent", []
    out: list[str] = []
    for item in raw if isinstance(raw, list) else [raw]:
        got = _item_addrs(item)
        if got is None:
            return "malformed", []
        out += got
    return "valid", out


def _item_addrs(item: object) -> list[str] | None:
    """The lower-cased addresses of ONE himalaya address entry (``{"addr"}``
    or a display string), None when it is anything else or malformed."""
    if isinstance(item, dict):
        addr = item.get("addr")
        parsed = [addr.strip()] if isinstance(addr, str) else []
    elif isinstance(item, str):
        parsed = [a.strip() for _n, a in getaddresses([item])]
    else:
        parsed = []
    ok = bool(parsed) and all(a.count("@") == 1 for a in parsed)
    return [a.lower() for a in parsed] if ok else None


def sender_allowed(addr: str, allow: tuple[str, ...]) -> bool:
    """Exact address or exact domain — never a suffix match."""
    addr = (addr or "").strip().lower()
    if addr.count("@") != 1:
        return False
    dom = addr.partition("@")[2]
    return any(addr == a if "@" in a else dom == a for a in allow)


def split_message(text: str) -> tuple[list[tuple[str, str]], str]:
    """(headers, body) of `himalaya message read --header …` output: header
    lines (folded continuations joined) up to the first blank line."""
    headers: list[tuple[str, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines) and lines[i].strip():
        line = lines[i]
        if line[:1] in (" ", "\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, f"{value} {line.strip()}")
        elif ":" in line:
            name, _sep, value = line.partition(":")
            headers.append((name.strip().lower(), value.strip()))
        i += 1
    return headers, "\n".join(lines[i + 1 :])


def dkim_pass(headers: list[tuple[str, str]], sender: str) -> bool:
    """The TOPMOST ``Authentication-Results`` (the receiving server's) says
    ``dkim=pass`` for the sender's domain (or a parent of it)."""
    results = [v for n, v in headers if n == "authentication-results"]
    if not results:
        return False
    domain = sender.rpartition("@")[2].lower()
    for part in results[0].split(";"):
        part = part.strip().lower()
        if not part.startswith("dkim=pass"):
            continue
        m = re.search(r"header\.(?:d|i)=@?([a-z0-9.-]+)", part)
        signed = m.group(1).strip(".") if m else ""
        if signed and (domain == signed or domain.endswith("." + signed)):
            return True
    return False


@dataclass
class MailReader:
    """Reads codes from Albert's mailbox through himalaya (no secret leaves:
    a code is returned to the caller only)."""

    himalaya: str
    account: str | None = None
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run
    folders: tuple[str, ...] | None = None  # the baseline's readable folders
    # code -> (folder, id) of the mails it was read from, by the latest
    # scan (memory only; cleared once the code was used)
    sources: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    # extra environment for himalaya (e.g. `NOTION_MAIL_ENV`), on top of this
    # process's; None = inherit unchanged (the Safari path)
    env: dict[str, str] | None = None

    def _cmd(self, *args: str) -> str | None:
        argv = [self.himalaya, *args]
        if self.account:
            argv += ["-a", self.account]
        kw: dict[str, Any] = {}
        if self.env is not None:
            kw["env"] = {**os.environ, **self.env}
        try:
            res = self.run(
                argv, capture_output=True, text=True, timeout=30, check=False, **kw
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return res.stdout if res.returncode == 0 else None

    def _folder(self, folder: str) -> list[dict] | None:
        raw = self._cmd(
            "envelope", "list", "--folder", folder, "--page-size", "30", "-o", "json"
        )
        data = None
        with contextlib.suppress(TypeError, ValueError):
            data = json.loads(raw) if raw is not None else None
        return (
            [e for e in data if isinstance(e, dict)] if isinstance(data, list) else None
        )

    def envelopes(self) -> list[tuple[str, str, dict]] | None:
        """(folder, id, envelope) of the newest mails; None when a folder
        that must answer did not (or, the first time, none answered)."""
        out: list[tuple[str, str, dict]] = []
        answered: list[str] = []
        for folder in self.folders or MAIL_FOLDERS:
            envs = self._folder(folder)
            if envs is None:
                if self.folders is not None:
                    return None
                continue
            answered.append(folder)
            out += [(folder, str(e.get("id")), e) for e in envs]
        if self.folders is None:
            if not answered:
                return None
            self.folders = tuple(answered)
        return out

    def archive(self, code: str) -> str:
        """Move the INBOX mail(s) `code` was read from out of INBOX; best
        effort, ``ok`` / ``failed`` / ``skipped`` (no INBOX source — e.g. a
        server rule archived it already — or no archive folder)."""
        found, self.sources = self.sources.get(code, []), {}
        ids = sorted({i for f, i in found if f == "INBOX"})
        target = next((f for f in ARCHIVE_FOLDERS if f in (self.folders or ())), "")
        if not ids or not target:
            return "skipped"
        moved = self._cmd("message", "move", "--folder", "INBOX", target, *ids)
        return "ok" if moved is not None else "failed"

    def message(self, folder: str, msg_id: str) -> str | None:
        """The message with its Authentication-Results header, read without
        marking it seen."""
        return self._cmd(
            "message",
            "read",
            msg_id,
            "--folder",
            folder,
            "--preview",
            "--header",
            "Authentication-Results",
        )


def is_login_mail(env: dict, step: Step, expected_to: str = "") -> bool:
    """A login-code mail of `step`: its subject holds one of the recipe's
    login subjects, ONE sender on the allow-list, and (with `expected_to`)
    addressed to that account. Product mail from the same sender fails the
    subject test; anything malformed fails."""
    subject = env.get("subject")
    if not isinstance(subject, str) or not any(
        s.lower() in subject.lower() for s in step.subjects
    ):
        return False
    state, frm = _addrs(env.get("from"))
    if state != "valid" or len(frm) != 1 or not sender_allowed(frm[0], step.senders):
        return False
    if not expected_to:
        return True
    to_state, to = _addrs(env.get("to"))
    return to_state == "valid" and expected_to.lower() in to


@dataclass
class Baseline:
    """Keyed digests (per-run random key, memory only) of every code already
    in the mailbox's login mails BEFORE the trigger: a mail moved to Archive
    under a new id still carries an old code and stays excluded."""

    key: bytes
    digests: set[str]

    def digest(self, code: str) -> str:
        return hmac.new(self.key, code.encode(), hashlib.sha256).hexdigest()


def _codes(
    reader: MailReader, step: Step, expected_to: str, *, signed: bool
) -> list[str] | None:
    """Every code in the login mails of `step` (None: a mail was unreadable).
    `signed`: only mails whose topmost Authentication-Results says dkim=pass
    for the sender's domain count."""
    envs = reader.envelopes()
    reader.sources = {}
    if envs is None:
        return None
    out: list[str] = []
    for folder, msg_id, env in envs:
        if not is_login_mail(env, step, expected_to):
            continue
        text = reader.message(folder, msg_id)
        if text is None:
            return None
        headers, body = split_message(text)
        sender = _addrs(env.get("from"))[1][0]
        if signed and not dkim_pass(headers, sender):
            continue
        found = re.findall(step.code_re, body)
        for code in dict.fromkeys(found):
            reader.sources.setdefault(code, []).append((folder, msg_id))
        out += found
    return out


def mail_baseline(reader: MailReader, step: Step) -> Baseline | None:
    """The baseline BEFORE the code is triggered (sender- and subject-based,
    any recipient, signed or not); None when unreadable — then no code is
    ever taken."""
    codes = _codes(reader, step, "", signed=False)
    reader.sources = {}
    if codes is None:
        return None
    base = Baseline(secrets.token_bytes(32), set())
    base.digests = {base.digest(c) for c in codes}
    return base


def find_code(
    reader: MailReader, baseline: Baseline, step: Step, expected_to: str
) -> tuple[str | None, str]:
    """(code, '') when the NEW, DKIM-signed login mails (not in the baseline)
    addressed to `expected_to` hold exactly ONE distinct code, else (None,
    why): ``no_mail`` (wait), ``email_code`` (several codes) or
    ``mailbox_unreadable``."""
    codes = _codes(reader, step, expected_to, signed=True)
    if codes is None:
        return None, "mailbox_unreadable"
    new = {c for c in codes if baseline.digest(c) not in baseline.digests}
    if len(new) == 1:
        return next(iter(new)), ""
    return None, "email_code" if new else "no_mail"


EMAIL_FILL_JS = r"""// agent-login:email
(() => {
  const P = __PARAMS__;
  const vis = (e) => !!e && e.getClientRects().length > 0;
  const field = [...document.querySelectorAll(P.field)].find(vis);
  if (!field) return JSON.stringify({ ok: false, why: "field" });
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  set.call(field, P.email);
  for (const t of ["input", "change", "keyup"]) field.dispatchEvent(new Event(t, { bubbles: true }));
  return JSON.stringify({ ok: field.value === P.email });
})()
"""

# The Safari code fill (tp#1633 B10 canary 3: Notion's code button is a
# ``div[role=button]`` labelled "Continue"): fill FIRST, then the ONE button
# labelled `submit`, else the one labelled with the first matching `alts`
# entry, else the one live button (or the one submit button) of the field's
# form / nearest container; an ambiguous label never falls back. Safari's
# ``do JavaScript`` cannot await, so — unlike CODE_FILL_FN — there is no tick
# between the fill and the search: a button the fill has not enabled yet is
# clicked 400 ms later, only if it is live by then (``deferred: true``). No
# button: ``ok: true, clicked: false, why: "button"`` — the page may submit
# on the last character; the Machine's sentinel read decides.
CODE_FILL_JS = r"""// agent-login:code
(() => {
  const P = __PARAMS__;
  const vis = (e) => !!e && e.getClientRects().length > 0;
  const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const field = [...document.querySelectorAll(P.otp)].find(vis);
  if (!field) return JSON.stringify({ ok: false, why: "field", how: "none" });
  const BTN = 'button,[role="button"],input[type="submit"]';
  const text = (b) => norm(b.tagName === "INPUT" ? b.value : b.innerText);
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  set.call(field, P.code);
  for (const t of ["input", "change", "keyup"]) field.dispatchEvent(new Event(t, { bubbles: true }));
  if (field.value !== P.code) return JSON.stringify({ ok: false, why: "stick", how: "none" });
  let scope = field.isConnected ? field.form : null;
  for (let n = field.parentElement, i = 0; field.isConnected && !scope && n && i < 8; n = n.parentElement, i += 1) {
    if ([...n.querySelectorAll(BTN)].some(vis)) scope = n;
  }
  const pool = [...(scope || document).querySelectorAll(BTN)].filter(vis);
  const live = (b) => !b.disabled && b.getAttribute("aria-disabled") !== "true";
  let hit = null;
  let how = "none";
  let ambiguous = false;
  const wanted = [P.submit, ...(P.alts || [])].filter(Boolean);
  for (let i = 0; i < wanted.length && !hit && !ambiguous; i += 1) {
    const hits = pool.filter((b) => text(b) === wanted[i]);
    if (hits.length === 1) [hit, how] = [hits[0], i === 0 ? "exact" : "variant"];
    else if (hits.length > 1) ambiguous = true;
  }
  if (!hit && !ambiguous && scope && wanted.length) {
    const en = pool.filter(live);
    const subs = pool.filter((b) => b.type === "submit");
    const one = en.length === 1 ? en[0] : pool.length === 1 ? pool[0] : subs.length === 1 ? subs[0] : null;
    if (one) [hit, how] = [one, "lone"];
  }
  if (!hit) return JSON.stringify({ ok: true, clicked: false, why: wanted.length ? "button" : "", how });
  if (live(hit)) {
    hit.click();
    return JSON.stringify({ ok: true, clicked: true, why: "", how });
  }
  setTimeout(() => { if (hit.isConnected && live(hit)) hit.click(); }, 400);
  return JSON.stringify({ ok: true, clicked: true, deferred: true, why: "", how });
})()
"""

# tp#2775: CODE_FILL_JS for an SMS code, with two guards before it touches the
# field: the page shows the site's SMS text (`P.page`, else ``why: "page"``) and
# the field is empty (else ``why: "typed"``: Albert was faster).
SMS_FILL_JS = (
    CODE_FILL_JS.replace("// agent-login:code\n", "// agent-login:sms-code\n", 1)
    .replace(
        "  const field = ",
        '  const shown = (document.body ? document.body.innerText : "").slice(0, 20000);\n'
        '  if (!new RegExp(P.page, "i").test(shown)) '
        'return JSON.stringify({ ok: false, why: "page", how: "none" });\n'
        "  const field = ",
        1,
    )
    .replace(
        "  const BTN = ",
        "  if (field.value) "
        'return JSON.stringify({ ok: false, why: "typed", how: "none" });\n'
        "  const BTN = ",
        1,
    )
)

# Function forms of the two fills for a Playwright page
# (``page.evaluate(EMAIL_FILL_FN, params)``): same bodies, the params travel
# as the evaluate argument — the e-mail / code never enter the script text.
# EMAIL_FILL_JS stays byte-identical (safari.py evaluates text); CODE_FILL_JS
# follows CODE_FILL_FN's button search since B10 canary 3 (sha256 pins both).
EMAIL_FILL_FN = r"""// agent-login:email-fn
(P) => {
  const vis = (e) => !!e && e.getClientRects().length > 0;
  const field = [...document.querySelectorAll(P.field)].find(vis);
  if (!field) return JSON.stringify({ ok: false, why: "field" });
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  set.call(field, P.email);
  for (const t of ["input", "change", "keyup"]) field.dispatchEvent(new Event(t, { bubbles: true }));
  return JSON.stringify({ ok: field.value === P.email });
}
"""

# Label variants the headless code submit accepts after the step's exact
# `submit` label (tp#1633 D-b: Notion's code button is a ``div[role=button]``
# whose text is not pinned down live).
CODE_SUBMIT_VARIANTS = ("Continue", "Verify", "Sign in")

# The headless code fill (tp#1633 D-b) — CODE_FILL_JS's async twin: it fills
# FIRST, waits one tick (the page re-renders, a disabled button enables, an
# auto-submit may start), then clicks the ONE button labelled `submit`, else
# the one labelled with the first matching `alts` entry, else the one live
# button (or the one submit button) of the field's form / nearest container;
# an ambiguous label never falls back. No button: ``clicked: false``,
# ``why: "button"`` — the caller waits for an auto-submit, the sidebar proof
# decides. ``labels`` lists the visible button texts (masked when they hold
# an "@", 4+ digits or the code) — never an input value.
CODE_FILL_FN = r"""// agent-login:code-fn
async (P) => {
  const vis = (e) => !!e && e.getClientRects().length > 0;
  const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const field = [...document.querySelectorAll(P.otp)].find(vis);
  if (!field) return JSON.stringify({ ok: false, why: "field", how: "none", labels: [] });
  const BTN = 'button,[role="button"],input[type="submit"]';
  const text = (b) => norm(b.tagName === "INPUT" ? b.value : b.innerText);
  const safe = (t) => (/@|\d{4,}/.test(t) || (P.code && t.includes(P.code)) ? "<masked>" : t.slice(0, 40));
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  set.call(field, P.code);
  for (const t of ["input", "change", "keyup"]) field.dispatchEvent(new Event(t, { bubbles: true }));
  if (field.value !== P.code) return JSON.stringify({ ok: false, why: "stick", how: "none", labels: [] });
  await new Promise((r) => setTimeout(r, 400));
  let scope = field.isConnected ? field.form : null;
  for (let n = field.parentElement, i = 0; field.isConnected && !scope && n && i < 8; n = n.parentElement, i += 1) {
    if ([...n.querySelectorAll(BTN)].some(vis)) scope = n;
  }
  const pool = [...(scope || document).querySelectorAll(BTN)].filter(vis);
  const labels = pool.map((b) => safe(text(b))).slice(0, 8);
  const live = (b) => !b.disabled && b.getAttribute("aria-disabled") !== "true";
  let hit = null;
  let how = "none";
  let ambiguous = false;
  const wanted = [P.submit, ...(P.alts || [])].filter(Boolean);
  for (let i = 0; i < wanted.length && !hit && !ambiguous; i += 1) {
    const hits = pool.filter((b) => text(b) === wanted[i]);
    if (hits.length === 1) [hit, how] = [hits[0], i === 0 ? "exact" : "variant"];
    else if (hits.length > 1) ambiguous = true;
  }
  if (!hit && !ambiguous && scope && wanted.length) {
    const en = pool.filter(live);
    const subs = en.filter((b) => b.type === "submit");
    const one = en.length === 1 ? en[0] : subs.length === 1 ? subs[0] : null;
    if (one) [hit, how] = [one, "lone"];
  }
  if (!hit) return JSON.stringify({ ok: true, clicked: false, why: wanted.length ? "button" : "", how, labels });
  hit.click();
  return JSON.stringify({ ok: true, clicked: true, why: "", how, labels });
}
"""


# tp#1644: the in-Safari identity read. safari.py's `--eval` (`do
# JavaScript`) cannot await, so the async identity recipe (broker/identity.py
# RECIPE_JS) is STARTED by one eval, which parks its answer (state + digest
# only — the page's value never leaves the page) under a per-run random key,
# and READ by later evals; the read deletes it.
IDENTITY_START_JS = r"""// agent-login:identity-start
(() => {
  const K = __KEY__;
  window[K] = { state: "pending" };
  (__RECIPE__)(__ARGS__).then(
    (r) => { window[K] = r && typeof r === "object" ? r : { state: "error" }; },
    () => { window[K] = { state: "error" }; },
  );
  return JSON.stringify({ ok: true });
})()
"""
IDENTITY_READ_JS = r"""// agent-login:identity-read
(() => {
  const K = __KEY__;
  const r = window[K];
  if (!r || r.state === "pending") return JSON.stringify({ pending: !!r });
  delete window[K];
  return JSON.stringify({ state: r.state, digest: r.digest, admin: r.admin, why: r.why, status: r.status });
})()
"""


# tp#1644 B16: open the magic link in the login tab (the fragment carries
# its credential; the SPA reads it). The link travels in this file only.
LINK_OPEN_JS = r"""// agent-login:link
(() => {
  location.assign(__LINK__);
  return JSON.stringify({ ok: true });
})()
"""


def identity_start_js(recipe_js: str, args: dict[str, Any], key: str) -> str:
    """The start eval of the identity read (`key`: the run's random slot)."""
    return (
        IDENTITY_START_JS.replace("__KEY__", json.dumps(key))
        .replace("__ARGS__", json.dumps(args))
        .replace("__RECIPE__", recipe_js)
    )


def identity_read_js(key: str) -> str:
    """The read eval of the identity read: its answer once settled."""
    return IDENTITY_READ_JS.replace("__KEY__", json.dumps(key))


@contextlib.contextmanager
def private_js(body: str) -> Iterator[str]:
    """`body` in a 0600 temp file (created exclusively) for ``safari.py
    --eval FILE``, deleted in the `finally`."""
    fd, path = tempfile.mkstemp(prefix="agent-login-", suffix=".js")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        yield path
    finally:
        with contextlib.suppress(OSError):
            os.unlink(path)


# ---------------------------------------------------------------------------
# the step machine
# ---------------------------------------------------------------------------


@dataclass
class Plan:
    """What one run needs beyond the recipe: the resolved start page,
    sentinel and vault item, the overrides, a mail reader."""

    start_url: str
    sentinel: str
    item: str = ""
    account: str = ""
    expected_email: str = ""
    mail: MailReader | None = None


def _to_stderr(line: str) -> None:
    print(line, file=sys.stderr, flush=True)


@dataclass
class SmsTurn:  # pylint: disable=too-many-instance-attributes
    """tp#2775: one login's SMS code, from the armed phone to the fill."""

    phone: PhoneSms
    stop: SiteStop  # the recipe's SMS page
    host: str  # the RECIPE's host, never one read off the tab
    reading: bool = True  # ask the phone; False for good once a fill typed
    why: str = ""  # the last poll's or fill's word (`SMS_ASK`)
    tries: int = 0  # fills that typed nothing (`page`, `field`)
    verifying: bool = False  # maybe submitted, the site's answer is not in yet
    grace_until: float = 0.0
    reads: int = 0  # page reads since the fill


@dataclass
class Machine:  # pylint: disable=too-many-instance-attributes
    """One Safari login: open a new window, read the page, run steps."""

    recipe: Recipe
    plan: Plan
    call: Runner
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    clear_clip: Callable[[], None] = clear_clipboard
    handle: str = ""
    done: set[int] = field(default_factory=set)
    out: Outcome = field(default_factory=lambda: Outcome(2, "recipe_stuck"))
    baseline: Baseline | None = None
    # tp#1643: called right BEFORE the mail-code trigger click; a returned
    # code (state_unwritable / cooldown / quarantined) ends the run with it
    # and NO click (no code mail); None goes on and clicks.
    before_trigger: Callable[[], str | None] | None = None
    # tp#1643: a code (cooldown / quarantined) = run WITHOUT any code mail: no
    # mailbox read, no e-mail fill, no click; the mail-code step ends the run
    # with it (a live session still reaches the sentinel → ok).
    no_trigger: str = ""
    # tp#1643: the mail code was typed and submitted (the fill answered ok);
    # until `submit_deadline` (clock) a page still on the code waits
    submitted: bool = False
    submit_deadline: float = 0.0
    # tp#1644 B16: the magic link was opened in the login window; until
    # `submit_deadline` any page without the sentinel waits (the SPA reads
    # the link's fragment, then moves on)
    link_opened: bool = False
    # tp#1644: prove only — the sentinel ends ok, the first page where a
    # recipe step would run ends `safari_logged_out` (nothing typed, no
    # broker fill, no code mail); Albert stops stay exit 4.
    proof_only: bool = False
    # tp#1644: run on the sentinel page BEFORE the window closes (the
    # in-Safari identity read): (safari.py runner, the `--handle …
    # --expect-host HOST` args) -> '' (go on, ok) or a stop code (its stop_rc).
    on_sentinel: Callable[[Runner, list[str]], str] | None = None
    # tp#1644: Albert's turn (`AlbertWait` / a `SiteStop.wait_s`): the
    # deadline on `clock` (0 = no wait running), the code it ends with, the
    # waits started (each once per run), the one line it prints.
    wait_until: float = 0.0
    wait_code: str = ""
    waited: set[str] = field(default_factory=set)
    notify: Callable[[str], None] = _to_stderr
    # tp#2775: the site's SMS reader (None = Albert types the code, as
    # before); `sms` exists once it was armed, right before the login step.
    phone: PhoneSms | None = None
    sms: SmsTurn | None = None
    # tp#2775: the last page read or fill ran into a time limit (`too_slow`)
    slow: bool = False

    # -- safari.py calls ---------------------------------------------------

    def _fail(self, reply: Reply, op: str, args: list[str]) -> Outcome:
        """End with the fixed code of a failed safari.py call, naming the
        operation (FAILED_OPS), the flag it ran with and its exit code."""
        self._failed(reply, op, args)
        code = error_code(reply)
        return self._end(stop_rc(code), code)

    def _failed(self, reply: Reply, op: str, args: list[str]) -> None:
        """tp#1644: remember which safari.py operation failed (a fixed word),
        the flag of its argv `args` (tp#1928, SAFARI_FLAGS) and its exit
        code; its message only redacted, for stderr (B19, `safari_said`)."""
        self.out.failed_op = op if op in FAILED_OPS else ""
        flag = args[0] if args else ""
        self.out.failed_flag = flag if flag in SAFARI_FLAGS else ""
        self.out.safari_rc = reply.rc
        self.out.safari_said = safari_said(reply)

    def _end(self, rc: int, code: str) -> Outcome:
        self.out.rc, self.out.code = rc, code
        return self.out

    def _stuck(self, why: str, host: str) -> Outcome:
        """End `recipe_stuck`, naming why (STUCK_REASONS) and the tab host;
        tp#1644: on a known host also the page's shape (labels, no values).
        tp#2775: `safari_timeout` when the last page read was too slow — the
        page was not seen, so it is not the recipe that failed."""
        self.out.stuck, self.out.stuck_host = why, host
        if self.slow:
            return self._end(2, "safari_timeout")
        if host:
            self.out.page = self.read_shape(host)
        return self._end(2, "recipe_stuck")

    def read_shape(self, host: str) -> str:
        """tp#1644: the page's shape (`parse_shape`), '' when unreadable."""
        with private_js(SHAPE_JS) as path:
            reply = self.call(["--eval", path, *self._on(host)])
        return parse_shape(reply.data.get("result")) if reply.rc == 0 else ""

    def _on(self, host: str) -> list[str]:
        """The window handle + the host safari.py must find the tab on."""
        return ["--handle", self.handle, "--expect-host", host]

    # one return per tab state, the Access stop before the hosts check
    def tab_host(self) -> tuple[str, str]:  # pylint: disable=too-many-return-statements
        """(host of the login window's only tab, '' or a stop code)."""
        reply = self.call(["--tabs"])
        if reply.rc != 0:
            self._failed(reply, "tabs", ["--tabs"])  # its stop ends the run
            return "", error_code(reply)
        tabs = reply.data.get("tabs")
        if not isinstance(tabs, list):
            return "", self._moved("no_listing", "")
        mine = [
            t
            for t in tabs
            if isinstance(t, dict) and str(t.get("window_id")) == self.handle
        ]
        if len(mine) != 1:
            return "", self._moved("tab_count", f"{len(mine)} tabs")
        url = str(mine[0].get("url") or "")
        if url in ("", "about:blank"):
            return "", ""  # still loading
        host = safe_host(url)
        if host == ACCESS_HOST or host.endswith(f".{ACCESS_HOST}"):
            # tp#1644: Cloudflare Access asks first — that login is Albert's
            return "", "needs_albert_access"
        if not host or host not in self.recipe.hosts:
            return "", self._moved("off_recipe_host", moved_hint(url))
        return host, ""

    def _moved(self, why: str, where: str) -> str:
        """tp#1644: remember why (MOVED_REASONS) and where the login tab
        went (`moved_hint`); the stop code `safari_tab_moved`."""
        self.out.moved, self.out.moved_to = why, where
        return "safari_tab_moved"

    def read_page(self, host: str) -> dict[str, Any] | None:
        with private_js(detector_js(self.recipe, self.plan.sentinel)) as path:
            reply = self.call(["--eval", path, *self._on(host)])
        self.slow = too_slow(reply)
        if reply.rc != 0:
            return None
        return parse_page(
            reply.data.get("result"), len(self.recipe.steps), len(self.recipe.stops)
        )

    # -- the run -------------------------------------------------------------

    def run(self) -> Outcome:
        """Open the login window, then read → stop / step / wait, bounded."""
        mail_steps = [s for s in self.recipe.steps if s.kind in MAIL_KINDS]
        if mail_steps and self.plan.mail is not None and not self._lazy_baseline():
            # BEFORE anything can trigger a code mail
            self.baseline = mail_baseline(self.plan.mail, mail_steps[0])
        args = ["--open", self.plan.start_url, "--new-window", "--wait", str(WAIT_S)]
        reply = self.call(args)
        wid = reply.data.get("window_id")
        valid = isinstance(wid, int) and not isinstance(wid, bool) and wid > 0
        if valid:
            self.handle = str(wid)
        if reply.rc != 0:
            out = self._fail(reply, "open", args)
            if valid:
                self.call(["--close", "--handle", self.handle])
            return out
        if not valid:
            # the window opened, but its id did not come back: it cannot be
            # addressed (or closed) safely — said so, nothing driven
            self.out.window_left = True
            return self._end(2, "safari_window_unknown")
        try:
            return self._loop()
        finally:
            if not self.out.window_open:  # an Albert wait ran out: left open
                self.call(["--close", "--handle", self.handle])

    def _lazy_baseline(self) -> bool:
        """tp#1643: with a trigger hook or in no-trigger mode the mailbox
        baseline waits for the mail-code step (without both: read up front,
        as before)."""
        return self.before_trigger is not None or bool(self.no_trigger)

    # one return per stop; the branches are the page states in check order
    def _loop(self) -> Outcome:  # pylint: disable=too-many-return-statements,too-many-branches,too-many-statements
        idle = polls = 0
        last_host = ""
        while polls < MAX_POLLS:
            if not self.wait_until:  # an Albert wait is bounded by its clock
                polls += 1
            host, stop = self.tab_host()
            if stop:
                return self._end(stop_rc(stop), stop)
            last_host = host or last_host
            page = self.read_page(host) if host else None
            if self._post_submit_wait(host, page):
                if self.clock() >= self.submit_deadline:
                    return self._stuck("after_submit", host)
                self.sleep(POLL_S)
                continue
            if self._sms_verifying(host, page):
                self.sleep(POLL_S)
                continue
            if page is None and self.wait_until:
                waited = self._albert_turn()
                if waited is not None:
                    return waited
                continue
            if page is None:
                idle += 1
                if idle >= IDLE_POLLS + 2:
                    return self._stuck("page_unreadable", host)
                self.sleep(POLL_S)
                continue
            if page["sentinel"] and self.recipe.proves_on(host):
                return self._sentinel_reached(host)
            hit = self._site_stop(page)
            if self.sms is not None and hit is not self.sms.stop:
                self.sms.reading = False  # not the SMS page: the phone is done
            for flag in ALBERT_STOPS:
                if page[flag] and not _waits_for(hit, flag):
                    return self._end(NEEDS_ALBERT_RC, f"needs_albert_{flag}")
            if hit is not None:
                waited = self._stop_wait(hit)
                if waited is not None:
                    return waited
                continue
            index = self._next_step(host, page)
            if index is not None and self.proof_only:
                return self._end(2, "safari_logged_out")
            if index is None:
                if page["email_code"]:
                    return self._end(2, "email_code")
                if self._albert_due():
                    waited = self._albert_turn()
                    if waited is not None:
                        return waited
                    continue
                idle += 1
                if idle >= IDLE_POLLS:
                    on_host = any(s.host == host for s in self.recipe.steps)
                    why = "step_conditions_unmet" if on_host else "no_step_for_host"
                    return self._stuck(why, host)
                self.sleep(POLL_S)
                continue
            idle = 0
            self.wait_until = 0.0  # the page moved on: Albert's turn is over
            stopped = self._run_step(index)
            if stopped is not None:
                return stopped
            self.sleep(POLL_S)
        if self.submitted:
            return self._stuck("after_submit", "")
        return self._stuck("max_polls", last_host)

    def _sentinel_reached(self, host: str) -> Outcome:
        """The sentinel shows on the sentinel host: ok, unless the
        `on_sentinel` read (tp#1644, before the window closes) names a stop."""
        if self.on_sentinel is not None:
            stop = self.on_sentinel(self.call, self._on(host))
            if stop:
                return self._end(stop_rc(stop), stop)
        return self._end(0, "ok")

    def _post_submit_wait(self, host: str, page: dict[str, Any] | None) -> bool:
        """True while the submitted code may still be verifying: the page is
        unreadable or still shows the code field, no sentinel, no Albert stop."""
        if not self.submitted:
            return False
        if page is None:
            return True
        if page["sentinel"] and self.recipe.proves_on(host):
            return False
        if any(page[flag] for flag in ALBERT_STOPS):
            return False
        return self.link_opened or bool(page["code"] or page["email_code"])

    def _ran(self, kind: str) -> bool:
        """A step of `kind` ran already ('' = always true)."""
        return not kind or any(self.recipe.steps[i].kind == kind for i in self.done)

    def _site_stop(self, page: dict[str, Any]) -> SiteStop | None:
        """The first of the recipe's own Albert stops this page shows (None =
        none): its text matched, its `after` step ran, its page shape."""
        fieldless = not (page["password"] or page["user"] or page["code"])
        shape = {"fieldless": fieldless, "code": page["code"], "any": True}
        for stop, hit in zip(self.recipe.stops, page.get("stops", ())):
            if hit and self._ran(stop.after) and shape.get(stop.page, False):
                return stop
        return None

    # -- Albert's turn (tp#1644) ----------------------------------------------

    def _stop_wait(self, stop: SiteStop) -> Outcome | None:
        """A site stop's page: end with its code, or — a stop with `wait_s`,
        not in prove-only mode, its wait not spent yet — wait for Albert
        (None = poll on)."""
        key = f"stop:{stop.code}"
        if stop.wait_s <= 0 or self.proof_only:
            return self._end(stop_rc(stop.code), stop.code)
        if key in self.waited and not self.wait_until:
            return self._end(stop_rc(stop.code), stop.code)  # its wait is spent
        if self.sms is not None and stop is self.sms.stop and self._sms_page(self.sms):
            self.sleep(POLL_S)
            return None
        what = WAIT_WHAT.get(stop.code, "approval")
        return self._albert_turn(key, stop.code, stop.wait_s, what)

    def _albert_due(self) -> bool:
        """No step runs on this page: Albert's turn — a wait already running,
        or the recipe's `albert_wait` once its step ran (once per run, never
        in prove-only mode)."""
        if self.wait_until:
            return True
        wait = self.recipe.albert_wait
        if wait is None or self.proof_only or "albert" in self.waited:
            return False
        return self._ran(wait.after)

    def _albert_turn(
        self, key: str = "albert", code: str = "", seconds: float = 0.0, what: str = ""
    ) -> Outcome | None:
        """Wait for Albert: the first call starts the wait (one line on
        stderr), every call polls on (None, after one read-only pause) until
        the deadline; past it the run ends with the wait's code, the window
        left open, nothing typed meanwhile."""
        if not self.wait_until:
            wait = self.recipe.albert_wait
            if not code and wait is not None:
                code, seconds, what = wait.code, wait.seconds, wait.what
            self.waited.add(key)
            self.wait_until = self.clock() + seconds
            self.notify(
                f"   ⏳ {self.recipe.site}: waiting up to {seconds:.0f} s for "
                f"Albert's {what} in Safari (nothing is typed meanwhile)"
            )
        if code:
            self.waited.add(key)
            self.wait_code = code  # the page's own stop names the timeout
        if self.clock() >= self.wait_until:
            return self._albert_timeout()
        self.sleep(POLL_S)
        return None

    def _albert_timeout(self) -> Outcome:
        """The wait ran out: its code, the window stays open (his sheet or
        approval may still be pending). Only a step that sent a secret (not
        the e-mail alone) keeps the run a credential run (→ quarantine)."""
        self.out.window_open = True
        self.out.credential = self.out.credential and any(
            self.recipe.steps[i].kind in SECRET_KINDS for i in self.done
        )
        return self._end(stop_rc(self.wait_code), self.wait_code)

    # -- the SMS code from the phone (tp#2775) ---------------------------------

    def _sms_arm(self, step: Step) -> None:
        """Right BEFORE the login step sends the password (nothing can have
        sent the SMS yet): arm the phone. A phone that does not answer leaves
        `sms` None: Albert types the code, as without a reader."""
        stop = next(
            (s for s in self.recipe.stops if s.code == SMS_STOP and s.wait_s > 0), None
        )
        if self.phone is None or stop is None:
            return
        why = self.phone.arm()
        if why:
            self.notify(f"   ⏳ {self.recipe.site}: {SMS_ASK[why]}")
            return
        self.sms = SmsTurn(self.phone, stop, step.host)

    def _sms_first_wait(self, sms: SmsTurn) -> None:
        """Right after the login step: poll the phone and fill the code
        without a Safari read in between (each takes a minute on a slow Mac)."""
        deadline = self.clock() + SMS_FIRST_WAIT_S
        while True:
            again = self._sms_round(sms)
            if not sms.reading or (not again and self.clock() >= deadline):
                return
            self.sleep(POLL_S)

    def _sms_page(self, sms: SmsTurn) -> bool:
        """The page read shows the SMS page. True: read it again, Albert is
        not needed yet; False: his wait runs, started here with its reason."""
        if sms.verifying:  # the grace period is over
            sms.verifying = False
            self._sms_ask("refused")
        elif sms.reading and not (self.wait_until and self.clock() >= self.wait_until):
            if self._sms_round(sms):
                return True
        if not self.wait_until and sms.why:
            self._sms_ask(sms.why)
        return False

    def _sms_round(self, sms: SmsTurn) -> bool:
        """One poll of the phone and, with a code, one fill. True: the fill
        typed nothing and may be tried again. Any other answer of the page
        ends the reading, so a code is submitted at most once per run."""
        code, sms.why = sms.phone.poll()
        if not code:
            sms.reading = not sms.phone.ended
            return False
        answer = self._sms_fill(sms, code)
        if answer in ("page", "field"):
            sms.tries += 1
            sms.why = answer
            if sms.tries < SMS_FILL_TRIES:
                return True
        sms.reading = False
        if answer in ("clicked", "unclear"):
            self._sms_submitted(sms, answer == "clicked")
        elif answer not in ("page", "field") or self.wait_until:
            self._sms_ask(answer)
        return False

    def _sms_fill(self, sms: SmsTurn, code: str) -> str:
        """Fill and submit `code` once: ``clicked``, ``unclicked`` (it is in
        the field), ``page`` | ``field`` | ``typed`` (nothing was typed),
        ``stick`` or ``unclear`` (no answer that says so: maybe submitted)."""
        params = {
            "otp": SMS_FIELD,
            "code": code,
            "submit": SMS_SUBMIT.get(self.recipe.site, ""),
            "page": sms.stop.text,
        }
        body = SMS_FILL_JS.replace("__PARAMS__", json.dumps(params))
        with private_js(body) as path:
            reply = self.call(["--eval", path, *self._on(sms.host)])
        data = json_object(reply.data.get("result")) if reply.rc == 0 else None
        if data is None or interrupted(reply):
            return "unclear"
        why = data.get("why")
        if data.get("ok") is True and isinstance(data.get("clicked"), bool):
            return "clicked" if data["clicked"] else "unclicked"
        if data.get("ok") is False and why in ("page", "field", "typed", "stick"):
            return str(why)
        return "unclear"

    def _sms_submitted(self, sms: SmsTurn, sure: bool) -> None:
        """The code was, or may have been, submitted: the grace period starts,
        inside Albert's wait but without a request to him."""
        sms.verifying = True
        sms.grace_until = self.clock() + POST_SUBMIT_S
        self._sms_wait(sms.stop)
        said = "filled and sent" if sure else "the fill gave no clear answer"
        self.notify(
            f"▶ {self.recipe.site}: SMS code from the Pixel: {said}, "
            "waiting for the site"
        )

    def _sms_verifying(self, host: str, page: dict[str, Any] | None) -> bool:
        """True while the site may still check the filled code: until
        `POST_SUBMIT_S` passed AND `SMS_GRACE_READS` pages were read (a slow
        Mac needs minutes for them), unless the page shows how it ended."""
        sms = self.sms
        if sms is None or not sms.verifying or self.clock() >= self.wait_until:
            return False
        if page is not None:
            if page["sentinel"] and self.recipe.proves_on(host):
                return False
            if any(page[flag] for flag in ALBERT_STOPS if flag != "sms"):
                return False
            sms.reads += 1
        return self.clock() < sms.grace_until or sms.reads < SMS_GRACE_READS

    def _sms_wait(self, stop: SiteStop) -> None:
        """Start Albert's wait of `stop` afresh, without a line."""
        self.waited.add(f"stop:{stop.code}")
        self.wait_until = self.clock() + stop.wait_s
        self.wait_code = stop.code

    def _sms_ask(self, why: str) -> None:
        """Ask Albert in one line that says why, his full wait from now."""
        assert self.sms is not None
        self._sms_wait(self.sms.stop)
        self.notify(
            f"   ⏳ {self.recipe.site}: {SMS_ASK[why]} "
            f"(waiting up to {self.sms.stop.wait_s:.0f} s)"
        )

    def _next_step(self, host: str, page: dict[str, Any]) -> int | None:
        for i, step in enumerate(self.recipe.steps):
            if i in self.done or step.host != host or not self._ran(step.after):
                continue
            when, unless = page["steps"][i]
            if when and not unless:
                return i
        return None

    def _run_step(  # pylint: disable=too-many-return-statements
        self, index: int
    ) -> Outcome | None:
        """Run step `index` once; an Outcome when the run must stop."""
        step = self.recipe.steps[index]
        self.done.add(index)
        self.out.steps.append(step.kind)
        if step.kind in MAIL_KINDS:
            return self._mail_code(step)
        args = self._step_args(step)
        if args is None:
            return self._end(2, "identity_unconfigured")
        if step.kind == "login":
            self._sms_arm(step)
        reply = self.call(args)
        if interrupted(reply) and step.kind in CLIPBOARD_KINDS:
            self.clear_clip()  # a secret may sit in the clipboard
        if step.kind in CREDENTIAL_KINDS and (reply.rc in (0, 1) or interrupted(reply)):
            # filled, maybe submitted: a later failure quarantines
            self.out.credential = True
        if reply.rc == 2 and step.optional and not interrupted(reply):
            return None  # refused before anything was copied: not offered here
        if (
            step.self_submits
            and reply.rc == 2
            and not interrupted(reply)
            and reply.data.get("filled") is not True
        ):
            # tp#1644 B19: refused BEFORE the code went in — say so, never
            # read the page on as if the code had been sent
            self._failed(reply, step.kind, args)
            return self._stuck("code_not_filled", step.host)
        if step.self_submits and self._self_submitted(reply):
            # the page sends the code itself: wait for the sentinel, never
            # type or click again (the step is done)
            self.submitted = True
            self.submit_deadline = self.clock() + POST_SUBMIT_S
            return None
        if reply.rc != 0:
            return self._fail(reply, step.kind, args)
        if step.prompt:
            self.notify(
                f"▶ {self.recipe.site}: clicked {step.trigger} on {step.prompt}"
            )
        if step.kind == "login" and self.sms is not None:
            self._sms_first_wait(self.sms)
        return None

    @staticmethod
    def _self_submitted(reply: Reply) -> bool:
        """tp#1644 B19: a fill on a self-submitting code page answered — ok,
        or exit 1 with ``"filled": true`` (the code went into the page, then
        safari.py's second fill call found the page gone on: it submitted
        itself). Anything else (a refusal before the fill, a timeout, a
        signal) is a failure as before."""
        if interrupted(reply):
            return False
        return reply.rc == 0 or (reply.rc == 1 and reply.data.get("filled") is True)

    def _step_args(self, step: Step) -> list[str] | None:
        on = self._on(step.host)
        if step.kind == "click":
            return ["--click", step.trigger, "--row", step.trigger, *on]
        if step.kind == "account":
            if not self.plan.account:
                return None
            return ["--click", self.plan.account, "--row", self.plan.account, *on]
        # `--opt=SEL`: a selector is never read as an option of its own
        fields = [f"{opt}={sel}" for opt, sel in step.fields if opt in FIELD_OPTS]
        if step.kind == "otp":
            # a self-submitting page gets no `--submit` (the page submits)
            submit = [] if step.self_submits else ["--submit", step.submit]
            return ["--otp", self.plan.item, *on, *submit, *fields]
        if step.kind == "user":
            return [
                "--login",
                self.plan.item,
                *on,
                "--user-only",
                "--submit",
                step.submit,
                *fields,
            ]
        args = ["--login", self.plan.item, *on, "--submit", step.submit]  # login
        if step.no_user:
            args.append("--no-user")
        return [*args, *fields]

    def _eval_ok(self, body: str, host: str) -> bool:
        """Run `body` in the login tab; True when it answered ``{"ok": true}``."""
        with private_js(body) as path:
            reply = self.call(["--eval", path, *self._on(host)])
        self.slow = too_slow(reply)
        if reply.rc != 0:
            self._failed(reply, "eval", ["--eval"])  # its caller ends the run
            return False
        res = json_object(reply.data.get("result"))
        return res is not None and res.get("ok") is True

    def _fill_failed(self, code: str) -> Outcome:
        """End after a failed `_eval_ok`: with `code`, or `safari_timeout`
        when the call was too slow. Then the code may have been submitted:
        `email_code` would ask an agent to type it again (tp#2775)."""
        return self._end(2, "safari_timeout" if self.slow else code)

    # The mail-code step: one return per stage (e-mail, trigger, mail, code).
    def _mail_code(  # pylint: disable=too-many-return-statements,too-many-branches
        self, step: Step
    ) -> Outcome | None:
        """E-mail → trigger → wait for ONE new signed code (the same in two
        consecutive polls) → fill it → submit."""
        if self.no_trigger:
            return self._end(2, self.no_trigger)
        reader = self.plan.mail
        if reader is None or not self.plan.expected_email:
            return self._end(2, "email_code")
        if self.baseline is None and self._lazy_baseline():
            # with a hook: read only once the run reached the step (a live
            # session never reads the mailbox), still BEFORE the trigger and
            # before the hook writes anything
            self.baseline = mail_baseline(reader, step)
        if self.baseline is None:
            return self._end(2, "email_code")
        if step.email_field:
            params: dict[str, Any] = {
                "field": step.email_field,
                "email": self.plan.expected_email,
            }
            if not self._eval_ok(
                EMAIL_FILL_JS.replace("__PARAMS__", json.dumps(params)), step.host
            ):
                return self._fill_failed("recipe_stuck")
        if self.before_trigger is not None:
            stop = self.before_trigger()
            if stop:
                return self._end(2, stop)
        if step.trigger:
            args = ["--click", step.trigger, "--row", step.trigger]
            reply = self.call([*args, *self._on(step.host)])
            if reply.rc != 0:
                return self._fail(reply, "click", args)
        code = self._wait_code(reader, step)
        if code is None:
            return self._end(2, "email_code")
        if step.kind == "magic_link":
            return self._open_link(step, reader, code)
        stopped = self._wait_code_field(step)
        if stopped is not None:
            if stopped.stuck == "code_field":
                # nothing typed: the unused code mail goes out of INBOX too
                self.out.mail_archived = reader.archive(code)
            return stopped
        self.out.credential = True
        params = {
            "otp": _OTP_FIELD,
            "code": code,
            "submit": step.submit,
            "alts": list(CODE_SUBMIT_VARIANTS),
        }
        body = CODE_FILL_JS.replace("__PARAMS__", json.dumps(params))
        try:
            # the RECIPE's host, never one read off the tab
            ok = self._eval_ok(body, step.host)
        finally:
            params.clear()
            del body
        if not ok:
            reader.sources = {}
            return self._fill_failed("email_code")
        # typed and submitted: the mail did its job, out of INBOX with it
        self.submitted = True
        self.submit_deadline = self.clock() + POST_SUBMIT_S
        self.out.mail_archived = reader.archive(code)
        return None

    def _open_link(self, step: Step, reader: MailReader, link: str) -> Outcome | None:
        """tp#1644 B16: open the magic link in the login window — an
        ``--eval`` 0600 file (``location.assign``), the tab pinned to the
        recipe's host; never argv, never printed. A link naming another
        account than the expected one is never opened (`email_code`). Opened:
        the mail did its job (out of INBOX), the run waits for the sentinel."""
        want = self.plan.expected_email.strip().lower()
        if not want or magic_link_email(link, step.code_re) != want:
            reader.sources = {}
            return self._end(2, "email_code")
        self.out.credential = True
        body = LINK_OPEN_JS.replace("__LINK__", json.dumps(link))
        try:
            ok = self._eval_ok(body, step.host)  # the RECIPE's host
        finally:
            del body
        if not ok:
            reader.sources = {}
            return self._fill_failed("email_code")
        self.submitted = self.link_opened = True
        self.submit_deadline = self.clock() + POST_SUBMIT_S
        self.out.mail_archived = reader.archive(link)
        return None

    def _wait_code_field(self, step: Step) -> Outcome | None:
        """tp#1643: None once the code field shows on `step.host` (≤
        IDLE_POLLS reads, the tab host read first); else the stop — a tab
        stop, an Albert stop, or `recipe_stuck` / `code_field` (nothing typed,
        no credential)."""
        last_host = ""
        for poll in range(IDLE_POLLS):
            if poll:
                self.sleep(POLL_S)
            host, stop = self.tab_host()
            if stop:
                return self._end(stop_rc(stop), stop)
            if host:
                last_host = host
            if host != step.host:
                continue
            page = self.read_page(step.host)
            if page is None:
                continue
            for flag in ALBERT_STOPS:
                if page[flag]:
                    return self._end(NEEDS_ALBERT_RC, f"needs_albert_{flag}")
            if page["code"]:
                return None
        return self._stuck("code_field", last_host or step.host)

    def _wait_code(self, reader: MailReader, step: Step) -> str | None:
        """The code once two consecutive polls agree on one new signed code."""
        assert self.baseline is not None
        deadline = self.clock() + MAIL_WAIT_S
        last: str | None = None
        while True:
            code, why = find_code(reader, self.baseline, step, self.plan.expected_email)
            if why not in ("", "no_mail"):
                return None
            if code is not None and code == last:
                return code
            last = code
            if self.clock() >= deadline:
                return None
            self.sleep(MAIL_POLL_S)


def scheduled() -> bool:
    """True inside an agent-login LaunchAgent (never drive Safari there)."""
    return bool(os.environ.get(SCHEDULED_ENV))  # any non-empty value


__all__ = [
    "IDLE_MAX_S",
    "MAGIC_LINK_SITES",
    "RECIPES",
    "Machine",
    "MailReader",
    "Outcome",
    "OverrideError",
    "Plan",
    "Recipe",
    "Reply",
    "Step",
    "attended_gate",
    "available_features",
    "console_state",
    "detector_js",
    "error_code",
    "features",
    "find_code",
    "idle_seconds",
    "in_test_mode",
    "interactive_gate",
    "load_overrides",
    "mail_baseline",
    "missing_features",
    "parse_page",
    "run_safari_py",
    "safari_py_bin",
    "safe_host",
    "scheduled",
    "stop_rc",
]
