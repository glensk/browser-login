"""Where the broker's site list and secrets come from: Bitwarden (or a dev fixture).

Whitelisting a site = its login item sits in the ``agent-logins`` collection AND
carries the custom field ``agent_fill_origins``. Items without it are listed as
refused, and so are items with neither a check URL (``agent_check_url`` or a
built-in default for the site id) nor a sentinel (``agent_logged_in_selector``):
without one the broker cannot PROVE a login worked — except a FILL-ONLY item
(``agent_fill_only = true``, tp#1082 D5): the broker never logs in with it, so
it needs only its fill origins; ``SiteItem.loginable`` is False and only
``safari_fill`` serves it (and it is never a ``secret-run`` value, gate code
``fill_only``). Secrets never leave this
module except as a ``Secret`` handed to a recipe; ``Secret`` has a redacting
``repr`` so a stray log line shows nothing.

Accounts that share one cookie scope (WS5, tp#833): ``agent_instance``,
``agent_privilege``, ``agent_identity``, ``agent_same_account_as`` and
``agent_alias`` are validated per item, then ``identity_rules`` runs over the
whole collection — at most one account per scope per browser instance, a
privilege on every multi-account item, symmetric same-account declarations,
unique aliases. A refused item keeps its scope: it still takes part in the
conflict check.

``BwVault`` drives the ``bw`` CLI with secrets in the ENVIRONMENT only (never
argv): the API key logs the broker's own Vaultwarden user in, the master
password unlocks (``--passwordenv``), the session key lives in memory and is
passed as ``BW_SESSION``, and the vault is locked again after every call.
Every ``bw`` read (unlock + sync + list + lock) runs under ONE process-wide
lock, ``BW_LOCK``: the CLI's appdata dir is shared state, and concurrent misses
of the secret cache wait for the read in flight and reuse its result.

One item, one collection (tp#965 S2): every raw item of either read must
carry ``collectionIds`` as a list of strings (else it is refused on that
side, ``collection membership unreadable``), and an item listed in BOTH the
login collection and the configured secrets collection is refused on both
sides by its item id, whatever its fields or name say
(``collection_membership``) — a website password must never become a
``secret-run`` value. A refused login item keeps its scope for the conflict
check.

The ``agent_script`` gate (tp#991, ``secret_gate`` in the bootstrap): mode
``collections`` (the default, key absent) is the behaviour above; ``report``
is the same plus a ``gate_would_refuse`` audit event per issued item that
mode ``agent_script`` would refuse; ``agent_script`` makes ONE collection
the source — ``secret-run`` reads every item of the login collection (and,
until it is dropped, of the legacy secrets collection) but injects only an
item whose ``agent_script`` field is ``true``; a missing, ``false`` or
malformed flag is a refusal (fail closed). Every listed secret carries
``kind`` (``secret`` | ``login``), ``agent_script`` and ``gate_code`` (a
closed enum, ``GATE_CODES``; in the other modes the code mode
``agent_script`` WOULD answer). An unknown gate refuses the secret reads
(``BadSecretGate``).

A credential rotation (credentials' ``credctl rotate``) writes ``agent_hold =
<txid>`` on the login copies it is about to change: the item is ``held`` (a
skip, never a failure) until the field is removed; a malformed value holds
too (fail closed). ``secret()`` of a held item raises ``Held``.

Secrets for agents (``secret-run``) come from a SECOND collection,
``secrets_collection_id`` in the bootstrap: ``SecretItem`` is the metadata
(id, exposed field names, TOTP present) and ``SecretValues`` the values, kept in
``VaultCache`` for ``SECRET_TTL_S``. A cache entry from an older generation
(bumped by every ``bw sync`` and by ``invalidate``) is never served. Python
cannot zero ``str``/JSON copies: dropping a cache entry does not erase memory.

tp#1963: with a ``RevisionProbe`` (the daemon's), ``items()`` and
``secret_items()`` first ask Vaultwarden for the account revision date; while
it equals the one read before the last full read (same generation, at most
``REVISION_MAX_AGE_S`` old), the value-free listing of that read is served
without ``bw``. A full ``items()`` read lists BOTH collections in one
unlock + sync and fills the secret listing (never its values) too, so the
``secrets`` op right after it reads nothing. ``secret``, ``fill_secret`` and
the values always read in full; an unreadable revision reads in full.
"""

from __future__ import annotations

# item parsing, bootstrap and the bw CLI belong together.
# pylint: disable=too-many-lines
import json
import os
import re
import subprocess
import threading
import urllib.parse
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol

from broker import identity as _identity
from broker.bundle import SiteBundleSpec, is_idp_host
from broker.origins import parse_fill_origins
from broker.recipes import (
    DEFAULT_CHECK_URLS,
    DEFAULT_LOGGED_IN_SELECTORS,
    SESSION_REFRESHERS,
    USERNAME_ONLY_MODE,
    generic_login,
    has_server_proof,
    recipe_for,
    session_refresh_name,
)
from broker.storage_rules import parse_storage_keys
from broker.vault_cache import (
    VaultCache,
)
from broker.vault_revision import RevisionProbe

SITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
# Sites the broker NEVER submits a password for, whatever the item says: their
# IdP answers the headless broker's password with "credentials wrong" (a bot
# check), and every such submit risks a vendor-side lock. Agents use Albert's
# session there (Safari import, guided login). Any other item opts in with the
# custom field ``agent_no_submit=true``. This set cannot be lifted from the
# vault (``agent_no_submit=false`` keeps it), only by a code change.
NO_SUBMIT_SITES = frozenset({"galaxus", "galaxus-de"})
# The same by WHERE the password would be typed, whatever the item is called
# (a renamed or duplicate item, e.g. "digitec.ch galaxus.ch"): a fill origin on
# one of these registrable domains (or a subdomain) makes the item no-submit.
# Digitec Galaxus' IdPs: id.digitecgalaxus.ch (CH, digitec.ch shares it) and
# id.galaxus.eu (the EU shops), plus every shop's own domain.
NO_SUBMIT_DOMAINS = (
    "digitecgalaxus.ch",
    "galaxus.eu",
    "galaxus.ch",
    "galaxus.de",
    "galaxus.at",
    "galaxus.fr",
    "galaxus.it",
    "galaxus.nl",
    "galaxus.be",
    "digitec.ch",
)
# A no-submit domain anywhere in a URI as written — also inside a Bitwarden
# regex URI (`^https://.*\.galaxus\.ch`, backslashes dropped first): a label
# boundary on both sides, so `notgalaxus.ch` does not match.
_NO_SUBMIT_TOKEN_RE = re.compile(
    r"(?<![a-z0-9-])(?:"
    + "|".join(re.escape(d) for d in NO_SUBMIT_DOMAINS)
    + r")(?![a-z0-9-])"
)
NO_SUBMIT_SECRET = "a no-submit login item is never exposed as a secret"
# `agent_login_mode`: how the broker logs in with an item. `password` (the
# default) types username + password; `username-only` types ONLY the item's
# username — e.g. Mullvad's account number, which is the whole credential.
# Such a username is a secret like a password: it reaches the recipe as
# ``Secret.password`` (so every masking path treats it as one) and the secret
# ops never expose the item.
PASSWORD_MODE = "password"
USERNAME_ONLY = USERNAME_ONLY_MODE
LOGIN_MODES = (PASSWORD_MODE, USERNAME_ONLY)
USERNAME_ONLY_SECRET = "a username-only login item is never exposed as a secret"
# tp#1082 D5: a fill-only item's website password never becomes a secret-run value.
FILL_ONLY_SECRET = "a fill-only login item is never exposed as a secret"
NO_PASSWORD = (
    "the item has no password (if it logs in with only a username/account "
    "number, set agent_login_mode=username-only; if it should have one, check "
    "the item or the collection permission 'Can view' vs 'except passwords')"
)
NO_USERNAME = (
    "the item has no username (agent_login_mode=username-only logs in with "
    "the username/account number alone)"
)
# Leak-check label item of a ``safari_fill`` value: ``fill.<site>``
# (labels ``loginbroker:fill.<site>:<field>``); no secrets item id may use it.
FILL_LABEL_PREFIX = "fill."
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
BW_TIMEOUT_S = 120.0
# A value shorter than this is refused unless the item sets
# agent_secret_allow_short=true (then it is masked raw-only).
SHORT_BELOW_BYTES = 8
MIN_SECRET_BYTES = 6
NO_SECRETS_COLLECTION = "no secrets collection configured"
# tp#965 S2: the fixed refusals of `collection_membership` (both sides).
MEMBERSHIP_OK = "ok"
MEMBERSHIP_UNREADABLE = "unreadable"
MEMBERSHIP_DUAL = "dual"
MEMBERSHIP_REASONS = {
    MEMBERSHIP_UNREADABLE: "collection membership unreadable",
    MEMBERSHIP_DUAL: "in both agent-login and agent-secrets: split it",
}
# tp#991: the agent_script gate. `collections` = tp#965 (two collections),
# `report` = the same + would-refuse audit events, `agent_script` = one
# collection, only items with agent_script=true reach secret-run.
GATE_COLLECTIONS = "collections"
GATE_REPORT = "report"
GATE_AGENT_SCRIPT = "agent_script"
SECRET_GATES = (GATE_COLLECTIONS, GATE_REPORT, GATE_AGENT_SCRIPT)
BAD_SECRET_GATE = "bad_secret_gate"
# What a script read of one item gets (closed set; credctl maps these, never
# the reason texts).
GATE_OK = "ok"
GATE_NO_FLAG = "no_agent_script"
GATE_BAD_FLAG = "bad_agent_script"
GATE_HELD = "held"
GATE_NO_SUBMIT = "no_submit"
GATE_USERNAME_ONLY = "username_only"
GATE_FILL_ONLY = "fill_only"
GATE_DUPLICATE = "duplicate_id"
GATE_UNREADABLE = "membership_unreadable"
GATE_INVALID = "invalid_item"
# tp#1303: an item bound to one service (SERVICE_ITEMS): never a secret-run value
GATE_SERVICE_ONLY = "service_only"
GATE_CODES = (
    GATE_OK,
    GATE_NO_FLAG,
    GATE_BAD_FLAG,
    GATE_HELD,
    GATE_NO_SUBMIT,
    GATE_USERNAME_ONLY,
    GATE_FILL_ONLY,
    GATE_DUPLICATE,
    GATE_UNREADABLE,
    GATE_INVALID,
    GATE_SERVICE_ONLY,
)
# tp#1303 (mydotfiles PLAN_mem-hmac-key.md R-A): items bound to ONE service. Root-installed
# with the release (changing the binding needs `sudo install/install.sh`). Such an item is
# refused by `secret`/`totp` whatever its agent_script says (gate_code service_only), is left
# out of the `secrets` listing, and is served only by the `service_secret` op to a request
# naming its service. Not an authorization boundary against a same-uid process that names
# both (the plan's R2'); every grant is one audit line.
SERVICE_ITEMS: Mapping[str, str] = MappingProxyType(
    {"mem-service-hmac": "com.albert.mem-serve"}
)
SERVICE_ONLY_SECRET = (
    "service-only item: served to its bound service only, never injected"
)
# In mode agent_script the "dual" refusal means a script read that reaches an
# item without the flag (R0: MEMBERSHIP_DUAL becomes this).
NO_AGENT_SCRIPT = "script read without agent_script"
BAD_AGENT_SCRIPT = "bad agent_script (true or false)"
HELD_SECRET = "held by a credential rotation"
DUPLICATE_SECRET_ID = "duplicate secret id"
KIND_SECRET = "secret"
KIND_LOGIN = "login"
# tp#965 S3: a rotation's transaction id (credentials' cred_lib.journal.TXID_RE)
# in `agent_hold`; any other non-empty value holds the item too (fail closed).
TXID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")
HOLD_MALFORMED = "malformed"
# A Bitwarden item id (a UUID) and revisionDate as the metadata views show
# them; anything else is shown as "".
_ITEM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_REVISION_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{1,20}(Z|[+-][0-9:]{1,6})?$"
)
# Every `bw` CLI read of this process (one appdata dir) is serialised here.
# Re-entrant: a secret-cache fill holds it across its own `bw` read.
BW_LOCK = threading.RLock()


class VaultError(RuntimeError):
    """The vault could not be read. The message never carries a secret."""

    code = "vault_error"


class ItemGone(VaultError):
    """A vault read that worked shows no such item."""


class MissingSecret(VaultError):
    """The item was read but lacks the secret its login mode needs: no
    password (``no_password``), or a username-only item without a username
    (``no_username``). Not a Bitwarden read failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class Held(VaultError):
    """The item is held by a credential rotation (``agent_hold``): a skip,
    never a failure. `txid` is the rotation's id, or ``HOLD_MALFORMED``."""

    code = "held"

    def __init__(self, txid: str) -> None:
        super().__init__(f"held: rotation {txid} in progress")
        self.txid = txid


class FillOnly(VaultError):
    """A login, check, probe or challenge asked for a fill-only item
    (``agent_fill_only``, tp#1082 D5): a skip with code ``fill_only``,
    never a failure."""

    code = "fill_only"

    def __init__(self, site: str) -> None:
        super().__init__(fill_only_detail(site))
        self.site = site


def fill_only_detail(site: str) -> str:
    """The ``fill_only`` refusal's detail (names only)."""
    return (
        f"{site} is a fill-only item: the broker never logs in with it; agents "
        "fill it into Safari with safari.py -L"
    )


class NotFillable(VaultError):
    """``fill_secret`` refused the item on its fresh read: ``refused`` (a
    refused or username-only item) or ``not_enabled`` (no ``fill_enabled``
    opt-in). The message carries names only."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class BadSecretGate(VaultError):
    """The bootstrap's ``secret_gate`` is not one of ``SECRET_GATES``: every
    secret read is refused (fail closed); logins are not affected."""


class SecretsNotConfigured(VaultError):
    """The bootstrap names no secrets collection (``secret``/``totp`` refuse)."""


@dataclass(frozen=True)
class Secret:
    """Login secret for one site. ``repr`` is redacted on purpose.

    `mode` ``username-only``: the item's username IS the credential (an
    account number). It is carried as `password` — the diagnostics' masking,
    the field checks and the tripwire treat it as the secret — and `username`
    stays empty, so no path types or shows it as a user name."""

    username: str = field(repr=False)
    password: str = field(repr=False)
    totp_seed: str | None = field(default=None, repr=False)
    mode: str = PASSWORD_MODE

    def __repr__(self) -> str:
        return "Secret(<redacted>)"

    @property
    def identity(self) -> str:
        """WHICH account this secret logs into, for an identity proof (WS5):
        the username — for a username-only login the account number, which
        is the secret itself (compare it in the page, never print it)."""
        return self.password if self.mode == USERNAME_ONLY else self.username


@dataclass(frozen=True)
class SiteItem:  # pylint: disable=too-many-instance-attributes
    """One vault item as the broker sees it — no secret fields."""

    site: str
    name: str
    fill_origins: list[str] = field(default_factory=list)
    cookie_hosts: list[str] = field(default_factory=list)
    cookie_names: list[str] | None = None
    storage_keys: dict[str, list[str]] = field(default_factory=dict)
    # `agent_cookie_scopes` (WS5 S4c): the cookie scopes WITH a path (a
    # Keycloak realm); () = every cookie host at path "/". `cookie_hosts`
    # then holds their hosts, for readers that predate `scope_v`.
    cookie_scopes: tuple[_identity.CookieScope, ...] = ()
    login_url: str = ""
    check_url: str = ""
    logged_in_selector: str | None = None
    # Which authenticator to answer when the account has several (Keycloak's
    # "selectedCredentialId" choice): a substring of its label, e.g. "Mac m1".
    otp_label: str | None = None
    # `agent_fresh_login`: every login first clears the broker profile's cookies
    # for the site's cookie hosts and fill origins, so the login runs through
    # the identity provider again and its session-only SSO cookie is created in
    # THIS run (and exported, when `cookie_hosts` names the IdP host).
    fresh_login: bool = False
    # `agent_pre_click`: CSS of an element clicked ONCE (if it shows, and only
    # while page and element are on a fill origin) before the login fields are
    # looked for — e.g. Jellyfin's "Manual login" button behind its user picker.
    pre_click: str | None = None
    # `agent_attempt_group`: an opaque slug shared by every item that logs into
    # ONE account (e.g. two shop domains on one identity provider); the broker
    # limiter then enforces its rules on `group:<id>` too.
    attempt_group: str | None = None
    # `agent_proof_origins`: further origins (besides the check URL's) where
    # the logged-in proof may end after redirects.
    proof_origins: list[str] = field(default_factory=list)
    # `agent_session_refresh`: the refresher (``recipes.SESSION_REFRESHERS``)
    # that renews a storage token before a reused profile is exported; "none"
    # switches a built-in default off; None = the default for the site id.
    session_refresh: str | None = None
    # `agent_no_submit`, the site in ``NO_SUBMIT_SITES`` or a fill origin on
    # ``NO_SUBMIT_DOMAINS``: the login runner never asks for the secret, so it
    # never types or submits a password for this site (``submit_disabled``); a
    # reusable broker profile is still exported.
    no_submit: bool = False
    # `agent_max_session_days`: the server ends a session this many days after
    # its login, however much it is used (Calibre-Web Automated: 31 days, the
    # row's expiry is set at login and never extended). The client then asks
    # for a fresh login once its last proven fresh authentication is this old,
    # while the session still works. Only with `agent_fresh_login` (a reused
    # broker profile would hand back the same ageing session). None = no limit.
    max_session_days: int | None = None
    # `agent_login_mode`: ``password`` (default) or ``username-only`` (the
    # username alone is typed and submitted; see ``Secret``).
    login_mode: str = PASSWORD_MODE
    # `agent_safari_fill` (tp#1082 D2): Albert opted this login item in for
    # the ``safari_fill`` op — its username / password / TOTP code may be
    # handed to his uid for a fill into his own Safari. Read through
    # `fill_enabled`, never directly.
    safari_fill: bool = False
    # `agent_fill_only` (tp#1082 D5): the broker NEVER logs in with this item
    # (no check URL, sentinel, cookie scope or identity); only ``safari_fill``
    # serves it. Implies the fill opt-in (`fill_enabled`); read the login
    # side through `loginable`.
    fill_only: bool = False
    refused: str | None = None
    item_id: str = ""
    # Bitwarden `revisionDate` (ISO string, "" when absent or malformed).
    revision: str = ""
    # `agent_hold` (tp#965): a rotation's txid, ``HOLD_MALFORMED``, or "".
    hold: str = ""
    # --- WS5 (tp#833, broker/identity.py): accounts sharing one cookie scope.
    # `agent_instance`: the browser instance the item lives in ("" = the
    # shared 9222 browser, else identity.ROLE_INSTANCES).
    instance: str = ""
    # `agent_privilege`: admin | user | readonly ("" = not declared;
    # mandatory on a multi-account item and with `agent_identity`).
    privilege: str = ""
    # `agent_identity`: the reviewed recipe (identity.IDENTITIES) that proves
    # WHICH account a session holds; "" = none.
    identity: str = ""
    # `agent_same_account_as`: the site id of the item that logs into the
    # same account — declared on BOTH items, else both are refused.
    same_account_as: str = ""
    # `agent_alias`: a name the group's default member also answers to.
    alias: str = ""
    # The item's scope overlaps another account's item (any instance): set
    # by `build_items` over the whole collection.
    multi_account: bool = False
    # The login's username, for the broker's identity proof, the challenge
    # ops and the account tag ONLY: never in `public()`, a log or an error.
    account_name: str = field(default="", repr=False, compare=False)

    def identity_view(self) -> dict[str, Any]:
        """The WS5 fields of the ``sites`` view (no account name, no tag)."""
        return {
            "instance": self.instance,
            "privilege": self.privilege or None,
            "identity": self.identity or None,
            "alias": self.alias or None,
            "same_account_as": [self.same_account_as] if self.same_account_as else [],
            "multi_account": self.multi_account,
            "identity_v": _identity.IDENTITY_V,
        }

    @property
    def scopes(self) -> tuple[_identity.CookieScope, ...]:
        """The item's cookie scopes: `cookie_scopes`, else every cookie host
        at path "/" (the whole host)."""
        if self.cookie_scopes:
            return tuple(self.cookie_scopes)
        return tuple(
            s for s in (_identity.CookieScope(h) for h in self.cookie_hosts) if s.host
        )

    @property
    def identity_recipe(self) -> _identity.IdentityRecipe | None:
        """The recipe this item may use (`identity.item_recipe`: usable, its
        site and check origin allowed, its privilege covered), else None."""
        return _identity.item_recipe(
            self.identity,
            site=self.site,
            check_url=self.check_url or self.login_url,
            privilege=self.privilege,
        )

    @property
    def loginable(self) -> bool:
        """May any broker path log in, check, probe, challenge, schedule or
        export for this item? False for a fill-only item (tp#1082 D5) —
        every such path answers ``fill_only`` before anything else."""
        return not self.fill_only

    @property
    def has_proof(self) -> bool:
        """The STRICT proof is possible: an authenticated DOM sentinel exists,
        or the site has a registered server proof (``recipes.PROOFS``: CSCS
        asks its API with the stored token). Without one only the old, weaker
        proof is left: never for a scheduled login."""
        return bool(self.logged_in_selector) or has_server_proof(self.site)

    @property
    def limiter_keys(self) -> list[str]:
        """The broker limiter keys of a login: the site, plus its group."""
        keys = [self.site]
        if self.attempt_group:
            keys.append(f"group:{self.attempt_group}")
        return keys

    @property
    def bundle_spec(self) -> SiteBundleSpec:
        """What may be exported for this site."""
        return SiteBundleSpec(
            cookie_hosts=list(self.cookie_hosts),
            cookie_names=list(self.cookie_names) if self.cookie_names else None,
            storage_keys={k: list(v) for k, v in self.storage_keys.items()},
            cookie_scopes=self.scopes,
        )

    def public(self) -> dict[str, Any]:
        """The ``sites`` view: ids, origins and scope — never a secret."""
        return {
            "site": self.site,
            "name": self.name,
            "fill_origins": list(self.fill_origins),
            "cookie_hosts": list(self.cookie_hosts),
            # WS5 S4c: the scopes with their paths; a reader that predates
            # `scope_v` uses `cookie_hosts` (host-wide: fail closed)
            "cookie_scopes": [s.view() for s in self.scopes],
            "scope_v": _identity.SCOPE_V,
            "cookie_names": list(self.cookie_names) if self.cookie_names else None,
            "storage_origins": sorted(self.storage_keys),
            "login_url": self.login_url,
            "check_url": self.check_url,
            "logged_in_selector": self.logged_in_selector,
            "fresh_login": self.fresh_login,
            "pre_click": self.pre_click,
            **self.identity_view(),
            "attempt_group": self.attempt_group,
            "sentinel": bool(self.logged_in_selector),
            # the strict proof is possible (sentinel OR a server proof): what
            # agent-login's needs-sentinel / promotion gates read
            "strict_proof": self.has_proof,
            "proof_origins": list(self.proof_origins),
            "storage_keys": {o: list(k) for o, k in self.storage_keys.items()},
            "session_refresh": session_refresh_name(self),
            "no_submit": self.no_submit or self.site in NO_SUBMIT_SITES,
            "max_session_days": self.max_session_days,
            # a flag, not the mode's name: the `sites` view never says
            # "password" (a leak canary in the tests checks for the word)
            "username_only": self.login_mode == USERNAME_ONLY,
            "safari_fill": self.safari_fill,
            "fill_only": self.fill_only,
            "refused": self.refused is not None,
            "reason": self.refused or "",
            # tp#965: non-secret metadata for credctl's guard index / tail
            "item_id": view_item_id(self.item_id),
            "revision": self.revision,
            **hold_view(self.hold),
        }


def view_item_id(item_id: str) -> str:
    """A Bitwarden item id as the views show it ("" unless id-shaped)."""
    return item_id if _ITEM_ID_RE.match(item_id) else ""


def hold_view(hold: str) -> dict[str, Any]:
    """``held`` + ``held_txid`` (a validated txid, else None) of the views."""
    return {
        "held": bool(hold),
        "held_txid": hold if TXID_RE.match(hold) else None,
    }


def item_hold(fields: Mapping[str, str]) -> str:
    """`agent_hold` of an item: "" (none), its txid, or ``HOLD_MALFORMED``."""
    raw = fields.get("agent_hold", "").strip()
    if not raw:
        return ""
    return raw if TXID_RE.match(raw) else HOLD_MALFORMED


def item_revision(item: Mapping[str, Any]) -> str:
    """The item's Bitwarden ``revisionDate`` ("" when absent or malformed)."""
    raw = item.get("revisionDate")
    return raw if isinstance(raw, str) and _REVISION_RE.match(raw) else ""


# (login collection id, secrets collection id or None)
Membership = tuple[str, str | None]


def collection_membership(
    raw: Mapping[str, Any], login_coll: str, secrets_coll: str | None
) -> str:
    """``ok`` | ``unreadable`` | ``dual`` for one raw Bitwarden item, by ITS
    OWN ``collectionIds`` (never its fields or name): not a list of non-empty
    strings = unreadable; naming both the login collection and the
    configured secrets collection = dual. The broker refuses both on both
    sides; the onboarding review calls this same function."""
    colls = raw.get("collectionIds") if isinstance(raw, Mapping) else None
    if not isinstance(colls, list) or not all(isinstance(c, str) and c for c in colls):
        return MEMBERSHIP_UNREADABLE
    if login_coll and secrets_coll and login_coll in colls and secrets_coll in colls:
        return MEMBERSHIP_DUAL
    return MEMBERSHIP_OK


def membership_refusal(
    raw: Mapping[str, Any],
    membership: Membership | None,
    gate: str = GATE_COLLECTIONS,
) -> str:
    """The fixed refusal of `raw`'s collection membership, or '' (also when
    `membership` is None: no collection ids known, e.g. a legacy fixture).
    In mode ``agent_script`` an item in both collections is not refused (the
    flag decides); an unreadable membership is refused in every mode."""
    if membership is None:
        return ""
    status = collection_membership(raw, membership[0], membership[1])
    if status == MEMBERSHIP_DUAL and gate == GATE_AGENT_SCRIPT:
        return ""
    return MEMBERSHIP_REASONS.get(status, "")


def agent_script_flag(fields: Mapping[str, str]) -> bool | None:
    """An item's ``agent_script`` field: True, False (absent or false) or
    None (malformed — callers refuse it, fail closed)."""
    return _parse_flag(fields.get("agent_script", ""))


def flag_view(flag: bool | None) -> bool | str:
    """``agent_script`` as the views show it: true, false or "malformed"."""
    return "malformed" if flag is None else flag


def is_script_only(raw: Mapping[str, Any]) -> bool:
    """An item that is no login: neither ``agent_site`` nor
    ``agent_fill_origins``, whatever its ``agent_script`` value (mode
    agent_script leaves it out of the sites). Whether ``secret-run`` may
    inject it is still the ``agent_script`` flag alone: an unflagged one is
    refused there with ``no_agent_script``."""
    fields = _fields(raw)
    return (
        not fields.get("agent_site", "").strip()
        and not fields.get("agent_fill_origins", "").strip()
    )


class Vault(Protocol):
    """The broker's view of the credential store."""

    def items(self) -> list[SiteItem]:
        """Every item of the collection, refused ones included."""

    def secret(self, site: str) -> Secret:
        """The LOGIN secret of a non-refused site (VaultError otherwise, and for
        a no-submit site)."""

    def fill_secret(self, site: str) -> Secret:
        """The secret of an opted-in site for ``safari_fill``: ``secret`` minus
        the no-submit refusal; a held item raises ``Held``, a refused,
        username-only or not opted-in one ``NotFillable``."""

    def secret_items(self) -> list[SecretItem]:
        """Items of the secrets collection (SecretsNotConfigured without one)."""

    def secret_values(self, secret_id: str) -> SecretValues:
        """The exposed values of one secrets item (VaultError when unknown)."""

    def service_values(self, secret_id: str) -> SecretValues | str:
        """tp#1303: a ``SERVICE_ITEMS`` item's values, or its refusal code."""

    def leak_snapshot(self) -> LeakSnapshot:
        """tp#3939: ONE uncached read of everything a leak-check label can name."""

    def invalidate(self) -> int:
        """Drop every cached value; returns the new cache generation."""

    def secret_gate(self) -> tuple[str, str]:
        """(the configured ``secret_gate`` as written, its ``secret_gate_since``
        or "") — an unknown gate is returned as is (the ops refuse it)."""


def safe_name(text: str, n: int, *, prefix: str = "item") -> str:
    """`text` when it matches ``SAFE_NAME_RE``, else ``<prefix>-<n>``: names that
    reach a response, an audit line or ``agents.md`` can never carry a value
    somebody stored AS a name."""
    return text if SAFE_NAME_RE.match(text) else f"{prefix}-{n}"


@dataclass(frozen=True)
class SecretValues:
    """The exposed values of one secrets item. ``repr`` is redacted on purpose."""

    fields: Mapping[str, str] = field(default_factory=dict, repr=False)
    totp_seed: str | None = field(default=None, repr=False)

    def __repr__(self) -> str:
        return "SecretValues(<redacted>)"

    def nbytes(self) -> int:
        """Approximate size, for the cache's byte cap."""
        size = sum(
            len(k) + len(v.encode("utf-8", "surrogateescape"))
            for k, v in self.fields.items()
        )
        return size + len(self.totp_seed or "")


@dataclass(frozen=True)
class SecretItem:  # pylint: disable=too-many-instance-attributes
    """One item of the secrets collection as agents may see it — no values.

    `listed` = the field names an agent may request (``password`` + the item's
    ``agent_secret_fields``); `fields` = those of them that hold a value.
    """

    secret_id: str
    name: str
    fields: tuple[str, ...] = ()
    listed: tuple[str, ...] = ()
    has_totp: bool = False
    allow_short: bool = False
    # `agent_secret_username_is_credential`: this item's USERNAME is a live
    # credential (an account number, an application key), so it stays in the
    # leak inventory; other usernames are identifiers and are not (tp#1138).
    username_is_credential: bool = False
    short: bool = False
    refused: str | None = None
    item_id: str = ""
    revision: str = ""
    kind: str = KIND_SECRET
    agent_script: bool | None = False
    # `code`: why THIS mode refuses it (GATE_OK when served); `gate_code`: what
    # mode agent_script answers (equal to `code` in that mode).
    code: str = GATE_OK
    gate_code: str = GATE_OK

    def public(self) -> dict[str, Any]:
        """The ``secrets`` view: ids and field NAMES — never a value or seed."""
        return {
            "kind": self.kind,
            "agent_script": flag_view(self.agent_script),
            "gate_code": self.gate_code,
            "id": self.secret_id,
            "name": self.name,
            "fields": list(self.fields),
            "has_totp": self.has_totp,
            "short": self.short,
            "refused": self.refused is not None,
            "reason": self.refused or "",
            "item_id": view_item_id(self.item_id),
            "revision": self.revision,
        }


_BUILTIN_FIELDS = ("password", "username", "notes")


def _custom_field_counts(item: Mapping[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in item.get("fields") or []:
        if isinstance(f, Mapping) and f.get("name"):
            name = str(f["name"])
            counts[name] = counts.get(name, 0) + 1
    return counts


def _builtin_value(item: Mapping[str, Any], name: str) -> str:
    login = item.get("login") or {}
    if not isinstance(login, Mapping):
        login = {}
    if name == "notes":
        raw = item.get("notes")
    else:
        raw = login.get(name)
    return "" if raw is None else str(raw)


def value_bytes(value: str) -> int:
    """UTF-8 length of `value` (what the variant policy measures)."""
    return len(value.encode("utf-8", "surrogateescape"))


def is_short(value: str) -> bool:
    """Shorter than the variant policy's 8 bytes: masked and registered
    raw-only, so the item must opt in with ``agent_secret_allow_short``."""
    return value_bytes(value) < SHORT_BELOW_BYTES


def mentions_no_submit_domain(text: str) -> bool:
    """True when `text` (a URI as written, a Bitwarden regex included) names a
    ``NO_SUBMIT_DOMAINS`` domain: lowercased, backslashes and ``[.]`` dropped."""
    norm = text.lower().replace("\\", "").replace("[.]", ".")
    return _NO_SUBMIT_TOKEN_RE.search(norm) is not None


def _no_submit_reason(item: Mapping[str, Any], fields: Mapping[str, str]) -> str | None:
    """Why the secret ops refuse a secrets-collection item that is (a copy of)
    a no-submit login, else None: its ``agent_no_submit`` says so (or is
    malformed), its ``agent_site`` is in ``NO_SUBMIT_SITES``, or a fill origin /
    login URI names a ``NO_SUBMIT_DOMAINS`` domain. An origin or URI that
    cannot be read is refused too (``malformed URI``: fail closed) — covers a
    secrets collection holding a copy, or one configured equal to agent-logins."""
    texts, problem = _item_origin_texts(item, fields)
    if (
        # true, or a malformed value: fail closed
        _parse_flag(fields.get("agent_no_submit", "")) is not False
        or (fields.get("agent_site") or "").strip().lower() in NO_SUBMIT_SITES
        or any(mentions_no_submit_domain(t) for t in texts)
    ):
        return NO_SUBMIT_SECRET
    if not problem:
        try:
            return NO_SUBMIT_SECRET if no_submit_by_origin(texts) else None
        except ValueError:
            problem = "unparsable"
    return f"malformed URI ({problem}): cannot tell whether it is a no-submit login"


def _item_origin_texts(
    item: Mapping[str, Any], fields: Mapping[str, str]
) -> tuple[list[str], str]:
    """(an item's ``agent_fill_origins`` + login URIs as written, the first
    structural problem or ''). Fixed problem texts only (never a value)."""
    raw_origins = fields.get("agent_fill_origins", "").strip()
    texts = _split_list(raw_origins)
    problem = ""
    if raw_origins:
        try:
            parse_fill_origins(raw_origins)  # the login items' strict parser
        except ValueError:
            problem = "bad agent_fill_origins"
    login = item.get("login") or {}
    uris = login.get("uris") if isinstance(login, Mapping) else None
    if not isinstance(login, Mapping) or not isinstance(uris or [], list):
        return texts, "login block"
    for uri in uris or []:
        if not isinstance(uri, Mapping):
            problem = problem or "login URI entry"
        elif uri.get("uri"):
            texts.append(str(uri["uri"]))
    return texts, problem


# A flat validator: one early refusal per rule, in field order.
# pylint: disable-next=too-many-locals,too-many-return-statements,too-many-branches,too-many-statements
def secret_item_from_json(
    item: Mapping[str, Any],
    n: int,
    *,
    kind: str = KIND_SECRET,
    login_ids: bool = False,
    username_secret: bool = False,
) -> tuple[SecretItem, SecretValues | None]:
    """Build a ``SecretItem`` (+ its values) from a Bitwarden item JSON; problems
    become ``refused`` (with their ``code``) and carry no values. `n` numbers
    unsafe names.

    `login_ids`: the id falls back to ``agent_site`` before the name slug (an
    item read from the login collection only, mode agent_script). A legacy
    secrets item keeps ``agent_secret_id`` → name slug in every mode.
    `username_secret`: a username-only login exposes its username as
    ``password`` (only for an item with ``agent_script=true`` in mode
    agent_script); otherwise it is refused as today."""
    raw_name = str(item.get("name") or "")
    name = safe_name(raw_name, n)
    fields = _fields(item)
    item_id = str(item.get("id") or "")
    revision = item_revision(item)
    raw_id = (fields.get("agent_secret_id") or "").strip().lower()
    if not raw_id and login_ids:
        raw_id = (fields.get("agent_site") or "").strip().lower()
    raw_id = raw_id or slugify(raw_name)
    secret_id = raw_id if SITE_ID_RE.match(raw_id) else f"item-{n}"
    flag = agent_script_flag(fields)

    def refused(reason: str, code: str = GATE_INVALID) -> tuple[SecretItem, None]:
        return (
            SecretItem(
                secret_id,
                name,
                item_id=item_id,
                revision=revision,
                refused=reason,
                kind=kind,
                agent_script=flag,
                code=code,
                gate_code=code,
            ),
            None,
        )

    if not SITE_ID_RE.match(raw_id):
        return refused("invalid agent_secret_id")
    if raw_id.startswith(FILL_LABEL_PREFIX):
        # the leak-check labels of `safari_fill` live under this prefix
        return refused(f"agent_secret_id prefix {FILL_LABEL_PREFIX} is reserved")
    why = _no_submit_reason(item, fields)
    if why:
        return refused(why, GATE_NO_SUBMIT if why == NO_SUBMIT_SECRET else GATE_INVALID)
    if _parse_flag(fields.get("agent_fill_only", "")) is not False:
        # true, or a malformed value: fail closed (tp#1082 D5)
        return refused(FILL_ONLY_SECRET, GATE_FILL_ONLY)
    mode, _problem = login_mode(fields.get("agent_login_mode", ""))
    account_only = False
    if mode == USERNAME_ONLY and username_secret:
        account_only = True
    elif mode != PASSWORD_MODE:
        # A (copy of a) username-only login: its username is the credential.
        # A malformed mode fails closed: it may be meant as username-only.
        if mode == USERNAME_ONLY:
            return refused(USERNAME_ONLY_SECRET, GATE_USERNAME_ONLY)
        return refused(
            "bad agent_login_mode: cannot tell whether it is a username-only login"
        )
    counts = _custom_field_counts(item)
    if any(c > 1 for c in counts.values()):
        return refused("duplicate custom field names")
    allow_short = _parse_flag(fields.get("agent_secret_allow_short", ""))
    if allow_short is None:
        return refused("bad agent_secret_allow_short (true or false)")
    username_is_credential = _parse_flag(
        fields.get("agent_secret_username_is_credential", "")
    )
    if username_is_credential is None:
        return refused("bad agent_secret_username_is_credential (true or false)")
    listed_raw = ["password", *_split_list(fields.get("agent_secret_fields", ""))]
    listed: list[str] = []
    values: dict[str, str] = {}
    for k, fname in enumerate(listed_raw):
        if fname.lower() in ("totp", "seed", "totp_seed"):
            return refused("the TOTP seed is never a field (use the totp op)")
        if fname.startswith("agent_"):
            return refused(
                f"configuration field {safe_name(fname, k, prefix='field')} cannot be exposed"
            )
        shown = safe_name(fname, k, prefix="field")
        if shown in listed:
            continue
        listed.append(shown)
        if account_only and fname == "password":
            # the account number IS the credential (agent_script authorized it)
            value = _builtin_value(item, "username").strip()
        elif fname in _BUILTIN_FIELDS:
            value = _builtin_value(item, fname)
        else:
            value = fields.get(fname, "")
        if value:
            values[shown] = value
    short = False
    for value in values.values():
        if not value.strip():
            return refused("a value is whitespace only")
        if value_bytes(value) < MIN_SECRET_BYTES:
            return refused(
                f"a value is shorter than {MIN_SECRET_BYTES} bytes (too short to mask)"
            )
        if is_short(value):
            if not allow_short:
                return refused(
                    f"a value is shorter than {SHORT_BELOW_BYTES} bytes (too short to mask; "
                    "set agent_secret_allow_short=true to mask it raw-only)"
                )
            short = True
    login = item.get("login") or {}
    totp = login.get("totp") if isinstance(login, Mapping) else None
    seed = str(totp) if totp else None
    public = SecretItem(
        secret_id=secret_id,
        name=name,
        fields=tuple(f for f in listed if f in values),
        listed=tuple(listed),
        has_totp=seed is not None,
        allow_short=allow_short,
        username_is_credential=username_is_credential,
        short=short,
        item_id=item_id,
        revision=revision,
        kind=kind,
        agent_script=flag,
    )
    return public, SecretValues(fields=values, totp_seed=seed)


@dataclass(frozen=True)
class SecretEntry:
    """One raw item of the secret read and which collection(s) listed it."""

    raw: Mapping[str, Any]
    in_login: bool = False
    in_secrets: bool = True


def secret_entries(
    secrets_raw: list[Any], login_raw: list[Any] | None = None
) -> list[SecretEntry]:
    """The entries of one secret read. With `login_raw` (mode agent_script):
    both reads, an item listed by both (same id-shaped Bitwarden id) merged
    into ONE entry; items without such an id are never merged."""
    entries: list[SecretEntry] = []
    by_id: dict[str, int] = {}
    for raw in login_raw or []:
        if not isinstance(raw, Mapping):
            continue
        item_id = view_item_id(str(raw.get("id") or ""))
        if item_id and item_id in by_id:
            continue  # the same item twice in one read: keep the first
        if item_id:
            by_id[item_id] = len(entries)
        entries.append(SecretEntry(raw, in_login=True, in_secrets=False))
    for raw in secrets_raw:
        if not isinstance(raw, Mapping):
            continue
        item_id = view_item_id(str(raw.get("id") or ""))
        if item_id and item_id in by_id:
            idx = by_id[item_id]
            if entries[idx].in_login and not entries[idx].in_secrets:
                entries[idx] = SecretEntry(entries[idx].raw, True, True)
            continue
        if item_id:
            by_id[item_id] = len(entries)
        entries.append(SecretEntry(raw, in_login=False, in_secrets=True))
    return entries


_GATE_REASONS = {
    GATE_UNREADABLE: MEMBERSHIP_REASONS[MEMBERSHIP_UNREADABLE],
    GATE_BAD_FLAG: BAD_AGENT_SCRIPT,
    GATE_NO_FLAG: NO_AGENT_SCRIPT,
    GATE_HELD: HELD_SECRET,
    GATE_DUPLICATE: DUPLICATE_SECRET_ID,
    GATE_SERVICE_ONLY: SERVICE_ONLY_SECRET,
}


def _strict_judgement(
    entry: SecretEntry, n: int, membership: Membership | None
) -> tuple[SecretItem, SecretValues | None]:
    """What mode agent_script answers for `entry` (before the duplicate rule)."""
    raw = entry.raw
    fields = _fields(raw)
    flag = agent_script_flag(fields)
    kind = KIND_LOGIN if entry.in_login else KIND_SECRET
    it, vals = secret_item_from_json(
        raw,
        n,
        kind=kind,
        login_ids=not entry.in_secrets,
        username_secret=flag is True,
    )
    if membership_refusal(raw, membership, GATE_AGENT_SCRIPT):
        code = GATE_UNREADABLE
    elif flag is None:
        code = GATE_BAD_FLAG
    elif flag is False:
        code = GATE_NO_FLAG
    elif item_hold(fields):
        code = GATE_HELD
    else:
        code = it.code
    if code == GATE_OK:
        return replace(it, gate_code=GATE_OK), vals
    return (
        replace(
            it,
            fields=(),
            listed=(),
            has_totp=False,
            refused=_GATE_REASONS.get(code) or it.refused or code,
            code=code,
            gate_code=code,
        ),
        None,
    )


def _refused_copy(it: SecretItem, reason: str, code: str) -> SecretItem:
    return replace(it, fields=(), listed=(), has_totp=False, refused=reason, code=code)


# One pass per mode over the entries; the branches are the gate table.
# pylint: disable-next=too-many-locals,too-many-branches
def build_secret_items(
    raw_items: list[Any],
    *,
    membership: Membership | None = None,
    gate: str = GATE_COLLECTIONS,
    login_raw: list[Any] | None = None,
) -> tuple[list[SecretItem], dict[str, SecretValues]]:
    """All secret items and the values of the served ones, keyed by id.

    Mode ``collections``/``report`` (tp#965, unchanged): `raw_items` is the
    secrets collection; a second item claiming a taken id is refused; an
    item whose ``collectionIds`` are unreadable or name both collections is
    refused. Every item also carries ``gate_code`` = what mode agent_script
    would answer. Mode ``agent_script``: the login read (`login_raw`) and the
    legacy secrets read, merged by item id; only an item with
    ``agent_script=true`` is served; two FLAGGED (or malformed) items
    claiming one id are both refused (``duplicate_id``) — an unflagged item
    claims no id."""
    if gate not in SECRET_GATES:
        raise BadSecretGate(
            f"unknown secret_gate {safe_name(gate, 0, prefix='gate')!r}"
        )
    strict_mode = gate == GATE_AGENT_SCRIPT
    entries = secret_entries(raw_items, login_raw if strict_mode else None)
    judged: list[tuple[SecretItem, SecretValues | None]] = []
    n = 0
    for entry in entries:
        n += 1
        strict, strict_vals = _strict_judgement(entry, n, membership)
        if strict_mode:
            judged.append((strict, strict_vals))
            continue
        it, vals = secret_item_from_json(entry.raw, n)
        why = membership_refusal(entry.raw, membership)
        if why:
            code = (
                GATE_UNREADABLE
                if why == MEMBERSHIP_REASONS[MEMBERSHIP_UNREADABLE]
                else GATE_INVALID
            )
            it, vals = _refused_copy(it, why, code), None
        judged.append((replace(it, gate_code=strict.gate_code), vals))
    # the duplicate rule (preview in the other modes)
    claims: dict[str, int] = {}
    for it, _vals in judged:
        if it.agent_script is not False:
            claims[it.secret_id] = claims.get(it.secret_id, 0) + 1
    items: list[SecretItem] = []
    values: dict[str, SecretValues] = {}
    seen: set[str] = set()
    for it, vals in judged:
        duplicate = it.agent_script is not False and claims.get(it.secret_id, 0) > 1
        if duplicate:
            it = replace(it, gate_code=GATE_DUPLICATE)
        if strict_mode:
            if duplicate:
                it, vals = _refused_copy(it, DUPLICATE_SECRET_ID, GATE_DUPLICATE), None
        elif it.secret_id in seen:
            it = _refused_copy(it, "duplicate agent_secret_id", GATE_DUPLICATE)
            vals = None
        seen.add(it.secret_id)
        if it.secret_id in SERVICE_ITEMS:  # tp#1303: never a secret-run value
            it = replace(
                _refused_copy(it, SERVICE_ONLY_SECRET, GATE_SERVICE_ONLY),
                gate_code=GATE_SERVICE_ONLY,
            )
            vals = None
        items.append(it)
        if vals is not None and it.refused is None:
            values[it.secret_id] = vals
    return items, values


def build_service_values(
    raw_items: list[Any],
    *,
    membership: Membership | None = None,
    gate: str = GATE_COLLECTIONS,
    login_raw: list[Any] | None = None,
) -> dict[str, SecretValues | str]:
    """tp#1303: {id: its values, or a refusal code} for every ``SERVICE_ITEMS`` id
    in one secret read. Codes: ``held`` (agent_hold set: a credctl rotation runs),
    ``duplicate_id`` (two items claim the id), ``membership_unreadable``, or the
    item's own refusal code (``invalid_item``, ...). The ``agent_script`` flag
    does not matter: the binding is the table, not the vault field."""
    strict_mode = gate == GATE_AGENT_SCRIPT
    entries = secret_entries(raw_items, login_raw if strict_mode else None)
    out: dict[str, SecretValues | str] = {}
    n = 0
    for entry in entries:
        n += 1
        it, vals = secret_item_from_json(
            entry.raw,
            n,
            kind=KIND_LOGIN if entry.in_login else KIND_SECRET,
            login_ids=strict_mode and not entry.in_secrets,
        )
        sid = it.secret_id
        if sid not in SERVICE_ITEMS:
            continue
        if sid in out:
            out[sid] = GATE_DUPLICATE
            continue
        if membership_refusal(entry.raw, membership, gate):
            out[sid] = GATE_UNREADABLE
        elif item_hold(_fields(entry.raw)):
            out[sid] = GATE_HELD
        elif it.refused is not None or vals is None:
            out[sid] = it.code if it.code != GATE_OK else GATE_INVALID
        else:
            out[sid] = vals
    return out


def resolve_secret(items: list[SecretItem], secret_id: str) -> SecretItem | None:
    """The item a request for `secret_id` reaches: the one claiming owner (or
    its refused duplicate), else the first unflagged item of that id (refused
    ``no_agent_script``), else None."""
    owners = [it for it in items if it.secret_id == secret_id]
    if not owners:
        return None
    served = [it for it in owners if it.refused is None]
    if served:
        return served[0]
    claiming = [it for it in owners if it.agent_script is not False]
    return (claiming or owners)[0]


def filter_org(raw_items: list[Any], org_id: str | None, coll_id: str) -> list[Any]:
    """With `org_id` set: only items of that organisation that list `coll_id`
    (a collection id is only unique together with its organisation). An item
    of the organisation whose ``collectionIds`` is not a list stays: the
    membership rule refuses it visibly instead of dropping it silently."""
    if not org_id:
        return list(raw_items)
    out = []
    for raw in raw_items:
        if not isinstance(raw, Mapping) or raw.get("organizationId") != org_id:
            continue
        colls = raw.get("collectionIds")
        if isinstance(colls, list) and coll_id not in colls:
            continue
        out.append(raw)
    return out


@dataclass(frozen=True)
class LeakSnapshot:  # pylint: disable=too-many-instance-attributes
    """tp#3939: one read of both collections, for pushing the leak-check labels
    again. Each lookup answers a value, raises ``ItemGone`` when the read shows
    no such item, and another ``VaultError`` when the item is there but not
    served. A read that shows no item at all proves nothing: never ``ItemGone``.
    ``repr`` is redacted on purpose."""

    logins: list[Any] = field(repr=False)
    items: list[SecretItem] = field(repr=False)
    values: Mapping[str, SecretValues] = field(repr=False)
    service: Mapping[str, SecretValues | str] = field(repr=False)
    gate: str = GATE_COLLECTIONS
    membership: Membership | None = None
    dev: bool = False
    # why the secret side was not read ("" = it was)
    secrets_problem: str = ""

    def secret_item(self, secret_id: str) -> SecretItem:
        """The item a request for `secret_id` reaches, refused or not."""
        if self.secrets_problem:
            raise VaultError(self.secrets_problem)
        if not self.items:
            raise VaultError("the vault read shows no items")
        hit = resolve_secret(self.items, secret_id)
        if hit is None:
            raise ItemGone(f"unknown secret {secret_id!r}")
        return hit

    def secret_values(self, secret_id: str) -> SecretValues:
        """The values of a secret item; of a ``SERVICE_ITEMS`` one too (the
        ``service_secret`` op registers that label)."""
        it = self.secret_item(secret_id)
        if secret_id in SERVICE_ITEMS:
            got = self.service.get(secret_id, "unknown")
            if isinstance(got, SecretValues):
                return got
            raise VaultError(f"{secret_id}: {got}")
        vals = self.values.get(secret_id)
        if vals is None:
            raise VaultError(f"{secret_id}: {it.code}")
        return vals

    def fill_secret(self, site: str) -> Secret:
        """As ``Vault.fill_secret``, from this read."""
        if not self.logins:
            raise VaultError("the vault read shows no items")
        return secret_from_json(
            _find(
                self.logins,
                site,
                dev=self.dev,
                membership=self.membership,
                gate=self.gate,
                fill=True,
            )
        )


class _SecretSource:
    """Cached, single-flight access to the secret read (mixin).

    Subclasses provide ``cache``, ``secret_gate``, ``_secrets_key`` (raises
    SecretsNotConfigured / BadSecretGate) and ``_load_secrets`` (one uncached
    read: (legacy secrets items, login items or None); a ``bw sync`` in it
    bumps the cache generation). The key holds the gate and every collection
    id, so a switch never serves an entry cached under another mode.
    """

    cache: VaultCache

    def secret_gate(self) -> tuple[str, str]:
        """(gate as configured, since)."""
        return GATE_COLLECTIONS, ""

    def _gate(self) -> str:
        gate = self.secret_gate()[0]
        if gate not in SECRET_GATES:
            raise BadSecretGate(BAD_SECRET_GATE)
        return gate

    def _secrets_key(self) -> tuple[str, ...]:
        raise SecretsNotConfigured(NO_SECRETS_COLLECTION)

    def _membership(self) -> Membership | None:
        """(login, secrets) collection ids for `collection_membership`;
        None = unknown (no membership rule)."""
        return None

    def _load_secrets(self, key: tuple[str, ...]) -> tuple[list[Any], list[Any] | None]:
        raise SecretsNotConfigured(NO_SECRETS_COLLECTION)

    def _load_leak(
        self, with_secrets: bool
    ) -> tuple[list[Any], list[Any]]:  # pragma: no cover - abstract
        """One uncached read: (legacy secrets items, login items)."""
        raise NotImplementedError

    def leak_snapshot(self) -> LeakSnapshot:
        """See ``Vault.leak_snapshot``."""
        problem = ""
        gate = self.secret_gate()[0]
        try:
            self._secrets_key()
        except (BadSecretGate, SecretsNotConfigured) as exc:
            problem = str(exc)
        raw, logins = self._load_leak(not problem)
        items: list[SecretItem] = []
        values: dict[str, SecretValues] = {}
        service: dict[str, SecretValues | str] = {}
        membership = self._membership()  # pylint: disable=assignment-from-none
        if not problem:
            login_raw = logins if gate == GATE_AGENT_SCRIPT else None
            items, values = build_secret_items(
                raw, membership=membership, gate=gate, login_raw=login_raw
            )
            service = build_service_values(
                raw, membership=membership, gate=gate, login_raw=login_raw
            )
        return LeakSnapshot(
            logins=logins,
            items=items,
            values=values,
            service=service,
            gate=gate if gate in SECRET_GATES else GATE_COLLECTIONS,
            membership=membership,
            dev=bool(getattr(self, "dev", False)),
            secrets_problem=problem,
        )

    def _revision(self) -> str | None:
        """tp#1963: the account revision now; None = unknown (read in full)."""
        return None

    def _memo_sites(self, login_raw: list[Any], gen: int, revision: str | None) -> None:
        """tp#1963: a secret read that listed the login collection (gate
        agent_script) also memoizes the site items it implies (no-op here)."""

    def _put_listing(
        self,
        key: tuple[str, ...],
        items: list[SecretItem],
        gen: int,
        revision: str | None,
    ) -> tuple[SecretItem, ...]:
        """Cache the secret listing of one read (and memo it at `revision`)."""
        listing = tuple(items)
        size = sum(len(json.dumps(it.public())) for it in items)
        self.cache.put(("items", *key), listing, size=size, generation=gen)
        if revision:
            self.cache.memo_put(("items", *key), revision, listing, generation=gen)
        return listing

    def _fill(
        self,
        key: tuple[str, ...],
        want: tuple[str, ...],
        revision: str | None = None,
    ) -> Any:
        """Under BW_LOCK: the cache again (a concurrent miss may have filled it),
        else ONE read that fills every entry of the collection. `revision`:
        the account revision read BEFORE this read (tags the listing)."""
        with BW_LOCK:
            hit = self.cache.get(want)
            if hit is not None:
                return hit
            raw, login_raw = self._load_secrets(key)
            gen = self.cache.generation
            if login_raw is not None:
                self._memo_sites(login_raw, gen, revision)
            items, values = build_secret_items(
                raw,
                membership=self._membership(),
                gate=key[0],
                login_raw=login_raw,
            )
            for sid, vals in values.items():
                self.cache.put(
                    ("values", *key, sid), vals, size=vals.nbytes(), generation=gen
                )
            bound = build_service_values(
                raw,
                membership=self._membership(),
                gate=key[0],
                login_raw=login_raw,
            )
            for sid in SERVICE_ITEMS:
                got = bound.get(sid, "unknown")
                size = got.nbytes() if isinstance(got, SecretValues) else len(got)
                self.cache.put(("service", *key, sid), got, size=size, generation=gen)
            if want[0] == "service":
                return bound.get(want[-1], "unknown")
            listing = self._put_listing(key, items, gen, revision)
            if want[0] == "items":
                return listing
            return values.get(want[-1])

    def secret_items(self) -> list[SecretItem]:
        """Every item of the secret read, refused ones included."""
        key = self._secrets_key()
        want = ("items", *key)
        hit = self.cache.get(want)
        if hit is None:
            revision = self._revision()  # pylint: disable=assignment-from-none
            if revision:
                hit = self.cache.memo_get(want, revision)
            if hit is None:
                hit = self._fill(key, want, revision)
        return list(hit)

    def secret_values(self, secret_id: str) -> SecretValues:
        """The values of a served secret item."""
        key = self._secrets_key()
        want = ("values", *key, secret_id)
        hit = self.cache.get(want)
        if hit is None:
            hit = self._fill(key, want, self._revision())
        if hit is None:
            raise VaultError(f"unknown or refused secret {secret_id!r}")
        assert isinstance(hit, SecretValues)
        return hit

    def service_values(self, secret_id: str) -> SecretValues | str:
        """tp#1303: the values of a ``SERVICE_ITEMS`` item, or its refusal code
        (``unknown`` when the read holds no such item). Only the
        ``service_secret`` op calls this."""
        if secret_id not in SERVICE_ITEMS:
            return "unknown"
        key = self._secrets_key()
        want = ("service", *key, secret_id)
        hit = self.cache.get(want)
        if hit is None:
            hit = self._fill(key, want, self._revision())
        assert isinstance(hit, (SecretValues, str))
        return hit

    def invalidate(self) -> int:
        """Bump the cache generation (rotation, SIGHUP)."""
        return self.cache.bump()


def slugify(name: str) -> str:
    """Default site id from an item name: lowercase, runs of non-alnum -> ``-``."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:64]


def _fields(item: Mapping[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for f in item.get("fields") or []:
        if isinstance(f, Mapping) and f.get("name"):
            out[str(f["name"])] = "" if f.get("value") is None else str(f["value"])
    return out


def _page_url_ok(url: str, *, dev: bool) -> bool:
    """An https page URL (``http://127.0.0.1…`` only in dev)."""
    if url.startswith("https://"):
        return True
    return dev and url.startswith("http://127.0.0.1")


def login_mode(raw: str) -> tuple[str | None, str]:
    """(mode, refusal reason or '') of an ``agent_login_mode`` value: empty or
    ``password`` -> ``password``, ``username-only`` -> ``username-only``
    (case-insensitive); anything else -> (None, reason)."""
    value = raw.strip().lower() or PASSWORD_MODE
    if value in LOGIN_MODES:
        return value, ""
    return None, f"bad agent_login_mode ({' or '.join(LOGIN_MODES)})"


_TRUE = frozenset({"true", "1", "yes", "on"})
_FALSE = frozenset({"", "false", "0", "no", "off"})


def _parse_flag(raw: str) -> bool | None:
    """A boolean custom field (``true``/``1``/``yes``/``on`` or the opposites,
    case-insensitive; empty = false); None for anything else."""
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    return None


# Playwright's own selector engines and pseudo-classes: not plain CSS, so a
# sentinel or click target would mean something else in the client's probe.
_PLAYWRIGHT_SELECTOR_RE = re.compile(
    r"(>>|^\s*//|^\s*\.\.|"
    # an engine prefix (`text=…`) — at the START only: `[data-testid=x]` is CSS
    r"^\s*(text|xpath|css|id|data-testid|data-test-id|data-test|role|nth|"
    r"internal|_react|_vue|visible)\s*=|"
    r":(has-text|text|text-is|text-matches|nth-match|right-of|left-of|above|"
    r"below|near)\(|:visible\b)",
    re.IGNORECASE,
)


def selector_ok(selector: str) -> bool:
    """One plain CSS selector on one line, at most 512 characters — no
    Playwright engine (``text=``, ``xpath=``, ``>>``, ``:has-text(`` …)."""
    if len(selector) > 512 or "\n" in selector or "\r" in selector:
        return False
    return _PLAYWRIGHT_SELECTOR_RE.search(selector) is None


def _split_list(raw: str) -> list[str]:
    return [p.strip() for p in re.split(r"[,\n]", raw) if p.strip()]


def no_submit_by_origin(fill_origins: list[str]) -> bool:
    """True when an origin/URL's host is on a ``NO_SUBMIT_DOMAINS`` domain.

    Canonical host: a value without a scheme is read as ``https://VALUE``,
    the host is lowercased and loses a trailing DNS dot (``id.galaxus.eu.``).
    An unparsable value raises ValueError (callers fail closed)."""
    for origin in fill_origins:
        raw = origin.strip()
        url = raw if "://" in raw else "https://" + raw
        host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
        if any(host == d or host.endswith("." + d) for d in NO_SUBMIT_DOMAINS):
            return True
    return False


def _site_domain(host: str) -> str:
    """``www.kleinanzeigen.de`` -> ``kleinanzeigen.de`` (last two labels; enough for
    the .de/.ch/.com sites this broker serves, and an IP or bare host stays as is)."""
    labels = host.split(".")
    if len(labels) <= 2 or host.replace(".", "").isdigit():
        return host
    return ".".join(labels[-2:])


def _known_site_for(fill_origins: list[str]) -> str | None:
    """The built-in site whose check URL shares a site domain with `fill_origins`."""
    domains = {
        _site_domain(o.split("://", 1)[1].split(":", 1)[0]) for o in fill_origins
    }
    for known, url in DEFAULT_CHECK_URLS.items():
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if _site_domain(host) in domains:
            return known
    return None


def _default_cookie_hosts(fill_origins: list[str], check_url: str) -> list[str]:
    """Default cookie scope: the check page's site domain (the session usually lives
    on ``.site.tld`` / ``www.``, not on the login host) plus the fill-origin hosts,
    minus identity providers. Cookies of an IdP host below an allowed domain are
    still dropped by the bundle filter."""
    hosts: list[str] = []
    candidates = [o.split("://", 1)[1].split(":", 1)[0] for o in fill_origins]
    if check_url:
        check_host = (urllib.parse.urlsplit(check_url).hostname or "").lower()
        if check_host:
            candidates.insert(0, _site_domain(check_host))
    for host in candidates:
        if host and not is_idp_host(host) and host not in hosts:
            hosts.append(host)
    return hosts


# A flat validator: one early `refused(...)` per field rule, in field order.
# pylint: disable-next=too-many-return-statements,too-many-branches,too-many-statements,too-many-locals
def site_item_from_json(item: Mapping[str, Any], *, dev: bool = False) -> SiteItem:
    """Build a ``SiteItem`` from a Bitwarden item JSON; problems become ``refused``."""
    name = str(item.get("name") or "")
    fields = _fields(item)
    site = (fields.get("agent_site") or "").strip().lower() or slugify(name)
    item_id = str(item.get("id") or "")
    revision = item_revision(item)
    hold = item_hold(fields)
    # tp#1082 D5: malformed = None (refused below; its scope then counts)
    fill_only = _parse_flag(fields.get("agent_fill_only", ""))

    def refused(reason: str) -> SiteItem:
        # WS3: a refused item keeps a VALID attempt group (one that does not
        # reveal the account): the broker's `forget` must never drop a group
        # key an item still declares, refused or not. A refused fill-only
        # item keeps its flag: it never takes part in the scope rules.
        group, _problem = _attempt_group(fields.get("agent_attempt_group", ""), item)
        return SiteItem(
            site=site,
            name=name,
            item_id=item_id,
            revision=revision,
            hold=hold,
            refused=reason,
            attempt_group=None if fill_only else group,
            fill_only=fill_only is True,
        )

    if not SITE_ID_RE.match(site):
        return refused("invalid agent_site id")
    if fill_only is None:
        return refused("bad agent_fill_only (true or false)")
    raw_origins = fields.get("agent_fill_origins", "").strip()
    if not raw_origins:
        return refused("missing agent_fill_origins")
    try:
        fill_origins = parse_fill_origins(raw_origins, dev=dev)
    except ValueError as exc:
        return refused(f"bad agent_fill_origins: {exc}")
    if fill_only:
        # before every login-only rule (check URL / sentinel, cookie hosts,
        # identity): those fields are ignored, never a refusal
        return _fill_only_item(refused, fields, site, fill_origins)
    if not fields.get("agent_site") and site not in DEFAULT_CHECK_URLS:
        # An item named e.g. "tutti.ch" still means the known site "tutti":
        # match the built-in sites by the fill origins' site domain.
        known = _known_site_for(fill_origins)
        if known and site.startswith(known):
            site = known

    names_raw = fields.get("agent_cookie_names", "").strip()
    cookie_names = _split_list(names_raw) or None

    storage_keys: dict[str, list[str]] = {}
    storage_raw = fields.get("agent_storage_keys", "").strip()
    if storage_raw:
        # WS3: the shared rule (broker/storage_rules.py) — the onboarding
        # review judges a view with the same function. Fixed reasons only.
        try:
            value = json.loads(storage_raw)
        except ValueError:
            return refused("bad agent_storage_keys: not JSON")
        parsed_keys, problem = parse_storage_keys(value, dev=dev)
        if parsed_keys is None:
            return refused(f"bad agent_storage_keys: {problem}")
        storage_keys = parsed_keys

    check_url = fields.get("agent_check_url", "").strip()
    if check_url and not _page_url_ok(check_url, dev=dev):
        return refused("bad agent_check_url")
    check_url = check_url or DEFAULT_CHECK_URLS.get(site, "")
    sentinel = (
        fields.get("agent_logged_in_selector", "").strip()
        or DEFAULT_LOGGED_IN_SELECTORS.get(site)
        or None
    )
    if not check_url and not sentinel:
        return refused("needs agent_check_url (or agent_logged_in_selector)")
    if sentinel is not None and not selector_ok(sentinel):
        return refused(
            "bad agent_logged_in_selector (one plain CSS selector, one line, ≤512 "
            "chars; no Playwright text=/xpath=/>>)"
        )
    hosts_raw = fields.get("agent_cookie_hosts", "").strip()
    cookie_scopes, problem = _cookie_scopes(
        fields.get("agent_cookie_scopes", ""), hosts_raw
    )
    if problem:
        return refused(problem)
    if cookie_scopes:
        cookie_hosts = list(dict.fromkeys(s.host for s in cookie_scopes))
    elif hosts_raw:
        cookie_hosts = [h.lstrip(".").lower() for h in _split_list(hosts_raw)]
    else:
        cookie_hosts = _default_cookie_hosts(fill_origins, check_url)
    if not cookie_hosts:
        return refused("no cookie host (set agent_cookie_hosts)")
    # No explicit login URL: start at the check URL — it redirects to the
    # login page WITH the state an Auth0-style login needs.
    login_url = (
        fields.get("agent_login_url", "").strip() or check_url or fill_origins[0] + "/"
    )
    if not _page_url_ok(login_url, dev=dev):
        return refused("bad agent_login_url")
    fresh_login = _parse_flag(fields.get("agent_fresh_login", ""))
    if fresh_login is None:
        return refused("bad agent_fresh_login (true or false)")
    pre_click = fields.get("agent_pre_click", "").strip() or None
    if pre_click is not None and not selector_ok(pre_click):
        return refused("bad agent_pre_click (one CSS selector, one line, ≤512 chars)")
    group, problem = _attempt_group(fields.get("agent_attempt_group", ""), item)
    if problem:
        return refused(problem)
    raw_proof = fields.get("agent_proof_origins", "").strip()
    try:
        proof_origins = parse_fill_origins(raw_proof, dev=dev) if raw_proof else []
    except ValueError as exc:
        return refused(f"bad agent_proof_origins: {exc}")
    session_refresh = fields.get("agent_session_refresh", "").strip().lower() or None
    if session_refresh not in (None, "none", *SESSION_REFRESHERS):
        known = ", ".join(sorted(SESSION_REFRESHERS))
        return refused(f"bad agent_session_refresh (none, {known})")
    no_submit = _parse_flag(fields.get("agent_no_submit", ""))
    if no_submit is None:
        return refused("bad agent_no_submit (true or false)")
    safari_fill = _parse_flag(fields.get("agent_safari_fill", ""))
    if safari_fill is None:
        return refused("bad agent_safari_fill (true or false)")
    max_days, problem = _max_session_days(
        fields.get("agent_max_session_days", ""), fresh_login=bool(fresh_login)
    )
    if problem:
        return refused(problem)
    mode, problem = login_mode(fields.get("agent_login_mode", ""))
    if problem:
        return refused(problem)
    # (an empty username is the login's `no_username`, from `secret_from_json`)
    if mode == USERNAME_ONLY and recipe_for(site) is not generic_login:
        return refused(
            "agent_login_mode=username-only needs the generic login recipe "
            "(this site has its own)"
        )
    built = SiteItem(
        fill_origins=fill_origins,
        cookie_hosts=cookie_hosts,
        cookie_scopes=cookie_scopes,
        cookie_names=cookie_names,
        storage_keys=storage_keys,
        login_url=login_url,
        check_url=check_url,
        logged_in_selector=sentinel,
        otp_label=fields.get("agent_otp_label", "").strip() or None,
        fresh_login=fresh_login,
        pre_click=pre_click,
        attempt_group=group,
        proof_origins=proof_origins,
        session_refresh=session_refresh,
        no_submit=no_submit
        or site in NO_SUBMIT_SITES
        or no_submit_by_origin(fill_origins),
        max_session_days=max_days,
        login_mode=mode or PASSWORD_MODE,
        safari_fill=safari_fill,
        site=site,
        name=name,
        item_id=item_id,
        revision=revision,
        hold=hold,
    )
    return _with_identity_fields(built, item, fields)


def _fill_only_item(
    refused: Callable[[str], SiteItem],
    fields: Mapping[str, str],
    site: str,
    fill_origins: list[str],
) -> SiteItem:
    """The ``SiteItem`` of a fill-only item (tp#1082 D5): its id, name, fill
    origins and hold (from `refused`'s base), its login mode (username-only
    stays parseable: ``safari_fill`` refuses it) and its no-submit flag; every
    check / login / cookie / storage / identity field empty. Login-only
    fields the item carries are ignored. A malformed ``agent_safari_fill``
    or ``agent_login_mode`` still refuses it (fail closed)."""
    base = refused("")
    safari_fill = _parse_flag(fields.get("agent_safari_fill", ""))
    if safari_fill is None:
        return refused("bad agent_safari_fill (true or false)")
    mode, problem = login_mode(fields.get("agent_login_mode", ""))
    if problem:
        return refused(problem)
    return replace(
        base,
        refused=None,
        attempt_group=None,
        fill_origins=fill_origins,
        fill_only=True,
        safari_fill=safari_fill,
        login_mode=mode or PASSWORD_MODE,
        no_submit=_parse_flag(fields.get("agent_no_submit", "")) is True
        or site in NO_SUBMIT_SITES
        or no_submit_by_origin(fill_origins),
    )


def _cookie_scopes(
    raw: str, hosts_raw: str
) -> tuple[tuple[_identity.CookieScope, ...], str]:
    """(scopes, '') of `agent_cookie_scopes` — a JSON list of ``{host,
    path}`` (`identity.parse_cookie_scopes`) — or ((), why it is refused).
    Next to `agent_cookie_hosts` the two must name the same hosts (one
    field narrows the other's hosts to paths, never adds a host)."""
    text = raw.strip()
    if not text:
        return (), ""
    scopes, problem = _identity.parse_cookie_scopes(text)
    if problem:
        return (), f"bad agent_cookie_scopes: {problem}"
    if hosts_raw:
        named = {h.strip().lstrip(".").lower() for h in _split_list(hosts_raw)}
        if named != {s.host for s in scopes}:
            return (), (
                "agent_cookie_scopes and agent_cookie_hosts name different hosts "
                "(set the same hosts, or only agent_cookie_scopes)"
            )
    return scopes, ""


MAX_SESSION_DAYS_RANGE = (1, 365)


def _max_session_days(raw: str, *, fresh_login: bool) -> tuple[int | None, str]:
    """(days or None, refusal reason or ''): a whole number of days in
    ``MAX_SESSION_DAYS_RANGE``, and only on an `agent_fresh_login` item."""
    text = raw.strip()
    if not text:
        return None, ""
    low, high = MAX_SESSION_DAYS_RANGE
    if not re.fullmatch(r"[0-9]{1,3}", text) or not low <= int(text) <= high:
        return None, f"bad agent_max_session_days (whole days, {low}-{high})"
    if not fresh_login:
        return None, "agent_max_session_days needs agent_fresh_login true"
    return int(text), ""


def _attempt_group(raw: str, item: Mapping[str, Any]) -> tuple[str | None, str]:
    """(group id or None, refusal reason or ''): an opaque slug that must not
    reveal the account (neither the username nor its local part, >= 3 chars)."""
    group = raw.strip().lower()
    if not group:
        return None, ""
    if not SITE_ID_RE.match(group):
        return None, "bad agent_attempt_group (a slug: a-z 0-9 . _ -, ≤64 chars)"
    if _reveals_account(group, item):
        return None, "agent_attempt_group must not reveal the account name"
    return group, ""


def _login_username(item: Mapping[str, Any]) -> str:
    """The login's username as stored ('' when none)."""
    login = item.get("login") or {}
    return str(login.get("username") or "") if isinstance(login, Mapping) else ""


def _reveals_account(slug: str, item: Mapping[str, Any]) -> bool:
    """`slug` contains the item's username or its local part (>= 3 chars)."""
    user = _login_username(item).strip().lower()
    return any(
        len(part) >= 3 and part in slug for part in (user, user.split("@", 1)[0])
    )


# ---------------------------------------------------------------------------
# WS5 (tp#833): account identity of items that share one cookie scope
# ---------------------------------------------------------------------------


# One early return per field rule, in field order.
def _identity_problem(  # pylint: disable=too-many-return-statements
    site: str, fields: Mapping[str, str], item: Mapping[str, Any]
) -> str:
    """The refusal reason of the item's own WS5 fields ('' = fine). The
    rules that need the whole collection are `identity_rules`."""
    instance = fields.get("agent_instance", "").strip().lower()
    privilege = fields.get("agent_privilege", "").strip().lower()
    ident = fields.get("agent_identity", "").strip().lower()
    same = fields.get("agent_same_account_as", "").strip().lower()
    alias = fields.get("agent_alias", "").strip().lower()
    if instance not in _identity.INSTANCES:
        known = ", ".join(_identity.ROLE_INSTANCES)
        return f"bad agent_instance ({known}, or empty for the shared browser)"
    if privilege and privilege not in _identity.PRIVILEGES:
        return "bad agent_privilege (" + ", ".join(_identity.PRIVILEGES) + ")"
    if ident and ident not in _identity.IDENTITIES:
        known = ", ".join(sorted(_identity.IDENTITIES))
        return f"bad agent_identity (a reviewed recipe: {known})"
    if ident and _identity.usable_recipe(ident) is None:
        return (
            f"agent_identity {ident} is not live-confirmed with an admin bit yet "
            "(the item stays unproven)"
        )
    if ident and not privilege:
        return "agent_identity needs agent_privilege"
    if ident:
        problem = _identity_user_problem(ident, _login_username(item))
        if problem:
            return problem
    if same and (not SITE_ID_RE.match(same) or same == site):
        return "bad agent_same_account_as (the agent_site of another item)"
    if alias:
        if not SITE_ID_RE.match(alias):
            return "bad agent_alias (a slug: a-z 0-9 . _ -, ≤64 chars)"
        if alias in _identity.STATIC_SITE_NAMES or alias == site:
            return "agent_alias collides with a site name"
        if _reveals_account(alias, item):
            return "agent_alias must not reveal the account name"
    return ""


def _identity_user_problem(ident: str, user: str) -> str:
    """'' when recipe `ident` can compare the login's username `user`, else
    why not — decided here, at validation, never per challenge (no
    per-request answer says anything about the stored name)."""
    if not user.strip():
        return "agent_identity needs the login's username"
    form = _identity.identity_form(user)
    if form is None:
        return "agent_identity needs a plain-ASCII login username"
    forms = _identity.IDENTITIES[ident].forms
    if form not in forms:
        return (
            f"the vault holds an {form}; the {ident} identity proof "
            f"compares the {' or '.join(forms)}"
        )
    return ""


def _with_identity_fields(
    built: SiteItem, item: Mapping[str, Any], fields: Mapping[str, str]
) -> SiteItem:
    """`built` with its WS5 fields (`agent_instance`, `agent_privilege`,
    `agent_identity`, `agent_same_account_as`, `agent_alias`) and the login's
    username. A bad field refuses the item WITH its scope kept: a refused
    item still takes part in the conflict check."""
    if built.refused:
        return built
    filled = replace(
        built,
        instance=fields.get("agent_instance", "").strip().lower(),
        privilege=fields.get("agent_privilege", "").strip().lower(),
        identity=fields.get("agent_identity", "").strip().lower(),
        same_account_as=fields.get("agent_same_account_as", "").strip().lower(),
        alias=fields.get("agent_alias", "").strip().lower(),
        account_name=_login_username(item),
    )
    problem = _identity_problem(built.site, fields, item) or _recipe_item_problem(
        filled
    )
    if problem:
        return replace(filled, refused=problem, same_account_as="", alias="")
    return filled


def _recipe_item_problem(item: SiteItem) -> str:
    """WS5 S4c: '' when the item is configured for its `agent_identity`
    recipe — its site id and check origin allowed by the recipe
    (`identity.recipe_config_problem`) — and lists none of the page's own
    identity claim keys (`identity_storage_keys`) in `agent_storage_keys`:
    those are never exported or injected. (An admin item of a recipe whose
    "admin" answer is unconfirmed is NOT refused: it stays unproven —
    `identity_recipe` is None — until the recipe's flag flips.)"""
    if not item.identity:
        return ""
    why = _identity.recipe_config_problem(
        item.identity, site=item.site, check_url=item.check_url or item.login_url
    )
    if why:
        return f"agent_identity {item.identity}: {why} (the item stays unproven)"
    recipe = _identity.IDENTITIES[item.identity]
    listed = {k for keys in item.storage_keys.values() for k in keys}
    if listed & set(recipe.identity_storage_keys):
        return (
            f"agent_identity {item.identity}: agent_storage_keys may not list the "
            "page's own account claim (an identity-source key)"
        )
    return ""


def _raw_scope_hosts(raw: Mapping[str, Any]) -> list[str]:
    """Best-effort hosts of an item refused before its scope was parsed: its
    agent_cookie_hosts and the hosts of its fill origins — what a valid
    item's scope holds too. Never its check or login URL hosts (an IdP host
    there would pull unrelated items into multi-account) and never its
    generic login URIs."""
    fields = _fields(raw)
    hosts = list(_split_list(fields.get("agent_cookie_hosts", "")))
    hosts += _raw_scope_field_hosts(fields.get("agent_cookie_scopes", ""))
    for key in ("agent_fill_origins",):
        for value in _split_list(fields.get(key, "")):
            url = value if "://" in value else "https://" + value
            try:
                host = urllib.parse.urlsplit(url).hostname or ""
            except ValueError:
                continue
            hosts.append(host)
    return sorted({h.strip().lstrip(".").lower() for h in hosts if h.strip()})


def _raw_scope_field_hosts(raw: str) -> list[str]:
    """Best effort: every host string in a (possibly malformed)
    `agent_cookie_scopes` — at path "/" in a refused item's scope, the
    over-inclusive reading."""
    try:
        value = json.loads(raw) if raw.strip() else []
    except ValueError:
        return []
    if not isinstance(value, list):
        return []
    return [
        str(one["host"])
        for one in value
        if isinstance(one, Mapping) and isinstance(one.get("host"), str)
    ]


def _refuse(it: SiteItem, reason: str) -> SiteItem:
    """`it` refused, its scope kept, its same-account declaration dropped (a
    refused item then conflicts with its former partner: fail closed)."""
    return replace(it, refused=reason, same_account_as="")


def identity_rules(  # pylint: disable=too-many-branches
    items: list[SiteItem], raws: list[Mapping[str, Any]]
) -> list[SiteItem]:
    """The WS5 rules over the whole collection, in this order:

    1. an item refused before its scope was parsed gets a best-effort scope
       (`_raw_scope_hosts`), so its siblings still count as multi-account;
    2. `agent_same_account_as` must be declared on BOTH items (else every
       one-sided declarer is refused);
    3. an `agent_alias` equal to any site id or to another item's alias is
       refused (all items sharing it);
    4. `multi_account` = the scope overlaps an item of another account in
       ANY instance (``identity.scope_conflicts``, refused items included);
    5. a multi-account item without `agent_privilege` is refused;
    6. inside ONE instance at most one item per conflict: of two overlapping
       items not declared the same account, the later (by site id) is refused.
    """
    out = list(items)
    for i, it in enumerate(out):
        # a fill-only item has no cookie scope, refused or not (tp#1082 D5)
        if it.refused and not it.cookie_hosts and not it.fill_only:
            out[i] = replace(it, cookie_hosts=_raw_scope_hosts(raws[i]))
    live = {it.site: it for it in out if not it.refused}
    for i, it in enumerate(out):
        partner = live.get(it.same_account_as) if it.same_account_as else None
        if it.same_account_as and (
            partner is None or partner.same_account_as != it.site
        ):
            out[i] = _refuse(
                it,
                f"agent_same_account_as {it.same_account_as}: that item must "
                "name this one back",
            )
    site_ids = {it.site for it in out}
    aliases: dict[str, int] = {}
    for it in out:
        if it.alias and not it.refused:
            aliases[it.alias] = aliases.get(it.alias, 0) + 1
    for i, it in enumerate(out):
        if it.alias and not it.refused:
            if it.alias in site_ids:
                out[i] = _refuse(it, "agent_alias collides with a site id")
            elif aliases[it.alias] > 1:
                out[i] = _refuse(it, "agent_alias is used by another item")
    conflicts = _identity.scope_conflicts([it.public() for it in out])
    for i, it in enumerate(out):
        if it.site in conflicts:
            out[i] = replace(it, multi_account=True)
            if not it.refused and not it.privilege:
                out[i] = _refuse(
                    out[i],
                    "shares its login scope with another account: set "
                    "agent_privilege (" + ", ".join(_identity.PRIVILEGES) + ")",
                )
    kept: dict[str, list[SiteItem]] = {}
    for i in sorted(range(len(out)), key=lambda n: out[n].site):
        it = out[i]
        if it.refused:
            continue
        mine = _identity.item_scopes(it.public())
        clash = next(
            (
                other
                for other in kept.get(it.instance, [])
                if _identity.scopes_overlap(mine, _identity.item_scopes(other.public()))
                and not (
                    other.same_account_as == it.site
                    and it.same_account_as == other.site
                )
            ),
            None,
        )
        if clash is not None:
            where = it.instance or "default (shared browser)"
            out[i] = _refuse(
                it,
                f"scope conflict in instance {where} with {clash.site}: set "
                "agent_instance on one of them",
            )
            continue
        kept.setdefault(it.instance, []).append(it)
    return out


def build_items(
    raw_items: list[Any],
    *,
    dev: bool = False,
    membership: Membership | None = None,
    gate: str = GATE_COLLECTIONS,
) -> list[SiteItem]:
    """All items; a second item claiming an already-taken site id is refused;
    an item whose collection membership is unreadable or dual (`membership`:
    the login and secrets collection ids) is refused, its scope kept; then
    the collection-wide WS5 rules (`identity_rules`). Mode ``agent_script``
    (`gate`): an item in both collections is not refused, and a script-only
    item (``is_script_only``) is no site at all — left out."""
    out: list[SiteItem] = []
    raws: list[Mapping[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_items:
        if not isinstance(raw, Mapping):
            continue
        if gate == GATE_AGENT_SCRIPT and is_script_only(raw):
            continue
        it = site_item_from_json(raw, dev=dev)
        why = membership_refusal(raw, membership, gate)
        if why:
            it = _refuse(it, why)
        if it.site in seen:
            it = SiteItem(
                site=it.site,
                name=it.name,
                item_id=it.item_id,
                revision=it.revision,
                hold=it.hold,
                refused="duplicate agent_site",
                fill_only=it.fill_only,
            )
        seen.add(it.site)
        out.append(it)
        raws.append(raw)
    return identity_rules(out, raws)


def secret_from_json(item: Mapping[str, Any]) -> Secret:
    """The login part of a Bitwarden item, for its ``agent_login_mode``:
    username + password, or (``username-only``) the username alone, carried
    as the secret (``Secret``). A missing one raises ``MissingSecret``."""
    login = item.get("login") or {}
    if not isinstance(login, Mapping):
        login = {}
    totp = login.get("totp")
    seed = str(totp) if totp else None
    mode, _problem = login_mode(_fields(item).get("agent_login_mode", ""))
    if mode == USERNAME_ONLY:
        # The username IS the credential; a password on the item is ignored.
        account = str(login.get("username") or "").strip()
        if not account:
            raise MissingSecret("no_username", NO_USERNAME)
        return Secret(username="", password=account, totp_seed=seed, mode=USERNAME_ONLY)
    password = str(login.get("password") or "")
    if not password:
        # Typing an empty password only produces "invalid username or password"
        # at the site (and counts as a failed login). Bitwarden hands an item over
        # WITHOUT its password when the broker account's collection permission is
        # "Can view, except passwords" — or the item has none at all (an
        # account-number login: agent_login_mode=username-only).
        raise MissingSecret("no_password", NO_PASSWORD)
    return Secret(
        username=str(login.get("username") or ""),
        password=password,
        totp_seed=seed,
    )


def fill_enabled(item: SiteItem) -> bool:
    """May ``safari_fill`` serve `item` (tp#1082 D2): the ONE place the
    opt-in is decided. ``agent_safari_fill = true`` today; the fill-only
    class (``agent_fill_only``, tp#1082 B2) implies it."""
    return item.safari_fill or item.fill_only


def _find(  # pylint: disable=too-many-arguments
    raw_items: list[Any],
    site: str,
    *,
    dev: bool,
    membership: Membership | None = None,
    gate: str = GATE_COLLECTIONS,
    fill: bool = False,
) -> Mapping[str, Any]:
    """The raw item of `site` from a FRESH read, for a login: a held item
    (``agent_hold``) raises ``Held``; a refused one (its collection
    membership included) and a no-submit one (``SiteItem.no_submit``) are
    refused — judged on this fresh read, not on a cached list.

    `fill` (``fill_secret``): the no-submit refusal is skipped (tp#1082 D3);
    a refused or username-only item raises ``NotFillable("refused")``, one
    without the opt-in (`fill_enabled`) ``NotFillable("not_enabled")``."""
    raws = [
        r
        for r in raw_items
        if isinstance(r, Mapping)
        and not (gate == GATE_AGENT_SCRIPT and is_script_only(r))
    ]
    items = build_items(raws, dev=dev, membership=membership, gate=gate)
    for it, raw in zip(items, raws):
        if it.site == site:
            if it.hold:
                raise Held(it.hold)
            if fill:
                _fill_check(it)
                return raw
            if not it.loginable:
                raise FillOnly(site)
            if it.refused:
                raise VaultError(f"site {site!r} is refused: {it.refused}")
            if it.no_submit:
                raise VaultError(
                    f"site {site!r} is no-submit: the broker never logs in with "
                    "its password"
                )
            return raw
    used = {id(r) for r in raws}
    skipped = [r for r in raw_items if isinstance(r, Mapping) and id(r) not in used]
    if any(it.site == site for it in build_items(skipped, dev=dev)):
        raise VaultError(f"unknown site {site!r}")  # there, but no login any more
    raise ItemGone(f"unknown site {site!r}")


def _fill_check(it: SiteItem) -> None:
    """Raise ``NotFillable`` unless ``fill_secret`` may serve `it`."""
    if it.refused:
        raise NotFillable("refused", f"site {it.site!r} is refused: {it.refused}")
    if it.login_mode == USERNAME_ONLY:
        raise NotFillable(
            "refused", f"site {it.site!r} is a username-only login: never filled"
        )
    if not fill_enabled(it):
        raise NotFillable("not_enabled", f"site {it.site!r} is not opted in for fill")


def membership_rows(
    logins: list[Any], secrets_raw: list[Any], membership: Membership
) -> list[tuple[str, str, str, str]]:
    """``(side, status, safe name, item id)`` of every raw item of either
    read whose `collection_membership` is not ``ok`` — side ``login`` or
    ``secrets``, the name through ``safe_name``, the id only when id-shaped
    (else ``?``). Never a field or a value."""
    rows: list[tuple[str, str, str, str]] = []
    for side, raws in (("login", logins), ("secrets", secrets_raw)):
        n = 0
        for raw in raws:
            if not isinstance(raw, Mapping):
                continue
            n += 1
            status = collection_membership(raw, membership[0], membership[1])
            if status == MEMBERSHIP_OK:
                continue
            item_id = view_item_id(str(raw.get("id") or "")) or "?"
            name = safe_name(str(raw.get("name") or ""), n)
            rows.append((side, status, name, item_id))
    return rows


@dataclass(frozen=True)
class GateRow:
    """One row of ``daemon.py -g``: names, ids and codes — never a value."""

    kind: str
    gate_code: str
    secret_id: str
    name: str
    item_id: str
    served_now: bool

    def public(self) -> dict[str, Any]:
        """The JSON row of ``daemon.py -g -j``."""
        return {
            "kind": self.kind,
            "gate_code": self.gate_code,
            "id": self.secret_id,
            "name": self.name,
            "item_id": view_item_id(self.item_id),
            "served_now": self.served_now,
        }


def script_gate_rows(
    secrets_raw: list[Any], login_raw: list[Any], membership: Membership | None
) -> list[GateRow]:
    """Every item mode agent_script would list (both reads), with its
    ``gate_code`` and whether mode collections serves it today."""
    strict, _vals = build_secret_items(
        secrets_raw, membership=membership, gate=GATE_AGENT_SCRIPT, login_raw=login_raw
    )
    now, _now_vals = build_secret_items(secrets_raw, membership=membership)
    served = {(it.item_id or it.secret_id) for it in now if it.refused is None}
    return [
        GateRow(
            kind=it.kind,
            gate_code=it.gate_code,
            secret_id=it.secret_id,
            name=it.name,
            item_id=it.item_id,
            served_now=(it.item_id or it.secret_id) in served,
        )
        for it in strict
    ]


class FixtureVault(_SecretSource):
    """Items from a JSON file. Dev mode only.

    The file is either a list of Bitwarden-shaped login items, or an object
    ``{"logins": [...], "secrets": [...], "collections": [...]}`` — ``secrets``
    (optional) is the secrets collection, optionally filtered like ``bw`` by
    ``secrets_organization_id`` + ``secrets_collection_id``; ``collections``
    (optional) is what ``daemon.py -C`` lists. With ``collection_id`` (the
    login collection) set, both reads apply the membership rule
    (``collection_membership``) like ``BwVault``; without it (older
    fixtures) no item's membership is judged.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        dev: bool,
        cache: VaultCache | None = None,
    ) -> None:
        if not dev:
            raise VaultError("FixtureVault is only usable with --dev")
        self.path = Path(path)
        self.dev = dev
        self.cache = cache if cache is not None else VaultCache()

    def _data(self) -> list[Any] | dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise VaultError(f"cannot read fixture vault {self.path}") from exc
        if isinstance(data, dict):
            if not isinstance(data.get("logins", []), list):
                raise VaultError("fixture vault: logins must be a list")
            return data
        if not isinstance(data, list):
            raise VaultError("fixture vault must be a JSON list of items")
        return data

    def _raw(self) -> list[Any]:
        data = self._data()
        return list(data.get("logins", [])) if isinstance(data, dict) else data

    def _membership(self) -> Membership | None:
        data = self._data()
        if not isinstance(data, dict) or not data.get("collection_id"):
            return None
        return (
            str(data["collection_id"]),
            str(data.get("secrets_collection_id") or "") or None,
        )

    def secret_gate(self) -> tuple[str, str]:
        """The fixture's ``secret_gate`` / ``secret_gate_since`` (absent =
        collections)."""
        data = self._data()
        if not isinstance(data, dict) or "secret_gate" not in data:
            return GATE_COLLECTIONS, ""
        return str(data.get("secret_gate")), str(data.get("secret_gate_since") or "")

    def _site_gate(self) -> str:
        gate = self.secret_gate()[0]
        return gate if gate in SECRET_GATES else GATE_COLLECTIONS

    def items(self) -> list[SiteItem]:
        """Every fixture item, refused ones included."""
        return build_items(
            self._raw(),
            dev=self.dev,
            membership=self._membership(),
            gate=self._site_gate(),
        )

    def secret(self, site: str) -> Secret:
        """The fixture LOGIN secret of `site` (never for a no-submit site)."""
        return secret_from_json(
            _find(
                self._raw(),
                site,
                dev=self.dev,
                membership=self._membership(),
                gate=self._site_gate(),
            )
        )

    def fill_secret(self, site: str) -> Secret:
        """The fixture secret of `site` for ``safari_fill`` (``Vault.fill_secret``)."""
        return secret_from_json(
            _find(
                self._raw(),
                site,
                dev=self.dev,
                membership=self._membership(),
                gate=self._site_gate(),
                fill=True,
            )
        )

    def membership_problems(self) -> list[tuple[str, str, str, str]]:
        """See ``BwVault.membership_problems`` (a fixture needs collection_id)."""
        membership = self._membership()
        if membership is None:
            raise VaultError("fixture vault: no collection_id, no membership to judge")
        data = self._data()
        secrets_raw = data.get("secrets", []) if isinstance(data, dict) else []
        return membership_rows(
            self._raw(),
            secrets_raw if isinstance(secrets_raw, list) else [],
            membership,
        )

    def script_gate_report(self) -> list[GateRow]:
        """See ``BwVault.script_gate_report``."""
        data = self._data()
        secrets_raw = data.get("secrets", []) if isinstance(data, dict) else []
        return script_gate_rows(
            secrets_raw if isinstance(secrets_raw, list) else [],
            self._raw(),
            self._membership(),
        )

    def _secrets_key(self) -> tuple[str, ...]:
        gate = self._gate()
        data = self._data()
        has_secrets = isinstance(data, dict) and isinstance(data.get("secrets"), list)
        if not has_secrets and gate != GATE_AGENT_SCRIPT:
            raise SecretsNotConfigured(NO_SECRETS_COLLECTION)
        conf: dict[str, Any] = data if isinstance(data, dict) else {}
        return (
            gate,
            "fixture",
            str(self.path),
            str(conf.get("organization_id") or ""),
            str(conf.get("collection_id") or ""),
            str(conf.get("secrets_organization_id") or ""),
            str(conf.get("secrets_collection_id") or ""),
        )

    def _load_secrets(self, key: tuple[str, ...]) -> tuple[list[Any], list[Any] | None]:
        data = self._data()
        raw: list[Any] = []
        if isinstance(data, dict) and isinstance(data.get("secrets"), list):
            raw = list(data["secrets"])
            coll = str(data.get("secrets_collection_id") or "")
            org = str(data.get("secrets_organization_id") or "")
            raw = filter_org(raw, org, coll) if org and coll else raw
        login_raw = self._raw() if key[0] == GATE_AGENT_SCRIPT else None
        return raw, login_raw

    def _load_leak(self, with_secrets: bool) -> tuple[list[Any], list[Any]]:
        raw = self._load_secrets((GATE_COLLECTIONS,))[0] if with_secrets else []
        return raw, self._raw()

    def collections(self) -> list[tuple[str, str, str, str]]:
        """``(org_id, org_name, collection_id, collection_name)`` rows."""
        data = self._data()
        rows = data.get("collections", []) if isinstance(data, dict) else []
        return [
            (
                str(r.get("organizationId") or ""),
                str(r.get("organizationName") or ""),
                str(r.get("id") or ""),
                str(r.get("name") or ""),
            )
            for r in rows
            if isinstance(r, Mapping)
        ]


# Known bw failure messages -> a fixed reason (never the message itself).
_BW_REASONS = (
    ("invalid master password", "wrong master password in bootstrap.json"),
    ("invalid api key", "wrong client_id/client_secret in bootstrap.json"),
    ("client_id", "wrong client_id/client_secret in bootstrap.json"),
    ("username or password is incorrect", "wrong credentials in bootstrap.json"),
    ("you are not logged in", "bw is not logged in"),
    ("collection", "collection id not found or not accessible"),
    ("certificate", "TLS certificate problem reaching Vaultwarden"),
    ("econnrefused", "Vaultwarden not reachable"),
    ("enotfound", "Vaultwarden host not resolvable"),
    ("getaddrinfo", "Vaultwarden host not resolvable"),
    ("timed out", "Vaultwarden timed out"),
)


def _bw_reason(text: str) -> str:
    """': <fixed reason>' for a recognised bw error, else ''."""
    low = text.lower()
    for needle, reason in _BW_REASONS:
        if needle in low:
            return f": {reason}"
    return ""


# The self-hosted Vaultwarden the broker account lives on.
DEFAULT_SERVER_URL = "https://vaultwarden.dom42.space"


_OPTIONAL_IDS = ("organization_id", "secrets_organization_id", "secrets_collection_id")
_OPTIONAL_GATE = ("secret_gate", "secret_gate_since")


@dataclass(frozen=True)
class BwBootstrap:  # pylint: disable=too-many-instance-attributes
    """Contents of ``<home>/bootstrap.json`` (written by ``install.sh -e``; the
    ID keys by ``install.sh -C`` / ``-X``).

    ``organization_id`` (optional) pins the login collection to its
    organisation; ``secrets_organization_id`` + ``secrets_collection_id``
    (optional) name the collection the ``secret``/``totp`` ops read. All absent
    = the original behaviour, and ``secret``/``totp`` refuse.
    """

    client_id: str = field(repr=False)
    client_secret: str = field(repr=False)
    master_password: str = field(repr=False)
    collection_id: str
    server_url: str = DEFAULT_SERVER_URL
    organization_id: str | None = None
    secrets_organization_id: str | None = None
    secrets_collection_id: str | None = None
    # tp#991: absent = collections; an unknown value is kept and refused by
    # the secret ops (logins keep working).
    secret_gate: str = GATE_COLLECTIONS
    secret_gate_since: str = ""

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> BwBootstrap:
        """Read and validate the bootstrap file (no value is ever logged)."""
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise VaultError(f"cannot read bootstrap {path}") from exc
        keys = ("client_id", "client_secret", "master_password", "collection_id")
        if not isinstance(data, dict) or not all(
            isinstance(data.get(k), str) and data[k] for k in keys
        ):
            raise VaultError(f"bootstrap {path} lacks one of {', '.join(keys)}")
        server = data.get("server_url") or DEFAULT_SERVER_URL
        if not isinstance(server, str) or not server.startswith("https://"):
            raise VaultError(f"bootstrap {path}: server_url must be an https:// URL")
        optional: dict[str, str | None] = {}
        for k in _OPTIONAL_IDS:
            value = data.get(k)
            if value is not None and (not isinstance(value, str) or not value):
                raise VaultError(f"bootstrap {path}: {k} must be a non-empty string")
            optional[k] = value
        gate_keys: dict[str, str] = {}
        for k in _OPTIONAL_GATE:
            value = data.get(k)
            if value is not None and not isinstance(value, str):
                raise VaultError(f"bootstrap {path}: {k} must be a string")
            gate_keys[k] = value or ""
        return cls(
            client_id=data["client_id"],
            client_secret=data["client_secret"],
            master_password=data["master_password"],
            collection_id=data["collection_id"],
            server_url=server,
            organization_id=optional["organization_id"],
            secrets_organization_id=optional["secrets_organization_id"],
            secrets_collection_id=optional["secrets_collection_id"],
            secret_gate=gate_keys["secret_gate"] or GATE_COLLECTIONS,
            secret_gate_since=gate_keys["secret_gate_since"],
        )


class BwVault(_SecretSource):
    """The broker's own Vaultwarden account, read through the ``bw`` CLI."""

    def __init__(
        self,
        bootstrap: BwBootstrap,
        appdata_dir: str | os.PathLike[str],
        *,
        bw_bin: str = "bw",
        cache: VaultCache | None = None,
        revision: RevisionProbe | None = None,
    ) -> None:
        self.boot = bootstrap
        self.appdata_dir = str(appdata_dir)
        self.bw_bin = bw_bin
        self.cache = cache if cache is not None else VaultCache()
        # tp#1963: None = every listing reads in full (the CLI paths)
        self.revision_probe = revision

    def _env(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", self.appdata_dir),
            "BITWARDENCLI_APPDATA_DIR": self.appdata_dir,
            "BW_NOINTERACTION": "true",
        }
        env.update(extra)
        return env

    def _run(self, args: list[str], env: dict[str, str]) -> str:
        try:
            proc = subprocess.run(
                [self.bw_bin, *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=BW_TIMEOUT_S,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise VaultError(f"bw {args[0]} could not run") from exc
        if proc.returncode != 0:
            # stderr is NOT echoed (bw may quote input back); only a fixed,
            # secret-free reason picked from known messages is reported.
            reason = _bw_reason(proc.stderr + proc.stdout)
            raise VaultError(f"bw {args[0]} failed (exit {proc.returncode}){reason}")
        return proc.stdout

    def _status(self) -> str:
        try:
            data = json.loads(self._run(["status"], self._env()))
        except ValueError as exc:
            raise VaultError("bw status returned no JSON") from exc
        return str(data.get("status") or "") if isinstance(data, dict) else ""

    @contextmanager
    def _session(self) -> Iterator[str]:
        if self._status() == "unauthenticated":
            # bw defaults to the Bitwarden cloud; point it at Vaultwarden first
            # (only allowed while logged out).
            self._run(["config", "server", self.boot.server_url], self._env())
            self._run(
                ["login", "--apikey"],
                self._env(
                    BW_CLIENTID=self.boot.client_id,
                    BW_CLIENTSECRET=self.boot.client_secret,
                ),
            )
        session = self._run(
            ["unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
            self._env(BW_PASSWORD=self.boot.master_password),
        ).strip()
        if not session:
            raise VaultError("bw unlock returned no session")
        try:
            yield session
        finally:
            try:
                self._run(["lock"], self._env())
            except VaultError:
                pass

    @staticmethod
    def _json_list(out: str, what: str) -> list[Any]:
        try:
            data = json.loads(out)
        except ValueError as exc:
            raise VaultError(f"bw list {what} returned no JSON") from exc
        if not isinstance(data, list):
            raise VaultError(f"bw list {what} returned no list")
        return data

    def _raw(self, org_id: str | None, coll_id: str) -> list[Any]:
        """unlock + sync + list + lock under BW_LOCK; with `org_id` only that
        organisation's items that list `coll_id` are kept."""
        return self._raw_many([(org_id, coll_id)])[0]

    def _raw_many(self, reads: list[tuple[str | None, str]]) -> list[list[Any]]:
        """`_raw` of several ``(org_id, coll_id)`` in ONE unlock + sync + lock
        (one ``list`` each)."""
        with BW_LOCK, self._session() as session:
            env = self._env(BW_SESSION=session)
            self._run(["sync"], env)
            self.cache.bump()  # the vault may have changed: no older value served
            outs = [
                self._run(["list", "items", "--collectionid", coll_id], env)
                for _org, coll_id in reads
            ]
        return [
            filter_org(self._json_list(out, "items"), org_id, coll_id)
            for (org_id, coll_id), out in zip(reads, outs)
        ]

    def _revision(self) -> str | None:
        if self.revision_probe is None:
            return None
        return self.revision_probe.revision(
            self.boot.server_url, self.boot.client_id, self.boot.client_secret
        )

    def _sites_key(self) -> tuple[str, ...]:
        """Everything `items()` depends on besides the vault itself."""
        return (
            "sites",
            self._site_gate(),
            self.boot.organization_id or "",
            self.boot.collection_id,
            self.boot.secrets_collection_id or "",
        )

    def _listing_key(self) -> tuple[str, ...] | None:
        """`_secrets_key`, or None when the secret reads refuse."""
        try:
            return self._secrets_key()
        except VaultError:
            return None

    def _membership(self) -> Membership:
        return (self.boot.collection_id, self.boot.secrets_collection_id)

    def secret_gate(self) -> tuple[str, str]:
        """The bootstrap's ``secret_gate`` / ``secret_gate_since``."""
        return self.boot.secret_gate, self.boot.secret_gate_since

    def _site_gate(self) -> str:
        gate = self.boot.secret_gate
        return gate if gate in SECRET_GATES else GATE_COLLECTIONS

    def items(self) -> list[SiteItem]:
        """Every item of the ``agent-logins`` collection: the memo while the
        account revision is unchanged, else ONE read of both collections that
        also refreshes the secret listing (tp#1963)."""
        key = self._sites_key()
        revision = self._revision()
        if revision:
            hit = self.cache.memo_get(key, revision)
            if hit is not None:
                return list(hit)
        with BW_LOCK:
            skey = self._listing_key()
            reads: list[tuple[str | None, str]] = [
                (self.boot.organization_id, self.boot.collection_id)
            ]
            if skey is not None and self.boot.secrets_collection_id:
                reads.append(
                    (self.boot.secrets_organization_id, self.boot.secrets_collection_id)
                )
            raws = self._raw_many(reads)
            gen = self.cache.generation
            items = build_items(
                raws[0], membership=self._membership(), gate=self._site_gate()
            )
            if revision:
                self.cache.memo_put(key, revision, tuple(items), generation=gen)
            if skey is not None:
                listing, _values = build_secret_items(
                    raws[1] if len(raws) > 1 else [],
                    membership=self._membership(),
                    gate=skey[0],
                    login_raw=raws[0] if skey[0] == GATE_AGENT_SCRIPT else None,
                )
                self._put_listing(skey, listing, gen, revision)
        return items

    def secret(self, site: str) -> Secret:
        """Username, password and TOTP seed of `site` for a LOGIN (fresh unlock,
        then lock); a held, refused or no-submit item is refused on this fresh
        read, so an item changed since the cached site list was filled never
        reaches a login."""
        raw = self._raw(self.boot.organization_id, self.boot.collection_id)
        return secret_from_json(
            _find(
                raw,
                site,
                dev=False,
                membership=self._membership(),
                gate=self._site_gate(),
            )
        )

    def fill_secret(self, site: str) -> Secret:
        """Username, password and TOTP seed of `site` for ``safari_fill`` (fresh
        unlock, then lock): ``secret`` minus the no-submit refusal, judged on
        this fresh read (``Vault.fill_secret``)."""
        raw = self._raw(self.boot.organization_id, self.boot.collection_id)
        return secret_from_json(
            _find(
                raw,
                site,
                dev=False,
                membership=self._membership(),
                gate=self._site_gate(),
                fill=True,
            )
        )

    def membership_problems(self) -> list[tuple[str, str, str, str]]:
        """``daemon.py -M``: every item of either collection whose membership
        is unreadable or dual, as ``(side, status, safe name, item id)`` rows
        (`membership_rows`) — no field, no value."""
        logins = self._raw(self.boot.organization_id, self.boot.collection_id)
        secrets_raw: list[Any] = []
        if self.boot.secrets_collection_id:
            secrets_raw = self._raw(
                self.boot.secrets_organization_id, self.boot.secrets_collection_id
            )
        return membership_rows(logins, secrets_raw, self._membership())

    def script_gate_report(self) -> list[GateRow]:
        """``daemon.py -g``: every item mode agent_script would list, from a
        fresh read of both collections (`script_gate_rows`) — no value."""
        logins = self._raw(self.boot.organization_id, self.boot.collection_id)
        secrets_raw: list[Any] = []
        if self.boot.secrets_collection_id:
            secrets_raw = self._raw(
                self.boot.secrets_organization_id, self.boot.secrets_collection_id
            )
        return script_gate_rows(secrets_raw, logins, self._membership())

    def _secrets_key(self) -> tuple[str, ...]:
        gate = self._gate()
        if not self.boot.secrets_collection_id and gate != GATE_AGENT_SCRIPT:
            raise SecretsNotConfigured(NO_SECRETS_COLLECTION)
        return (
            gate,
            "bw",
            self.boot.organization_id or "",
            self.boot.collection_id,
            self.boot.secrets_organization_id or "",
            self.boot.secrets_collection_id or "",
        )

    def _load_secrets(self, key: tuple[str, ...]) -> tuple[list[Any], list[Any] | None]:
        """Both collections a secret read needs, in ONE session (tp#1963)."""
        reads: list[tuple[str | None, str]] = []
        if self.boot.secrets_collection_id:
            reads.append(
                (self.boot.secrets_organization_id, self.boot.secrets_collection_id)
            )
        if key[0] == GATE_AGENT_SCRIPT:
            reads.append((self.boot.organization_id, self.boot.collection_id))
        if not reads:
            return [], None
        raws = self._raw_many(reads)
        raw = raws[0] if self.boot.secrets_collection_id else []
        login_raw = raws[-1] if key[0] == GATE_AGENT_SCRIPT else None
        return raw, login_raw

    def _load_leak(self, with_secrets: bool) -> tuple[list[Any], list[Any]]:
        reads: list[tuple[str | None, str]] = [
            (self.boot.organization_id, self.boot.collection_id)
        ]
        if with_secrets and self.boot.secrets_collection_id:
            reads.append(
                (self.boot.secrets_organization_id, self.boot.secrets_collection_id)
            )
        raws = self._raw_many(reads)
        return (raws[1] if len(raws) > 1 else []), raws[0]

    def _memo_sites(self, login_raw: list[Any], gen: int, revision: str | None) -> None:
        if not revision:
            return
        items = build_items(
            login_raw, membership=self._membership(), gate=self._site_gate()
        )
        self.cache.memo_put(self._sites_key(), revision, tuple(items), generation=gen)

    def collections(self) -> list[tuple[str, str, str, str]]:
        """``(org_id, org_name, collection_id, collection_name)`` of every
        collection the broker account sees — no item data."""
        with BW_LOCK, self._session() as session:
            env = self._env(BW_SESSION=session)
            self._run(["sync"], env)
            orgs = self._json_list(
                self._run(["list", "organizations"], env), "organizations"
            )
            colls = self._json_list(
                self._run(["list", "collections"], env), "collections"
            )
        names = {
            str(o.get("id")): str(o.get("name") or "")
            for o in orgs
            if isinstance(o, Mapping)
        }
        return [
            (
                str(c.get("organizationId") or ""),
                names.get(str(c.get("organizationId")), ""),
                str(c.get("id") or ""),
                str(c.get("name") or ""),
            )
            for c in colls
            if isinstance(c, Mapping)
        ]
