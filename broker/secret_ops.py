"""The login broker's secret ops (``secrets``, ``secret``, ``totp``,
``secret_done``, ``audit``, ``invalidate``) — a mixin of ``daemon.Broker``.

Only the configured peer uid is served; anything else is ``forbidden`` before
any vault read. ``secret`` is the only response that carries values, and only
after the per-item + global limiter granted the request atomically, every value
was registered with the secretkeeper (else ``leakcheck_unavailable``) and the
run row was written. Audit lines carry names, never values (see
``Broker.audit``).

tp#991: the ``secrets`` answer carries ``gate`` (the vault's ``secret_gate``)
and ``gate_since``; a refusal of ``secret``/``totp`` carries the item's
``gate_code``; a gate refusal is decided before the limiter, so it is never
charged. An unknown gate fails closed for ``secrets``, ``secret`` and ``totp``
only (``bad_secret_gate``) — ``secret_done``, ``audit`` and ``invalidate``
keep working. In mode ``report`` every issued item that mode
``agent_script`` would refuse gets ONE ``gate_would_refuse`` audit event
(item + code), written only after the value/code was issued.

tp#1303 (mydotfiles PLAN_mem-hmac-key.md R-A): an item of the root-installed
``vault.SERVICE_ITEMS`` table is refused by ``secret``/``totp``
(``gate_code: service_only``) and left out of ``secrets``; ``service_secret
{item, field, service}`` returns its value only when ``service`` is the item's
bound service, never while it is held (credctl's ``agent_hold``), under its own
limiter. It is NOT an authorization boundary against a same-uid process that
names both; every grant is one audit line with value-free telemetry (peer pid,
its parent pid, the peer's executable) for ``mem doctor``.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from broker import auditlog
from broker.leakcheck import (
    Dropped,
    LeakCheckUnavailable,
    Name,
    Reading,
    Registrar,
    Unread,
)
from broker.limiter import Denied, Limiter
from broker.recipes import fresh_totp, parse_totp
from broker.runs import RunError, RunStateError, RunTable, nonce_prefix
from broker.variants import VARIANT_POLICY_VERSION
from broker.vault import (
    BAD_SECRET_GATE,
    FILL_LABEL_PREFIX,
    GATE_COLLECTIONS,
    GATE_HELD,
    GATE_OK,
    GATE_REPORT,
    GATE_SERVICE_ONLY,
    NO_SECRETS_COLLECTION,
    SAFE_NAME_RE,
    SECRET_GATES,
    SERVICE_ITEMS,
    SITE_ID_RE,
    BadSecretGate,
    Held,
    ItemGone,
    LeakSnapshot,
    NotFillable,
    SecretItem,
    SecretsNotConfigured,
    SecretValues,
    Vault,
    VaultError,
    is_short,
    resolve_secret,
    safe_name,
)

# Secret ops (Q3, 2026-10-07): per item, per TOTP item, and over all items.
SECRET_PER_HOUR = 120
SECRET_PER_DAY = 1000
TOTP_PER_HOUR = 20
SECRET_GLOBAL_PER_HOUR = 600
GLOBAL_SECRET_KEY = "secret:*"
# tp#1303 `service_secret`: one grant per service start; normal is ~1 a day.
SERVICE_PER_HOUR = 6
SERVICE_PER_DAY = 24
SERVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9.-]{2,63}$")
_EXE_RE = re.compile(r"[A-Za-z0-9._/ +@-]{0,200}")
# `safari_fill` (tp#1082, broker/fill_ops.py) shares this limiter file.
FILL_PER_HOUR = 10
FILL_PER_DAY = 40
FILL_TOTP_PER_HOUR = 10
FILL_GLOBAL_PER_HOUR = 20
FILL_GLOBAL_PER_DAY = 60
GLOBAL_FILL_KEY = "fill:*"
SECRET_KEY_CAPS = {
    GLOBAL_SECRET_KEY: (SECRET_GLOBAL_PER_HOUR, 0),
    "secret:": (SECRET_PER_HOUR, SECRET_PER_DAY),
    "totp:": (TOTP_PER_HOUR, 0),
    GLOBAL_FILL_KEY: (FILL_GLOBAL_PER_HOUR, FILL_GLOBAL_PER_DAY),
    "fill:": (FILL_PER_HOUR, FILL_PER_DAY),
    "filltotp:": (FILL_TOTP_PER_HOUR, 0),
    "service:": (SERVICE_PER_HOUR, SERVICE_PER_DAY),
}
LIMITER_KEY_PREFIXES = ("secret:", "totp:", "fill:", "filltotp:", "service:")
LIMITER_KEY_RE = re.compile(
    r"^(secret|totp|fill|filltotp|service):([a-z0-9][a-z0-9._-]{0,63}|\*)$"
)
MAX_SECRET_ITEMS = 16
MAX_ENV_NAMES = 64
ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
NONCE_RE = re.compile(r"^[0-9a-f]{64}$")
AUDIT_DEFAULT_LINES = 50
AUDIT_MAX_LINES = 500
AUDIT_TAIL_BYTES = 512 * 1024
SECRET_OPS = frozenset(
    {
        "secrets",
        "secret",
        "totp",
        "secret_done",
        "audit",
        "invalidate",
        "service_secret",
    }
)


# Field names that identify an account rather than prove it: left out of the
# secretkeeper's live-credential inventory (Albert, 2026-10-18, tp#1138) — an
# inventoried Gmail login blocked every commit that mentioned the address. An
# item flagged ``agent_secret_username_is_credential`` keeps its username in.
UNINVENTORIED_FIELDS = frozenset({"username"})

# Field names that hold personal data (the ``albert-identity`` item: name,
# address, phone, email): never a credential, so never inventoried — no item
# flag brings them back (tp#1156). They appear legitimately in commands and
# mails; as leak labels they raised "rotate it" alerts nobody can act on.
PERSONAL_DATA_FIELDS = frozenset(
    {
        "full_name",
        "first_name",
        "middle_name",
        "last_name",
        "street",
        "postal_city",
        "canton",
        "country",
        "phone",
        "email",
    }
)


def inventoried(field: str, *, username_is_credential: bool) -> bool:
    """Whether a served value of ``field`` is registered with the secretkeeper."""
    if field in PERSONAL_DATA_FIELDS:
        return False
    return field not in UNINVENTORIED_FIELDS or username_is_credential


NOT_INVENTORIED = Dropped("not inventoried")
NO_VALUE = Unread("the item has no such value", refused=True)


def _fill_reading(snap: LeakSnapshot, site: str, fld: str) -> Reading:
    """A ``safari_fill`` label: the login item, read for a fill."""
    if not inventoried(fld, username_is_credential=False):
        return NOT_INVENTORIED
    sec = snap.fill_secret(site)
    value = {"username": sec.username, "password": sec.password}.get(fld)
    return value or NO_VALUE


def _secret_reading(snap: LeakSnapshot, item: str, fld: str) -> Reading:
    """A ``secret`` or ``service_secret`` label."""
    it = snap.secret_item(item)
    refused = it.refused and item not in SERVICE_ITEMS
    if not inventoried(fld, username_is_credential=it.username_is_credential):
        # a refused item may not show its username flag
        if not (refused and inventoried(fld, username_is_credential=True)):
            return NOT_INVENTORIED
    if refused:
        return Unread(f"refused ({it.code})", refused=it.code != GATE_HELD)
    return snap.secret_values(item).fields.get(fld) or NO_VALUE


def leak_reading(snap: LeakSnapshot, item: str, fld: str) -> Reading:
    """The value behind the label ``(item, fld)``, or why there is none: only an
    item the vault no longer holds, or a name that is not inventoried (one
    persisted before tp#1138/tp#1156), is ``Dropped``."""
    try:
        if item.startswith(FILL_LABEL_PREFIX):
            return _fill_reading(snap, item[len(FILL_LABEL_PREFIX) :], fld)
        return _secret_reading(snap, item, fld)
    except ItemGone:
        return Dropped("no such item in the vault")
    except Held:
        return Unread("held by a credential rotation")
    except NotFillable as exc:
        return Unread(f"refused ({exc.code})", refused=True)
    except VaultError as exc:
        return Unread(str(exc))


def peer_telemetry(pid: int | None) -> dict[str, Any]:
    """tp#1303: value-free telemetry of a peer process for the audit line: its
    pid, parent pid and executable (``/bin/ps``; "" when unknown). Never used to
    authorize: every field can be reproduced by a same-uid process."""
    out: dict[str, Any] = {"peer_pid": pid, "peer_ppid": None, "peer_exe": ""}
    if not isinstance(pid, int) or pid <= 0:
        return out
    try:
        proc = subprocess.run(
            ["/bin/ps", "-o", "ppid=", "-o", "comm=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return out
    parts = proc.stdout.strip().split(None, 1)
    if proc.returncode == 0 and parts and parts[0].isdigit():
        out["peer_ppid"] = int(parts[0])
        exe = parts[1].strip()[-200:] if len(parts) > 1 else ""
        out["peer_exe"] = exe if _EXE_RE.fullmatch(exe) else "unprintable"
    return out


def _err(code: str, detail: str = "") -> dict[str, Any]:
    return {"ok": False, "error": code, "detail": detail}


def _is_error(resp: dict[str, Any]) -> bool:
    """An error response (``ok`` is the bool False), not a listing — a secret
    whose id is ``ok`` is a listing key, never an error."""
    return resp.get("ok") is False


def build_secret_limiter(home: Path) -> Limiter:
    """The secret-op limiter on ``<home>/secret-limiter.json`` (keys
    ``secret:<item>``, ``totp:<item>``, ``secret:*``, and the ``safari_fill``
    keys ``fill:<site>``, ``filltotp:<site>``, ``fill:*``; caps
    SECRET_KEY_CAPS)."""
    return Limiter(
        home / "secret-limiter.json",
        0,
        SECRET_PER_HOUR,
        SECRET_PER_DAY,
        key_caps=SECRET_KEY_CAPS,
    )


class SecretOps:  # pylint: disable=too-few-public-methods
    """Mixin: needs the attributes ``Broker.__init__`` sets."""

    vault: Vault
    home: Path
    clock: Callable[[], float]
    allow_uid: int | None
    secret_limiter: Limiter
    runs: RunTable
    leakcheck: Registrar
    # what the last ``leakcheck_refresh`` audit line said (names only)
    _leak_down: str = ""
    _leak_unread: tuple[str, ...] = ()
    _items_lock: threading.Lock
    _items_cache: Any

    def audit(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        op: str,
        site: str | None,
        result: str,
        uid: int | None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """Provided by ``Broker``."""
        raise NotImplementedError

    def _secret_op(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        op: str,
        req: dict[str, Any],
        uid: int | None,
        extra: dict[str, Any],
        pid: int | None = None,
    ) -> dict[str, Any]:
        if self.allow_uid is None or uid != self.allow_uid:
            return _err("forbidden")
        if op == "service_secret":
            return self._service_secret(req, pid, extra)
        self._expire_runs()
        handlers: dict[str, Callable[[], dict[str, Any]]] = {
            "secrets": self._secrets,
            "secret": lambda: self._secret(req, uid, extra),
            "totp": lambda: self._totp(req, extra, uid),
            "secret_done": lambda: self._secret_done(req, uid, extra),
            "audit": lambda: self._audit_tail(req),
            "invalidate": self._invalidate,
        }
        return handlers[op]()

    def _expire_runs(self) -> None:
        """Rows past their TTL become ``abandoned``, each with an audit line."""
        try:
            abandoned = self.runs.expire()
        except (OSError, RunStateError):
            return
        for row in abandoned:
            self.audit(
                "secret_run",
                None,
                "abandoned",
                row.get("uid"),
                {
                    "nonce": row.get("nonce"),
                    "items": row.get("items"),
                    "argv0": row.get("argv0"),
                },
            )

    def _secret_gate_now(self) -> tuple[str, str]:
        """(gate, since) as the vault is configured NOW; an unknown gate is
        ``bad_secret_gate``, an unreadable configuration ``unknown``."""
        reader = getattr(self.vault, "secret_gate", None)
        if reader is None:
            return GATE_COLLECTIONS, ""
        try:
            gate, since = reader()
        except VaultError:
            return "unknown", ""
        if gate not in SECRET_GATES:
            return BAD_SECRET_GATE, ""
        return gate, since if isinstance(since, str) else ""

    def _secret_items(self) -> list[SecretItem] | dict[str, Any]:
        """Every listed item, or an error response (key "ok")."""
        try:
            return self.vault.secret_items()
        except BadSecretGate:
            return {
                **_err(BAD_SECRET_GATE, "unknown secret_gate"),
                "gate": BAD_SECRET_GATE,
            }
        except SecretsNotConfigured:
            return _err("refused", NO_SECRETS_COLLECTION)
        except VaultError as exc:
            return _err("vault_error", str(exc))

    def _secret_listing(self) -> dict[str, SecretItem] | dict[str, Any]:
        """{id: the item a request reaches (``resolve_secret``)}, or an error
        response (``_is_error``)."""
        items = self._secret_items()
        if isinstance(items, dict):
            return items
        out: dict[str, SecretItem] = {}
        for sid in dict.fromkeys(it.secret_id for it in items):
            hit = resolve_secret(items, sid)
            if hit is not None:
                out[sid] = hit
        return out

    def _secrets(self) -> dict[str, Any]:
        items = self._secret_items()
        if isinstance(items, dict):
            return items
        gate, since = self._secret_gate_now()
        return {
            "ok": True,
            "gate": gate,
            "gate_since": since,
            # tp#1303: a service-only item is not an agent's to see
            "secrets": [
                it.public() for it in items if it.gate_code != GATE_SERVICE_ONLY
            ],
        }

    def _gate_events(self, op: str, items: list[SecretItem], uid: int | None) -> None:
        """Mode report: one ``gate_would_refuse`` audit event per unique item
        mode agent_script would refuse (after the issue; never a value)."""
        if self._secret_gate_now()[0] != GATE_REPORT:
            return
        seen: set[str] = set()
        for it in items:
            if it.secret_id in seen or it.gate_code == GATE_OK:
                continue
            seen.add(it.secret_id)
            self.audit(
                "gate_would_refuse",
                it.secret_id,
                "would_refuse",
                uid,
                {"for_op": op, "gate_code": it.gate_code},
            )

    @staticmethod
    def _refused(it: SecretItem) -> dict[str, Any]:
        return {
            **_err("refused", f"{it.secret_id}: {it.refused}"),
            "gate_code": it.code,
        }

    @staticmethod
    # A flat validator: one early return per rule.
    # pylint: disable-next=too-many-return-statements
    def _parse_secret_request(
        req: dict[str, Any],
    ) -> tuple[list[tuple[str, str]], list[str], str] | str:
        """(item/field pairs, env names, argv0 basename) or a bad_request detail."""
        raw_items = req.get("items")
        if (
            not isinstance(raw_items, list)
            or not 1 <= len(raw_items) <= MAX_SECRET_ITEMS
        ):
            return f"items must be a list of 1-{MAX_SECRET_ITEMS} entries"
        pairs: list[tuple[str, str]] = []
        for entry in raw_items:
            if not isinstance(entry, dict):
                return 'each item is {"item": ID, "field": NAME}'
            item = entry.get("item")
            fld = entry.get("field", "password")
            if not isinstance(item, str) or not SITE_ID_RE.match(item):
                return "invalid item id"
            if not isinstance(fld, str) or not SAFE_NAME_RE.match(fld):
                return "invalid field name"
            pairs.append((item, fld))
        env = req.get("env", [])
        if not isinstance(env, list) or len(env) > MAX_ENV_NAMES:
            return "env must be a list of names"
        if not all(isinstance(e, str) and ENV_NAME_RE.match(e) for e in env):
            return "invalid env name"
        argv0 = req.get("argv0", "")
        if not isinstance(argv0, str):
            return "argv0 must be a string"
        return (
            pairs,
            list(env),
            safe_name(os.path.basename(argv0) or "-", 0, prefix="argv0"),
        )

    # One early return per protocol error code, in the order they are checked.
    # pylint: disable-next=too-many-return-statements,too-many-locals,too-many-branches
    def _secret(
        self, req: dict[str, Any], uid: int | None, extra: dict[str, Any]
    ) -> dict[str, Any]:
        parsed = self._parse_secret_request(req)
        if isinstance(parsed, str):
            return _err("bad_request", parsed)
        pairs, env, argv0 = parsed
        names = [f"{i}:{f}" for i, f in pairs]
        extra.update(items=names, env=env, argv0=argv0)
        listing = self._secret_listing()
        if _is_error(listing):
            return listing
        allow_short: dict[str, bool] = {}
        user_cred: dict[str, bool] = {}
        for item, fld in pairs:
            it = listing.get(item)
            if not isinstance(it, SecretItem):
                return _err(
                    "unknown_item", f"{item!r} is not in the secrets collection"
                )
            if it.refused:
                return self._refused(it)
            if fld not in it.listed:
                return _err("unknown_field", f"{item}: field {fld!r} is not exposed")
            allow_short[item] = it.allow_short
            user_cred[item] = it.username_is_credential
        ids = list(dict.fromkeys(i for i, _f in pairs))
        granted = self.secret_limiter.reserve(
            [f"secret:{i}" for i in ids] + [GLOBAL_SECRET_KEY], self.clock()
        )
        if isinstance(granted, Denied):
            return _err("rate_limited", granted.reason)
        values: list[str] = []
        shorts: list[bool] = []
        for item, fld in pairs:
            try:
                value = self.vault.secret_values(item).fields.get(fld)
            except VaultError as exc:
                return _err("vault_error", str(exc))
            if not value:
                return _err(
                    "unknown_field", f"{item}: field {fld!r} is listed but empty"
                )
            short = is_short(value)
            if short and not allow_short[item]:
                return _err("refused", f"{item}: value too short to mask")
            values.append(value)
            shorts.append(short)
        inventory = [
            (i, f, v)
            for (i, f), v in zip(pairs, values)
            if inventoried(f, username_is_credential=user_cred[i])
        ]
        try:
            self.leakcheck.register(inventory)
        except LeakCheckUnavailable as exc:
            return _err("leakcheck_unavailable", str(exc))
        try:
            nonce = self.runs.issue(uid, names, env, argv0)
        except (OSError, RunStateError):
            return _err("internal", "the run table is not writable")
        extra["nonce"] = nonce_prefix(nonce)
        resp: dict[str, Any] = {
            "ok": True,
            "values": values,
            "nonce": nonce,
            "variants_policy": VARIANT_POLICY_VERSION,
        }
        if any(shorts):
            resp["short"] = True
            resp["short_values"] = shorts
        self._gate_events("secret", [listing[i] for i in ids], uid)
        return resp

    # pylint: disable-next=too-many-return-statements
    def _totp(
        self, req: dict[str, Any], extra: dict[str, Any], uid: int | None = None
    ) -> dict[str, Any]:
        item = req.get("item")
        if not isinstance(item, str) or not SITE_ID_RE.match(item):
            return _err("bad_request", "missing or invalid item id")
        extra["items"] = [f"{item}:totp"]
        listing = self._secret_listing()
        if _is_error(listing):
            return listing
        it = listing.get(item)
        if not isinstance(it, SecretItem):
            return _err("unknown_item", f"{item!r} is not in the secrets collection")
        if it.refused:
            return self._refused(it)
        if not it.has_totp:
            return _err("unknown_field", f"{item}: no TOTP")
        granted = self.secret_limiter.reserve(
            [f"totp:{item}", GLOBAL_SECRET_KEY], self.clock()
        )
        if isinstance(granted, Denied):
            return _err("rate_limited", granted.reason)
        try:
            seed = self.vault.secret_values(item).totp_seed
        except VaultError as exc:
            return _err("vault_error", str(exc))
        otp = parse_totp(seed or "")
        code = fresh_totp(seed or "") if otp is not None else None
        if otp is None or code is None:
            return _err("refused", f"{item}: the TOTP seed is not usable")
        valid_s = int(otp.interval - (time.time() % otp.interval))
        self._gate_events("totp", [it], uid)
        return {"ok": True, "code": code, "valid_s": valid_s}

    def _secret_done(
        self, req: dict[str, Any], uid: int | None, extra: dict[str, Any]
    ) -> dict[str, Any]:
        nonce = req.get("nonce")
        exit_code = req.get("exit")
        masked = req.get("masked", 0)
        if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
            return _err("bad_request", "missing or invalid nonce")
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            return _err("bad_request", "exit must be an integer")
        if isinstance(masked, bool) or not isinstance(masked, int) or masked < 0:
            return _err("bad_request", "masked must be a non-negative integer")
        extra.update(nonce=nonce_prefix(nonce), exit=exit_code, masked=masked)
        try:
            row = self.runs.close(nonce, uid, exit_code=exit_code, masked=masked)
        except RunError as exc:
            return _err("forbidden", str(exc))
        except (OSError, RunStateError):
            return _err("internal", "the run table is not readable")
        extra.update(items=row.get("items"), argv0=row.get("argv0"))
        return {"ok": True}

    def _audit_tail(self, req: dict[str, Any]) -> dict[str, Any]:
        n = req.get("n", AUDIT_DEFAULT_LINES)
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            return _err("bad_request", "n must be a positive integer")
        n = min(n, AUDIT_MAX_LINES)
        try:
            tail = auditlog.tail_bytes(self.home, AUDIT_TAIL_BYTES)
        except FileNotFoundError:
            return {"ok": True, "lines": []}
        except OSError:
            return _err("internal", "audit log not readable")
        lines = []
        for raw in tail.splitlines()[-n:]:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if isinstance(rec, dict):
                lines.append(rec)
        return {"ok": True, "lines": lines}

    # One early return per protocol error code, in the order they are checked.
    # pylint: disable-next=too-many-return-statements
    def _service_secret(
        self, req: dict[str, Any], pid: int | None, extra: dict[str, Any]
    ) -> dict[str, Any]:
        """tp#1303: the value of a ``SERVICE_ITEMS`` item for its bound service."""
        item = req.get("item")
        fld = req.get("field", "password")
        service = req.get("service")
        if not isinstance(item, str) or not SITE_ID_RE.match(item):
            return _err("bad_request", "missing or invalid item id")
        if not isinstance(fld, str) or not SAFE_NAME_RE.match(fld):
            return _err("bad_request", "invalid field name")
        if not isinstance(service, str) or not SERVICE_NAME_RE.match(service):
            return _err("bad_request", "missing or invalid service name")
        extra.update(items=[f"{item}:{fld}"], service=service, **peer_telemetry(pid))
        if SERVICE_ITEMS.get(item) != service:
            return _err("forbidden_service", f"{item!r} is not bound to {service!r}")
        try:
            got = self.vault.service_values(item)
        except (SecretsNotConfigured, BadSecretGate, VaultError) as exc:
            return _err("vault_error", str(exc))
        if not isinstance(got, SecretValues):
            return {**_err("refused", f"{item}: {got}"), "gate_code": got}
        value = got.fields.get(fld)
        if not value:
            return _err("unknown_field", f"{item}: field {fld!r} is empty")
        granted = self.secret_limiter.reserve(
            [f"service:{item}", GLOBAL_SECRET_KEY], self.clock()
        )
        if isinstance(granted, Denied):
            return _err("rate_limited", granted.reason)
        try:
            self.leakcheck.register(
                [(item, fld, value)]
                if inventoried(fld, username_is_credential=False)
                else []
            )
        except LeakCheckUnavailable as exc:
            return _err("leakcheck_unavailable", str(exc))
        return {"ok": True, "value": value}

    def _invalidate(self) -> dict[str, Any]:
        generation = self.invalidate()
        return {"ok": True, "generation": generation}

    def invalidate(self) -> int:
        """Drop cached values and the cached site list (``invalidate`` op, SIGHUP)."""
        with self._items_lock:
            self._items_cache = None
        return self.vault.invalidate()

    def refresh_leakcheck(self) -> int:
        """Re-push issued labels when the secretkeeper lost them (thread body).
        A label that is forgotten or has no value is audited by name, the latter
        once until something changes."""

        def fetch(names: list[Name]) -> dict[Name, Reading]:
            try:
                snap = self.vault.leak_snapshot()
            except VaultError as exc:
                return {name: Unread(str(exc)) for name in names}
            return {name: leak_reading(snap, *name) for name in names}

        try:
            res = self.leakcheck.refresh(fetch)
        except LeakCheckUnavailable as exc:
            if self._leak_down != str(exc):
                self._leak_down = str(exc)
                self.audit(
                    "leakcheck_refresh",
                    None,
                    "leakcheck_unavailable",
                    None,
                    {"detail": str(exc)},
                )
            return 0
        self._leak_down = ""
        news = res.unread and res.unread != self._leak_unread
        if res.pushed or res.dropped or res.unread:
            self._leak_unread = res.unread
        if res.pushed or res.dropped or news:
            extra: dict[str, Any] = {"pushed": res.pushed}
            if res.dropped:
                extra["dropped"] = list(res.dropped)
            if res.unread:
                extra["unread"] = list(res.unread)
            result = "partial" if res.unread else "ok"
            self.audit("leakcheck_refresh", None, result, None, extra)
        return res.pushed
