"""Register every value the ``secret`` op hands out with the secretkeeper.

The secretkeeper (credentials' ``bin/secret-broker.py``, LaunchDaemon
``com.albert.secret-broker``) holds the value inventory the out-of-session
scanners (``secret-leak-tripwire.py``, ``transcript-secret-scan.py``,
``secret-check-index.py``) match against. Before the login broker answers a
``secret`` request it pushes the values::

  {"op": "sync", "replace": false,
   "secrets": [{"label": "loginbroker:<item>:<field>", "value": ...,
                ["raw_only": true]}]}

``raw_only`` marks a value shorter than 8 bytes (only reachable through an item
with ``agent_secret_allow_short``): the secretkeeper registers it raw-only. The
answer must list every pushed label in ``accepted`` (an older secretkeeper
without ``accepted`` counts as accepted when ``ok`` is true); anything else ->
``LeakCheckUnavailable`` and the ``secret`` op fails closed
(``leakcheck_unavailable``).

The issued ``(item, field)`` NAMES are persisted in
``<home>/leakcheck-labels.json`` (0600). The secretkeeper's inventory lives in
memory only, so a daemon thread calls ``refresh`` every ``CHECK_INTERVAL_S``: one
``ping`` whose ``namespaces.loginbroker`` is this caller's label count. Fewer than
the persisted set means the secretkeeper restarted, and every label is read and
pushed again. A label whose value could not be read stays persisted (``Unread``)
and is tried again after ``RETRY_FIRST_S``, then ever later; only a label the
vault answers for with "no such item" is forgotten (``Dropped``). An older
secretkeeper without ``namespaces`` cannot tell: it gets every label again each
``REPUSH_INTERVAL_S``. The login broker's uid may only use ``ping`` and ``sync``.
Logs and errors carry labels, never values.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from broker.statefile import write_json_atomic

DEFAULT_SOCKET = "/Library/SecretBroker/run/broker.sock"
NAMESPACE = "loginbroker"
CHECK_INTERVAL_S = 20.0
REPUSH_INTERVAL_S = 600.0
# Unread labels are tried again after 60 s, 120 s, ...: at most this far apart
# when the vault read failed / when it worked and the item itself is refused.
RETRY_FIRST_S = 60.0
RETRY_MAX_S = 300.0
RETRY_REFUSED_MAX_S = 3600.0
RAW_ONLY_BELOW_BYTES = 8
TIMEOUT_S = 10.0
MAX_RESPONSE = 1024 * 1024


class LeakCheckUnavailable(RuntimeError):
    """The value could not be registered. The message never carries a value."""


def label_for(item: str, field: str) -> str:
    """``loginbroker:<item>:<field>``."""
    return f"{NAMESPACE}:{item}:{field}"


Name = tuple[str, str]  # (item, field)


@dataclass(frozen=True)
class Dropped:
    """This label is to be forgotten: its item is gone, or never inventoried."""

    reason: str


@dataclass(frozen=True)
class Unread:
    """No value this time; the label stays known. `refused`: the read worked and
    the item itself is refused, so an early retry is pointless."""

    reason: str
    refused: bool = False


# What a fetch answers for one name: its value, or why there is none.
Reading = str | Dropped | Unread
Fetch = Callable[[list[Name]], Mapping[Name, Reading]]


@dataclass(frozen=True)
class RefreshResult:
    """One ``refresh``: how many labels were pushed, and ``label: reason`` of
    those forgotten and of those still without a value (names only)."""

    pushed: int = 0
    dropped: tuple[str, ...] = ()
    unread: tuple[str, ...] = ()


class Registrar(Protocol):
    """What the daemon needs from a leak-check backend."""

    def register(self, entries: list[tuple[str, str, str]]) -> None:
        """Push ``(item, field, value)`` entries or raise LeakCheckUnavailable."""

    def refresh(self, fetch: Fetch) -> RefreshResult:
        """Push again what the leak-check backend lost or never got."""


class DisabledLeakCheck:
    """``daemon.py --no-leakcheck`` (dev only): registers nothing."""

    def register(self, entries: list[tuple[str, str, str]]) -> None:
        """No-op."""
        del entries

    def refresh(self, fetch: Fetch) -> RefreshResult:
        """No-op."""
        del fetch
        return RefreshResult()


class UnconfiguredLeakCheck:
    """The default when no backend was wired: every push fails (closed)."""

    def register(self, entries: list[tuple[str, str, str]]) -> None:
        """Always refuses."""
        del entries
        raise LeakCheckUnavailable("no secretkeeper configured")

    def refresh(self, fetch: Fetch) -> RefreshResult:
        """Nothing to refresh."""
        del fetch
        return RefreshResult()


class LeakCheck:  # pylint: disable=too-many-instance-attributes
    """Client of the secretkeeper socket + the persisted label set.

    `seeds`: names read and pushed once after a start even when they are not
    persisted (one the vault does not hold is ignored)."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        labels_path: str | os.PathLike[str],
        *,
        timeout: float = TIMEOUT_S,
        seeds: Iterable[Name] = (),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.socket_path = str(socket_path)
        self.labels_path = Path(labels_path)
        self.timeout = timeout
        self.clock = clock
        self._lock = threading.Lock()
        # names the secretkeeper lacks because we have no value for them
        self._unread: dict[Name, Unread] = {n: Unread("not read yet") for n in seeds}
        self._seen = 0  # our label count at the secretkeeper, as last known
        self._tries = 0  # reads in a row that left a label unread
        self._next_try = float("-inf")

    # -- transport -----------------------------------------------------------
    def _request(self, payload: dict[str, Any]) -> dict[str, Any]:
        buf = bytearray()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                sock.sendall(json.dumps(payload).encode() + b"\n")
                while not buf.endswith(b"\n"):
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > MAX_RESPONSE:
                        raise LeakCheckUnavailable("secretkeeper reply too large")
        except OSError as exc:
            raise LeakCheckUnavailable(
                f"secretkeeper not reachable at {self.socket_path} "
                f"({exc.strerror or type(exc).__name__})"
            ) from None
        try:
            resp = json.loads(bytes(buf))
        except ValueError:
            raise LeakCheckUnavailable("secretkeeper sent no JSON") from None
        if not isinstance(resp, dict):
            raise LeakCheckUnavailable("secretkeeper sent no JSON object")
        return resp

    # -- persisted label set -------------------------------------------------
    def persisted(self) -> list[tuple[str, str]]:
        """The ``(item, field)`` names registered so far."""
        try:
            data = json.loads(self.labels_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        rows = data.get("labels") if isinstance(data, dict) else None
        out: list[tuple[str, str]] = []
        for row in rows or []:
            if isinstance(row, list) and len(row) == 2:
                out.append((str(row[0]), str(row[1])))
        return out

    def _persist(self, add: Iterable[Name], remove: Iterable[Name] = ()) -> None:
        """Under ``_lock``: the persisted set plus `add`, without `remove`."""
        gone = set(remove)
        old = self.persisted()
        names = [n for n in dict.fromkeys([*old, *add]) if n not in gone]
        if names != old:
            write_json_atomic(self.labels_path, {"labels": [list(n) for n in names]})

    # -- API -----------------------------------------------------------------
    def register(self, entries: list[tuple[str, str, str]]) -> None:
        """Push the values; raises LeakCheckUnavailable unless every label is
        accepted. The names are persisted for ``refresh``."""
        if not entries:
            return
        names = [(item, field) for item, field, _v in entries]
        with self._lock:
            missing = self._sync(entries)
            if missing:
                raise LeakCheckUnavailable(
                    "secretkeeper did not accept "
                    + ", ".join(sorted(label_for(*n) for n in missing))
                )
            try:
                self._persist(names)
            except OSError as exc:
                raise LeakCheckUnavailable(
                    f"cannot persist the label set ({exc.strerror or exc})"
                ) from None
            for name in names:
                self._unread.pop(name, None)

    def _sync(self, entries: list[tuple[str, str, str]]) -> set[Name]:
        """Under ``_lock``: push the values; returns the names not accepted."""
        secrets = []
        for item, field, value in entries:
            entry: dict[str, Any] = {"label": label_for(item, field), "value": value}
            if len(value.encode("utf-8", "surrogateescape")) < RAW_ONLY_BELOW_BYTES:
                entry["raw_only"] = True
            secrets.append(entry)
        resp = self._request({"op": "sync", "secrets": secrets, "replace": False})
        if resp.get("ok") is not True:
            raise LeakCheckUnavailable("secretkeeper refused the sync")
        accepted = resp.get("accepted")
        if accepted is None:
            return set()
        if not isinstance(accepted, list):
            raise LeakCheckUnavailable("secretkeeper sent a malformed reply")
        return {(i, f) for i, f, _v in entries if label_for(i, f) not in accepted}

    def _held(self) -> int | None:
        """How many of our labels the secretkeeper holds; None = it cannot tell
        (an older one without ``namespaces``)."""
        resp = self._request({"op": "ping"})
        if resp.get("ok") is not True:
            raise LeakCheckUnavailable("secretkeeper ping failed")
        namespaces = resp.get("namespaces")
        if not isinstance(namespaces, dict):
            return None
        try:
            return int(namespaces.get(NAMESPACE, 0))
        except (TypeError, ValueError):
            return None

    def _due(self, held: int | None) -> list[Name]:
        """Under ``_lock``: the names to read and push now."""
        if held is not None:
            if held < self._seen:  # it restarted: no waiting
                self._tries, self._next_try = 0, float("-inf")
            self._seen = held
        if self.clock() < self._next_try:
            return []
        known = self.persisted()
        expected = sum(1 for n in known if n not in self._unread)
        if expected and (held is None or held < expected):
            return list(dict.fromkeys([*known, *self._unread]))
        return list(self._unread)

    def _postpone(self, limit: float) -> None:
        wait = RETRY_FIRST_S * 2 ** min(self._tries - 1, 10)
        self._next_try = self.clock() + min(wait, limit)

    def refresh(self, fetch: Fetch) -> RefreshResult:
        """Read and push again every label the secretkeeper lost, and the unread
        ones that are due. `fetch` gets all names at once (one vault read). Only
        a ``Dropped`` name is forgotten; an ``Unread`` one is tried again."""
        if not self._unread and not self.persisted():
            return RefreshResult()
        held = self._held()
        with self._lock:
            names = self._due(held)
            if not names:
                return RefreshResult()
            self._tries += 1
            self._postpone(RETRY_MAX_S)  # also when anything below raises
        readings = fetch(names)
        entries: list[tuple[str, str, str]] = []
        dropped: dict[Name, Dropped] = {}
        unread: dict[Name, Unread] = {}
        for name in names:
            got = readings.get(name, Unread("not read"))
            if isinstance(got, Dropped):
                dropped[name] = got
            elif isinstance(got, Unread):
                unread[name] = got
            else:
                entries.append((*name, got))
        with self._lock:
            for name in self._sync(entries) if entries else ():
                unread[name] = Unread("not accepted by the secretkeeper", refused=True)
            pushed = [(i, f) for i, f, _v in entries if (i, f) not in unread]
            known = set(self.persisted())
            self._persist(pushed, remove=dropped)
            for name in names:
                self._unread.pop(name, None)
            self._unread.update(unread)
            self._seen = max(self._seen, len(pushed))
            if unread:
                settled = all(u.refused for u in unread.values())
                self._postpone(RETRY_REFUSED_MAX_S if settled else RETRY_MAX_S)
            else:
                self._tries, self._next_try = 0, float("-inf")
                if held is None:
                    self._next_try = self.clock() + REPUSH_INTERVAL_S
        return RefreshResult(
            pushed=len(pushed),
            dropped=tuple(
                f"{label_for(*n)}: {d.reason}" for n, d in dropped.items() if n in known
            ),
            unread=tuple(f"{label_for(*n)}: {u.reason}" for n, u in unread.items()),
        )
