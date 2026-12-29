"""The clean pass of the every-minute Access sweep, without browser_impl.py.

Nearly every run finds no Cloudflare Access team cookie. `clean_pass` proves
exactly that for every running instance and leaves the same traces as
``browser.py sweep-access -A -q`` on a clean jar: one registered client under
the shared gate while it reads the jar twice, then the state files. It has no
code that changes a cookie. Everything else (a cookie that may be a team
cookie, a maintenance record, a held gate, an odd or slow answer, an unusual
state file) raises `Doubt`: `clean_pass` is False and the caller runs the full
sweep in browser_impl.py, which decides, deletes, journals and reports.

An imported module, so its bytecode is cached; only cheap stdlib imports.
tests/test_access_sweep_fast.py compares it with browser_impl.py.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import json
import os
import socket
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

#: browser_impl.INSTANCE_PORTS; `ports_current` checks the two source lines.
INSTANCE_PORTS = {"": 9222, "private": 9223, "admin": 9224, "alt": 9225}
_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
_PORT_SOURCES = (
    (
        os.path.join(_ROOT, "broker", "identity.py"),
        b'\nROLE_INSTANCE_PORTS = {"admin": 9224, "alt": 9225}\n',
    ),
    (
        os.path.join(_ROOT, "bin", "browser_impl.py"),
        b'\nINSTANCE_PORTS = {"": 9222, "private": 9223, '
        b"**_identity.ROLE_INSTANCE_PORTS}\n",
    ),
)
PIN_ENVS = (
    "CLAUDE_BROWSER_INSTANCE",
    "CLAUDE_BROWSER_CDP_PORT",
    "CLAUDE_BROWSER_CACHE_DIR",
)
#: One TCP connect per port: refused = nothing listens (down).
PROBE_S = 1.0
#: The whole clean pass; a browser slower than this gets the full sweep.
BUDGET_S = 2.0
#: Part of every team domain (`broker.access_team`: it accepts only names at or
#: under cloudflareaccess.com). Wider than that rule on purpose.
TEAM_MARK = "cloudflareaccess"
# RFC 6455's sample key and its answer: no hashing, and on loopback there is no
# proxy cache the random key is meant for.
_WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
_WS_ACCEPT = "s3pplmbitxaq9kygzzhzrbk+xoo="
_PROC_PIDTBSDINFO = 3


class Doubt(Exception):
    """Not provably a clean pass: the full sweep decides."""


def ports_current() -> bool:
    """`INSTANCE_PORTS` is still what the program's own sources say."""
    try:
        for path, line in _PORT_SOURCES:
            with open(path, "rb") as fh:
                if line not in fh.read():
                    return False
    except OSError:
        return False
    return True


def port_down(port: int, timeout_s: float = PROBE_S) -> bool:
    """True only when 127.0.0.1:`port` refuses the connection; an answer,
    a timeout or any other error counts as maybe-up (the full sweep decides)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        try:
            code = sock.connect_ex(("127.0.0.1", port))
        except OSError:
            return False
    return code == errno.ECONNREFUSED


def running(env: Mapping[str, str]) -> list[str] | None:
    """The instances whose port does not refuse; None when this run is pinned
    to one browser or the port table is not the program's (the full sweep)."""
    if any(env.get(name) for name in PIN_ENVS) or not ports_current():
        return None
    return [inst for inst, port in INSTANCE_PORTS.items() if not port_down(port)]


def cache_dir(inst: str) -> str:
    """browser_impl.CACHE_DIR of an unpinned instance."""
    name = "claude-browser" + (f"-{inst}" if inst else "")
    return os.path.join(os.path.expanduser("~"), ".cache", name)


class _Conn:
    """One loopback connection to the DevTools port under one deadline."""

    def __init__(self, port: int, deadline: float) -> None:
        self.port = port
        self.deadline = deadline
        self.buf = bytearray()
        self.sock = socket.create_connection(("127.0.0.1", port), self._left())

    def _left(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Doubt("budget spent")
        return left

    def _fill(self) -> None:
        self.sock.settimeout(self._left())
        data = self.sock.recv(1 << 18)
        if not data:
            raise Doubt("connection closed")
        self.buf += data

    def take(self, count: int) -> bytes:
        """The next `count` bytes."""
        while len(self.buf) < count:
            self._fill()
        out = bytes(self.buf[:count])
        del self.buf[:count]
        return out

    def send(self, data: bytes) -> None:
        """Send all of `data`."""
        self.sock.settimeout(self._left())
        self.sock.sendall(data)

    def request(self, path: str, extra: str = "") -> tuple[str, dict[str, str]]:
        """GET `path`: the status code and the headers (lower case)."""
        self.send(
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n{extra}\r\n".encode(
                "ascii"
            )
        )
        while (end := self.buf.find(b"\r\n\r\n")) < 0:
            if len(self.buf) > 65536:
                raise Doubt("no HTTP header")
            self._fill()
        lines = self.take(end + 4).decode("latin-1").split("\r\n")
        status = lines[0].split(" ")
        if len(status) < 2 or not status[0].startswith("HTTP/1."):
            raise Doubt("no HTTP answer")
        pairs = (line.partition(":") for line in lines[1:] if line)
        return status[1], {k.strip().lower(): v.strip().lower() for k, _c, v in pairs}

    def message(self) -> Any:
        """The next websocket message; anything but one whole text frame is a
        `Doubt` (Chromium answers in one)."""
        head = self.take(2)
        size = head[1]  # a server never masks: the top bit is not set
        if head[0] != 0x81 or size > 127:
            raise Doubt("not one plain text frame")
        if size > 125:
            size = int.from_bytes(self.take(2 if size == 126 else 8), "big")
        return json.loads(self.take(size))

    def cookies(self, msg_id: int) -> list[Any]:
        """``Storage.getCookies`` (the only CDP command here)."""
        data = json.dumps(
            {"id": msg_id, "method": "Storage.getCookies", "params": {}}
        ).encode()
        # One masked text frame; the mask is zero, so the payload stays as it is.
        self.send(bytes((0x81, 0x80 | len(data), 0, 0, 0, 0)) + data)
        while True:
            msg = self.message()
            if isinstance(msg, dict) and msg.get("id") == msg_id:
                break
        if "error" in msg or not isinstance(msg.get("result"), dict):
            raise Doubt("no result")
        found = msg["result"].get("cookies")
        if not isinstance(found, list):
            raise Doubt("no cookie list")
        return found


@contextmanager
def _connected(port: int, deadline: float) -> Iterator[_Conn]:
    conn = _Conn(port, deadline)
    try:
        yield conn
    finally:
        conn.sock.close()


def browser_path(port: int, deadline: float) -> str:
    """The path of the browser websocket (``/json/version``)."""
    with _connected(port, deadline) as conn:
        status, headers = conn.request("/json/version")
        if status != "200":
            raise Doubt("no endpoint answer")
        ver = json.loads(conn.take(int(headers["content-length"])))
    base = f"ws://127.0.0.1:{port}"
    url = ver["webSocketDebuggerUrl"]
    if not url.startswith(base + "/devtools/browser/"):
        raise Doubt("no browser websocket")
    return str(url[len(base) :])


def no_team_cookie(found: list[Any]) -> bool:
    """Every entry is a cookie on a domain that cannot be a team domain."""
    return all(
        isinstance(c, dict)
        and isinstance(c.get("domain"), str)
        and TEAM_MARK not in c["domain"].lower()
        for c in found
    )


def jar_clean(port: int, path: str, deadline: float) -> bool:
    """Read the jar twice, as the full sweep does: no team cookie in either."""
    with _connected(port, deadline) as conn:
        status, headers = conn.request(
            path,
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n",
        )
        if status != "101" or headers.get("sec-websocket-accept") != _WS_ACCEPT:
            raise Doubt("no websocket")
        clean = all(no_team_cookie(conn.cookies(msg_id)) for msg_id in (1, 2))
        conn.send(b"\x88\x80\0\0\0\0")  # a close frame
    return clean


def own_lstart() -> str:
    """This process's start time as ``ps -o lstart=`` prints it (LC_ALL=C)."""
    info = (ctypes.c_uint64 * 17)()  # struct proc_bsdinfo, 136 bytes
    size = ctypes.sizeof(info)
    got = ctypes.CDLL(None).proc_pidinfo(
        os.getpid(), _PROC_PIDTBSDINFO, ctypes.c_uint64(0), info, size
    )
    if got != size or not info[15]:  # pbi_start_tvsec, at byte 120
        raise Doubt("no start time")
    return time.strftime("%a %b %e %H:%M:%S %Y", time.localtime(info[15]))


@contextmanager
def registered(inst: str, port: int) -> Iterator[None]:
    """browser_impl's `_registry_register` / `release` for this pass: the gate
    shared, then our own locked metadata file. A held gate is a `Doubt` (the
    full sweep waits for it), a maintenance record too."""
    cache = cache_dir(inst)
    clients = os.path.join(cache, "clients")
    maintenance = os.path.join(cache, "maintenance.json")
    if os.path.lexists(maintenance):
        raise Doubt("maintenance record")
    nonce = os.urandom(16).hex()
    path = os.path.join(clients, f"{nonce}.json")
    gate = os.open(os.path.join(clients, ".registry.lock"), os.O_RDWR)
    try:
        fcntl.flock(gate, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if os.path.lexists(maintenance):  # taken before we held the gate
            raise Doubt("maintenance record")
        lstart = own_lstart()
        own = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        try:
            fcntl.flock(own, fcntl.LOCK_EX | fcntl.LOCK_NB)
            now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            rec = {
                "nonce": nonce,
                "pid": os.getpid(),
                "pid_start_time": lstart,
                "tool": "browser.py",
                "purpose": "sweep-access",
                "port": port,
                "iso": now,
                "heartbeat_iso": now,
            }
            os.pwrite(own, (json.dumps(rec) + "\n").encode(), 0)
            yield
        finally:
            os.unlink(path)
            os.close(own)
    finally:
        os.close(gate)  # the last descriptor of a lock drops it


def _read(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise Doubt("odd state file")
    return data


def _write(path: str, data: dict[str, Any]) -> None:
    """`data` as JSON through a private sibling and a rename."""
    folder, name = os.path.split(path)
    tmp = os.path.join(folder, f".{name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data) + "\n")
        os.replace(tmp, path)
    except OSError:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def _is_ts(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def record(inst: str, port: int) -> None:
    """browser_impl's `_sweep_access_write` of a clean pass."""
    path = os.path.join(cache_dir(inst), "access-sweep.json")
    prev = _read(path)
    now = time.time()
    at = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now))
    state: dict[str, Any] = {
        "at": at,
        "ts": now,
        "instance": inst or "default",
        "port": port,
        "by": "sweep-access",
        "status": "ok",
        "dropped": [],
        "left": [],
        "error": "",
    }
    if isinstance(prev.get("last_drop"), dict):
        state["last_drop"] = prev["last_drop"]
    state["last_real"] = {"ts": now, "at": at, "status": "ok"}
    if _is_ts(prev.get("failure_journal_ts")):
        state["failure_journal_ts"] = prev["failure_journal_ts"]
    _write(path, state)


def record_timeouts(insts: list[str]) -> None:
    """browser_impl's `_sweep_access_fanout` note: no pass timed out."""
    path = os.path.join(cache_dir(""), "access-sweep-timeouts.json")
    timeouts = _read(path)
    for inst in insts:
        name = inst or "default"
        seen = timeouts.get(name)
        prev = seen if isinstance(seen, dict) else {}
        timeouts[name] = {"timed_out": False, "journal_ts": prev.get("journal_ts")}
    _write(path, timeouts)


def clean_pass(insts: list[str]) -> bool:
    """True when every instance in `insts` was read, holds no team cookie and
    its pass is recorded. False: the full sweep has to run (it repeats and
    overwrites whatever was recorded). Never raises."""
    deadline = time.monotonic() + BUDGET_S
    try:
        for inst in insts:
            port = INSTANCE_PORTS[inst]
            with registered(inst, port):
                if not jar_clean(port, browser_path(port, deadline), deadline):
                    return False
        for inst in insts:
            record(inst, INSTANCE_PORTS[inst])
        record_timeouts(insts)
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    return True
