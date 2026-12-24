"""One login's SMS code, read from Albert's Pixel over ADB (tp#2775).

A plain module for agent-login's attended ``-L`` run, no command line::

    phone = PhoneSms("visana")
    why = phone.arm()          # before the step that makes the site send the SMS
    code, why = phone.poll()   # afterwards, until a code or ``phone.ended``

Only the site's allowlisted sender is read, and only messages the phone
received after ``arm()``. Both times are the phone's own, so this Mac's clock
does not matter. The filter picks the right code for the right site; it is not
a privacy boundary (Albert, Q1).

No message text and no code is ever logged, printed, stored or put into an
exception; the code leaves this module only as ``poll()``'s return value.
Nothing on the phone is changed.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import subprocess
from dataclasses import dataclass

import repo_resolver

ADB = "adb"
ADB_TIMEOUT_S = 15.0
PHONE_DEVICE = "tegu"  # ro.product.device of the Pixel 9a
PIXEL_CONNECT = (
    repo_resolver.repo_dir(
        "pixel_9a_graphen_os", "home/pixel_9a_graphen_os", pinned=True
    )
    / "scripts/pixel-connect-adb.py"
)
PIXEL_CONNECT_ARGS = ("--no-fritzbox", "--no-storage", "--no-syncthing")
PIXEL_CONNECT_TIMEOUT_S = 60.0
MAX_FAILED_POLLS = 3  # in a row, then the reading ends

_DEVICE_RE = re.compile(
    rf"^(\S.*?)\s+device\s(?:.*\s)?device:{PHONE_DEVICE}(?:\s|$)", re.MULTILINE
)
_PHONE_MS_RE = re.compile(r"\d{13}")
_NO_ROWS = "No result found."


@dataclass(frozen=True)
class SmsSender:
    """One site's SMS. ``address``: the exact sender. ``code_re``: one capture
    group, the code; a message counts when all its matches are ONE code."""

    address: str
    code_re: str


# The allowlist: changed only by a reviewed commit. Visana sends "Code: ..." and,
# in newer messages, the same code again on a WebOTP line ("@visana.ch #...").
SMS_SITES: dict[str, SmsSender] = {
    "visana": SmsSender(
        address="Visana",
        code_re=r"(?:Code: |@visana\.ch #)(\d{6})(?!\d)",
    ),
}


class SmsError(Exception):
    """A failed read; ``str()`` is one fixed word (``no_adb`` | ``unreachable``
    | ``unreadable``), never any output of the phone."""


def _adb(*args: str) -> tuple[str, str]:
    """(stdout, stderr) of one bounded ``adb`` call that exited 0."""
    why = "unreachable"
    try:
        res = subprocess.run(
            [ADB, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=ADB_TIMEOUT_S,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout, res.stderr
    except subprocess.TimeoutExpired:
        pass
    except OSError:
        why = "no_adb"
    # Raised outside the handler: a TimeoutExpired holds the command's output,
    # and `from None` alone would still keep it as __context__.
    raise SmsError(why) from None


def _shell(serial: str, *argv: str) -> tuple[str, str]:
    """One command on the phone. ``adb shell`` joins its arguments and the
    phone's shell parses them again, so it gets one fully quoted string."""
    return _adb("-s", serial, "shell", " ".join(shlex.quote(a) for a in argv))


def _link_rank(serial: str) -> int:
    """pixel-connect's order: USB, direct Wi-Fi, mDNS, relay (loopback)."""
    if "_adb-tls-connect" in serial or serial.endswith("._tcp"):
        return 2
    host, colon, _port = serial.rpartition(":")
    if not colon:
        return 0
    try:
        loopback = ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    return 3 if loopback else 1


def phone_serials() -> list[str]:
    """Every usable ADB link to the Pixel, the preferred one first."""
    out, _err = _adb("devices", "-l")
    return sorted(_DEVICE_RE.findall(out), key=_link_rank)


def phone_time_ms(serial: str) -> int:
    """The phone's clock in epoch milliseconds."""
    out, _err = _shell(serial, "date", "+%s%3N")
    if not _PHONE_MS_RE.fullmatch(out.strip()):
        raise SmsError("unreadable")
    return int(out)


def _rows(out: str, projection: str) -> list[str]:
    """The one projected value of every row. A value may span lines: only its
    first line carries the ``Row: N`` prefix, the rest belongs to that row."""
    rows: list[str] = []
    for line in out.removesuffix("\n").split("\n"):
        prefix = f"Row: {len(rows)} {projection}="
        if line.startswith(prefix):
            rows.append(line.removeprefix(prefix))
        elif rows:
            rows[-1] += "\n" + line
        else:
            raise SmsError("unreadable")
    return rows


def query_inbox(
    serial: str, sender: SmsSender, after_ms: int, projection: str = "body"
) -> list[str]:
    """`projection` of `sender`'s messages received after `after_ms` (phone
    time), newest first. ``content`` exits 0 on errors, so its output decides."""
    address = sender.address.replace("'", "''")
    out, err = _shell(
        serial,
        *("content", "query", "--uri", "content://sms/inbox"),
        *("--projection", projection),
        *("--where", f"address='{address}' AND date>{int(after_ms)}"),
        *("--sort", "date DESC"),
    )
    if "Error while accessing provider" in err:
        raise SmsError("unreadable")
    return [] if out.strip() == _NO_ROWS else _rows(out, projection)


def pick_code(texts: list[str], sender: SmsSender) -> tuple[str, str]:
    """(code, "") of the newest text that holds exactly one distinct code, else
    ("", ``no_sms`` | ``no_code``)."""
    for text in texts:
        codes = set(re.findall(sender.code_re, text))
        if len(codes) == 1:
            return codes.pop(), ""
    return "", "no_code" if texts else "no_sms"


def _pixel_connect() -> None:
    """Let pixel-connect restore the ADB link; the next ADB call judges."""
    try:
        subprocess.run(
            [str(PIXEL_CONNECT), *PIXEL_CONNECT_ARGS],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=PIXEL_CONNECT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


class PhoneSms:
    """The SMS reader of one login of `site` (a key of ``SMS_SITES``).

    ``ended`` is True when polling is pointless: not armed, or
    ``MAX_FAILED_POLLS`` failures in a row. Neither method raises."""

    def __init__(self, site: str) -> None:
        self._sender = SMS_SITES[site]
        self._after_ms = 0
        self._serial: str | None = None
        self._failed = 0
        self.ended = True

    def arm(self) -> str:
        """Note the phone's time as the start. An unreachable phone gets one
        pixel-connect run. "" or ``no_adb`` | ``unreachable`` | ``unreadable``."""
        self.ended = True
        why = self._read_start()
        if why == "unreachable":
            _pixel_connect()
            why = self._read_start()
        if not why:
            self._failed = 0
            self.ended = False
        return why

    def _read_start(self) -> str:
        why = "unreachable"
        try:
            serials = phone_serials()
        except SmsError as exc:
            return str(exc)
        for serial in serials:
            try:
                self._after_ms = phone_time_ms(serial)
            except SmsError as exc:
                why = str(exc)
                continue
            self._serial = serial
            return ""
        return why

    def poll(self) -> tuple[str, str]:
        """One read: (code, "") or ("", ``no_sms`` | ``no_code`` |
        ``unreadable``). After a failure the next poll looks the link up again."""
        if self.ended:
            return "", "unreadable"
        try:
            texts = self._texts()
        except SmsError:
            self._serial = None
            self._failed += 1
            self.ended = self._failed >= MAX_FAILED_POLLS
            return "", "unreadable"
        self._failed = 0
        return pick_code(texts, self._sender)

    def _texts(self) -> list[str]:
        serials = [self._serial] if self._serial else phone_serials()
        for serial in serials:
            try:
                texts = query_inbox(serial, self._sender, self._after_ms)
            except SmsError as exc:
                if str(exc) == "unreachable":
                    continue  # this link is dead, maybe another one is not
                raise
            self._serial = serial
            return texts
        raise SmsError("unreachable")


__all__ = [
    "PIXEL_CONNECT",
    "SMS_SITES",
    "PhoneSms",
    "SmsError",
    "SmsSender",
    "query_inbox",
]
