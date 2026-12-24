"""agent_login_sms.py: a login's SMS code from the Pixel over ADB (tp#2775).

Hermetic: a fake ``adb`` and a fake pixel-connect, no phone and no real SMS.
Codes are generated per run.
"""

from __future__ import annotations

# pylint: disable=missing-function-docstring,import-error,wrong-import-position
# pylint: disable=redefined-outer-name
import json
import secrets
import shlex
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent_login_sms as sms  # noqa: E402

USB = "0A1B2C3D4E"
WIFI = "192.0.2.7:5555"
MDNS = "adb-0A1B2C-x (2)._adb-tls-connect._tcp"
RELAY = "127.0.0.1:15555"
PHONE_MS = 1_800_000_000_123
NOTHING = {"out": "No result found.\n"}
PROVIDER_ERROR = {
    "out": "",
    "err": "Error while accessing provider:sms\njava.lang.Exception\n",
}

FAKE_ADB = """#!{python} -IS
import json, pathlib, sys
here = pathlib.Path(__file__).parent
args = sys.argv[1:]
with open(here / "adb.log", "a") as fh:
    fh.write(json.dumps(args) + "\\n")
phone = json.loads((here / "phone.json").read_text())
if args == ["devices", "-l"]:
    print("List of devices attached")
    for serial in phone["listed"]:
        print(serial.ljust(22), "device product:tegu model:Pixel_9a device:tegu")
    print("198.51.100.9:5555 device product:gta model:Tablet device:gta")
    print("198.51.100.8:5555 offline product:tegu model:Pixel_9a device:tegu")
    sys.exit(0)
if args[1] not in phone["alive"]:
    print("error: device not found", file=sys.stderr)
    sys.exit(1)
answer = phone["date" if args[3].startswith("date ") else "sms"]
sys.stdout.write(answer.get("out", ""))
sys.stderr.write(answer.get("err", ""))
"""

FAKE_CONNECT = """#!{python} -IS
import json, pathlib, sys
here = pathlib.Path(__file__).parent
with open(here / "connect.log", "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
after = here / "after_connect.json"
if after.exists():
    after.replace(here / "phone.json")
print("fake output")
"""


def new_code() -> str:
    return str(100000 + secrets.randbelow(900000))


def two_codes() -> tuple[str, str]:
    first = new_code()
    return first, str(100000 + (int(first) - 100000 + 1) % 900000)


def rows(*texts: str) -> dict[str, str]:
    return {"out": "".join(f"Row: {i} body={t}\n" for i, t in enumerate(texts))}


class FakePhone:
    """What the fake ``adb`` answers, and what it was asked."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.state: dict[str, Any] = {
            "listed": [WIFI],
            "alive": [WIFI],
            "date": {"out": f"{PHONE_MS}\n"},
            "sms": NOTHING,
        }
        self.set()

    def set(self, **changes: Any) -> None:
        self.state |= changes
        (self.home / "phone.json").write_text(json.dumps(self.state))

    def set_after_connect(self, **changes: Any) -> None:
        (self.home / "after_connect.json").write_text(json.dumps(self.state | changes))

    def _log(self, name: str) -> list[list[str]]:
        path = self.home / name
        lines = path.read_text().splitlines() if path.exists() else []
        return [json.loads(line) for line in lines]

    def calls(self) -> list[list[str]]:
        return self._log("adb.log")

    def queries(self) -> list[list[str]]:
        return [c for c in self.calls() if c[-1].startswith("content ")]

    def connects(self) -> list[list[str]]:
        return self._log("connect.log")


@pytest.fixture
def phone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakePhone:
    for name, source in (("adb", FAKE_ADB), ("pixel-connect", FAKE_CONNECT)):
        path = tmp_path / name
        path.write_text(source.replace("{python}", sys.executable))
        path.chmod(0o755)
    monkeypatch.setattr(sms, "ADB", str(tmp_path / "adb"))
    monkeypatch.setattr(sms, "PIXEL_CONNECT", tmp_path / "pixel-connect")
    return FakePhone(tmp_path)


def armed() -> sms.PhoneSms:
    reader = sms.PhoneSms("visana")
    assert reader.arm() == ""
    return reader


def test_newest_code_after_the_start_wins(phone: FakePhone) -> None:
    """After "send a new code" the older code is refused by the site, so the
    newest message must win, also when its text spans two lines (WebOTP)."""
    new, old = two_codes()
    reader = armed()
    assert reader.poll() == ("", "no_sms")
    phone.set(sms=rows(f"Code: {new}\n@visana.ch #{new}", f"Code: {old}"))
    assert reader.poll() == (new, "")
    # a newer message without a code does not hide the code
    phone.set(sms=rows("Hello\nfrom Visana", f"Code: {old}"))
    assert reader.poll() == (old, "")


@pytest.mark.parametrize("mac_offset_s", [0, 600, -600])
def test_query_is_narrow(
    phone: FakePhone, monkeypatch: pytest.MonkeyPatch, mac_offset_s: int
) -> None:
    """An unquoted `>` would redirect on the phone, a wider filter would read
    other messages, and a start taken from the Mac's clock would be wrong."""
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + mac_offset_s)
    armed().poll()
    ((_s, serial, shell, remote),) = phone.queries()
    assert (serial, shell) == (WIFI, "shell")
    assert shlex.split(remote) == [
        *("content", "query", "--uri", "content://sms/inbox"),
        *("--projection", "body"),
        *("--where", f"address='Visana' AND date>{PHONE_MS}"),
        *("--sort", "date DESC"),
    ]


def test_message_without_exactly_one_code_is_no_code(phone: FakePhone) -> None:
    """A wrong number must never be filled in: only anchored codes count, two
    different ones are ambiguous, and the same code twice is one code."""
    code, other = two_codes()
    reader = armed()
    for text in (
        f"Code: {code}\n@visana.ch #{other}",
        f"Your reference is {code}",
        f"Code: {code}7",
        "NULL",
    ):
        phone.set(sms=rows(text))
        assert reader.poll() == ("", "no_code")
    phone.set(sms=rows(f"Reference {other}. Code: {code}\n@visana.ch #{code}"))
    assert reader.poll() == (code, "")


def test_unreachable_phone_runs_pixel_connect_once(
    phone: FakePhone, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sleeping Wi-Fi link is restored once; a phone that stays away must
    end in Albert's fallback instead of a retry loop."""
    phone.set(listed=[], alive=[])
    reader = sms.PhoneSms("visana")
    assert reader.arm() == "unreachable"
    assert phone.connects() == [["--no-fritzbox", "--no-storage", "--no-syncthing"]]
    asked = len(phone.calls())
    assert reader.ended and reader.poll() == ("", "unreadable")
    assert len(phone.calls()) == asked  # not armed: the phone is left alone

    phone.set_after_connect(listed=[WIFI], alive=[WIFI])
    assert reader.arm() == "" and not reader.ended
    assert len(phone.connects()) == 2

    monkeypatch.setattr(sms, "ADB", str(phone.home / "missing"))
    assert reader.arm() == "no_adb"
    assert len(phone.connects()) == 2


def test_two_transports(phone: FakePhone) -> None:
    """adb lists dead links as usable and the phone changes links between
    polls: the next one in pixel-connect's order must take over."""
    code = new_code()
    listed = [RELAY, MDNS, WIFI, USB]
    phone.set(listed=listed, alive=[RELAY, MDNS], sms=rows(f"Code: {code}"))
    assert sms.phone_serials() == [USB, WIFI, MDNS, RELAY]
    reader = armed()
    assert reader.poll() == (code, "")
    assert [c[1] for c in phone.queries()] == [MDNS]

    phone.set(alive=[RELAY])
    assert reader.poll() == ("", "unreadable")
    assert reader.poll() == (code, "")
    assert phone.queries()[-1][1] == RELAY
    assert not phone.connects()


@pytest.mark.parametrize("answer", [PROVIDER_ERROR, {"out": ""}, {"out": "Usage\n"}])
def test_provider_error_with_exit_0_is_unreadable(
    phone: FakePhone, answer: dict[str, str]
) -> None:
    """`content` exits 0 on errors: reporting them as "no SMS" would hide a
    broken reader. Three in a row end the reading, a good poll resets that."""
    reader = armed()
    for good in (True, False):
        phone.set(sms=answer)
        for _ in range(2):
            assert reader.poll() == ("", "unreadable") and not reader.ended
        if good:
            phone.set(sms=NOTHING)
            assert reader.poll() == ("", "no_sms")
    assert reader.poll() == ("", "unreadable") and reader.ended


def test_no_code_or_text_in_errors_or_output(
    phone: FakePhone,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """A TimeoutExpired carries the partial output, here an SMS: neither the
    raised error, its chain nor the terminal may show it."""
    code = new_code()
    text = f"Code: {code}"
    phone.set(sms=rows(text))
    reader = armed()
    assert reader.poll() == (code, "")
    phone.set(sms={"out": f"junk {text}\n", "err": f"{text}\n"})
    with pytest.raises(sms.SmsError, match="^unreadable$") as junk:
        sms.query_inbox(WIFI, sms.SMS_SITES["visana"], PHONE_MS)

    def times_out(cmd: list[str], **_kw: Any) -> None:
        raise subprocess.TimeoutExpired(cmd, 1, output=text, stderr=text)

    monkeypatch.setattr(subprocess, "run", times_out)
    with pytest.raises(sms.SmsError, match="^unreachable$") as late:
        sms.query_inbox(WIFI, sms.SMS_SITES["visana"], PHONE_MS)
    for err in (junk.value, late.value):
        assert err.__context__ is None and err.__cause__ is None
        assert code not in "".join(traceback.format_exception(err))
    assert reader.poll() == ("", "unreadable")
    assert code not in repr(vars(reader))
    assert capfd.readouterr() == ("", "")
