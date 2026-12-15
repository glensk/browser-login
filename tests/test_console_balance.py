"""console-balance.py and the Claude Console sites (tp#1421) — fixtures only, no browser."""

from __future__ import annotations

# pylint: disable=protected-access,import-outside-toplevel,missing-function-docstring
# pylint: disable=import-error
import importlib.util
import json
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

_REPO = Path(__file__).resolve().parent.parent


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cb = _load("console_balance_under_test", _REPO / "console-balance.py")

# What PAGE_JS answers for the work org (shape read from the live page, 2026-10-29;
# amounts as the Console sends them: minor units, credit objects with an exponent).
PAGE = {
    "state": "ok",
    "email": "albert.glensk@epfl.ch",
    "org_name": "Example Org",
    "credits_status": 200,
    "currency": "USD",
    "purchased_minor": 10000,
    "promo": [
        {
            "remaining_minor": 49803,
            "granted_minor": 50000,
            "remaining_credit": {"amount_minor": 49803, "exponent": 2},
            "granted_credit": {"amount_minor": 50000, "exponent": 2},
            "currency": "USD",
            "expires_at": "2026-11-22T00:00:00Z",
            "granted_at": "2026-10-19T13:43:08.833000Z",
            "name": "API credit (Team)",
            "program": "subscription_api_credit",
        }
    ],
    "spend_status": 200,
    "spent_minor": 15389,
    "resets_at": "2026-11-01T00:00:00Z",
    "limits_status": 200,
    "enforced_limit_minor": 50000,
    "org_limit_text": (
        "Organization limit\nSet a monthly spend limit for your organization and get "
        "notified as you approach it.\n$153.89 spent\nResets Nov 1, 2026 (UTC)\n31% used\n"
        "Monthly spend limit\n$500\nAdjust limit\n"
    ),
}


def test_parse_page_reads_promo_purchased_and_cap() -> None:
    got = cb.parse_page(PAGE)
    assert got["purchased_usd"] == 100.0 and got["currency"] == "USD"
    assert got["promo"] == [
        {
            "remaining_usd": 498.03,
            "granted_usd": 500.0,
            "expires_at": "2026-11-22T00:00:00Z",
            "granted_at": "2026-10-19T13:43:08.833000Z",
            "name": "API credit (Team)",
        }
    ]
    assert got["cap"] == {
        "spent_usd": 153.89,
        "limit_usd": 500.0,
        "resets_at": "2026-11-01T00:00:00Z",
        "source": "page",
    }


def test_limit_text_with_thousands_and_a_disagreeing_data_limit() -> None:
    raw = dict(
        PAGE,
        org_limit_text="Organization limit\n$1.97 spent\nResets Nov 1, 2026 (UTC)\n0% used\n"
        "Monthly spend limit\n$200,000\nAdjust limit",
        spent_minor=197,
        enforced_limit_minor=40000,
    )
    cap = cb.parse_cap(raw)
    assert cap["limit_usd"] == 200000.0 and cap["spent_usd"] == 1.97
    assert cap["data_limit_usd"] == 400.0  # the page wins, the disagreement is kept


def test_cap_from_data_when_the_page_text_is_missing() -> None:
    cap = cb.parse_cap(dict(PAGE, org_limit_text=""))
    assert cap == {
        "spent_usd": 153.89,
        "limit_usd": 500.0,
        "source": "data",
        "resets_at": "2026-11-01T00:00:00Z",
    }
    assert cb.parse_cap(dict(PAGE, org_limit_text="", limits_status=500)) is None


def test_a_half_reading_is_never_good() -> None:
    with pytest.raises(ValueError):
        cb.parse_page(dict(PAGE, credits_status=403))
    with pytest.raises(ValueError):
        cb.parse_page(dict(PAGE, promo=[{"remaining_minor": None, "expires_at": "x"}]))


# What CLOUD_JS answers on claude.ai (shape read live 2026-10-29): the private
# account holds an active cloud-session credit, the meter's key is not sent.
CLOUD = {
    "state": "ok",
    "email": "albert.glensk@epfl.ch",
    "promo_status": 200,
    "promo_state": "active",
    "expires_at": "2099-11-05T07:59:00Z",
    "meters": [
        {"limit": 100, "used": 1, "remaining": 99, "resets_at": "2099-11-02T00:00:00Z"},
        {
            "limit": 250,
            "used": 131.603427,
            "remaining": 118.396673,
            "resets_at": "2099-11-05T07:59:00+00:00",
        },
    ],
}


class _Run:
    def __init__(self, rc: int, stdout: str, stderr: str = "") -> None:
        self.rc, self.stdout, self.killed = rc, stdout, False
        self.stderr = stderr


@pytest.fixture(name="fake_browser")
def _fake_browser(monkeypatch: pytest.MonkeyPatch):
    """`read_account` against a canned page answer; no browser instance."""
    import contextlib

    answer: dict[str, Any] = {
        "rc": 0,
        "page": PAGE,
        "cloud": CLOUD,
        "cloud_rc": 0,
        "stderr": "",
    }

    @contextlib.contextmanager
    def instance(_inst: str):
        yield "up", ""

    def run_browser(_verb: str, *args: Any, **_k: Any) -> _Run:
        if cb.CLOUD_URL in args:
            return _Run(
                answer["cloud_rc"], json.dumps(json.dumps(answer["cloud"])) + "\n"
            )
        return _Run(
            answer["rc"],
            json.dumps(json.dumps(answer["page"])) + "\n",
            answer["stderr"],
        )

    monkeypatch.setattr(cb, "instance", instance)
    monkeypatch.setattr(cb, "run_browser", run_browser)
    return answer


@pytest.mark.usefixtures("fake_browser")
def test_run_writes_a_0600_file_atomically(tmp_path: Path) -> None:
    status, data, _error = cb.run_account("work", tmp_path, force=False, dry_run=False)
    assert status == "ok" and data["status"] == "ok" and data["measured_at"]
    path = tmp_path / "work.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    on_disk = json.loads(path.read_text())
    assert on_disk["promo"][0]["remaining_usd"] == 498.03 and on_disk["schema"] == 1
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".")]


def test_logged_out_keeps_the_last_good_figures_and_backs_off(
    tmp_path: Path, fake_browser: dict
) -> None:
    _status, good, _error = cb.run_account("work", tmp_path, force=False, dry_run=False)
    fake_browser["page"] = {"state": "logged_out"}
    status, data, _error = cb.run_account("work", tmp_path, force=False, dry_run=False)
    assert status == "logged_out" and data["status"] == "logged_out"
    assert data["measured_at"] == good["measured_at"] and data["promo"] == good["promo"]
    # Within the back-off the next run does not touch the browser.
    fake_browser["rc"] = 99
    assert cb.run_account("work", tmp_path, force=False, dry_run=False)[0] == "skipped"
    assert (
        cb.run_account("work", tmp_path, force=True, dry_run=False)[0] == "page_error"
    )


def test_wrong_account_and_browser_errors_are_typed(
    tmp_path: Path, fake_browser: dict
) -> None:
    fake_browser["page"] = dict(PAGE, email="someone@example.org")
    assert (
        cb.run_account("work", tmp_path, force=True, dry_run=True)[0] == "wrong_account"
    )
    fake_browser["rc"] = 75
    assert cb.run_account("work", tmp_path, force=True, dry_run=True)[0] == "busy"
    fake_browser["rc"] = 124
    assert cb.run_account("work", tmp_path, force=True, dry_run=True)[0] == "timeout"
    assert not (tmp_path / "work.json").exists()  # -n wrote nothing


def test_main_exit_codes(tmp_path: Path, fake_browser: dict, capsys) -> None:
    assert cb.main(["-a", "work", "-o", str(tmp_path)]) == 0
    assert "✅ work: promo $498.03 of $500.00" in capsys.readouterr().out
    fake_browser["page"] = {"state": "logged_out"}
    assert cb.main(["-a", "work", "-o", str(tmp_path), "-f"]) == 0
    assert "⏸  work: logged_out — agent: -L console" in capsys.readouterr().out
    # -q (the scheduled run) still prints a reported line
    assert cb.main(["-a", "work", "-o", str(tmp_path), "-f", "-q"]) == 0
    assert "⏸  work: logged_out" in capsys.readouterr().out
    fake_browser["rc"] = 75
    assert cb.main(["-a", "work", "-o", str(tmp_path), "-f"]) == 0
    assert "⏸  work: busy" in capsys.readouterr().out
    for rc, status in ((1, "page_error"), (124, "timeout")):
        fake_browser["rc"] = rc
        assert cb.main(["-a", "work", "-o", str(tmp_path), "-f"]) == 1
        assert f"❌ work: {status}" in capsys.readouterr().out


def _page_answer(page: dict[str, Any]) -> str:
    return json.dumps(json.dumps(page)) + "\n"


@pytest.mark.parametrize(
    ("label", "site"), [("work", "console"), ("private", "console-private")]
)
def test_logged_out_and_wrong_account_hints_tell_an_agent_to_run_l(
    label: str, site: str
) -> None:
    hint = f"agent: -L {site}"
    assert cb.ACCOUNTS[label] == site
    out = cb.interpret(site, _page_answer({"state": "logged_out"}))
    assert out == ("logged_out", hint, None)
    out = cb.interpret(site, _page_answer(dict(PAGE, email="someone@example.org")))
    assert out == ("wrong_account", hint, None)


@pytest.mark.parametrize("site", sorted(cb.ACCOUNTS.values()))
def test_every_hint_fits_the_card_line(site: str) -> None:
    hints = {
        cb.interpret(site, _page_answer(page))[1]
        for page in ({"state": "logged_out"}, dict(PAGE, email="someone@example.org"))
    }
    assert hints == {cb.renew_hint(site)}
    assert all(len(hint) <= cb.CARD_LINE_MAX == 34 for hint in hints)


def test_wrong_account_log_line_names_the_expected_account(
    tmp_path: Path, fake_browser: dict, capsys
) -> None:
    fake_browser["page"] = dict(PAGE, email="someone@example.org")
    assert cb.main(["-a", "work", "-o", str(tmp_path), "-f"]) == 0
    out = capsys.readouterr().out
    want = cb.CONSOLE_ACCOUNTS["console"]
    assert f"⏸  work: wrong_account — agent: -L console (expected {want})" in out
    assert json.loads((tmp_path / "work.json").read_text())["error"] == (
        "agent: -L console"
    )


def test_console_sites_are_wired_per_account() -> None:
    import agent_login_claude as alc

    assert (
        alc.browser_site("console") == alc.browser_site("console-private") == "console"
    )
    assert alc.SITE_INSTANCE["console-private"] == "private"
    assert "console" not in alc.SITE_INSTANCE
    assert alc.CONSOLE_ACCOUNTS["console"] == alc.CLAUDE_ACCOUNTS["anthropic"]
    assert (
        alc.CONSOLE_ACCOUNTS["console-private"]
        == alc.CLAUDE_ACCOUNTS["anthropic-private"]
    )


def test_browser_registers_the_console_site() -> None:
    browser = _load("browser_console_under_test", _REPO / "bin" / "browser.py")
    names = {s.name: s for s in browser._sites()}
    assert names["console"].logged_in is browser.cmd_console_logged_in
    assert "platform.claude.com" in names["console"].aliases
    assert browser.GUIDED_START_URLS["console"] == "https://platform.claude.com/login"


def test_the_4_hourly_launchagent_runs_the_reader_quietly() -> None:
    import agent_login_jobs as jobs

    plists = {label: text for label, text, _what in jobs.agent_plists()}
    text = plists[jobs.CONSOLE_BALANCE_LABEL]
    assert str(jobs.CONSOLE_BALANCE_PY) in text and "<string>-q</string>" in text
    assert (
        "<integer>14400</integer>" in text
        and f"<key>{jobs.SCHEDULED_ENV}</key>" in text
    )


def test_console_magic_link_is_its_own_host(monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    browser = _load("browser_console_ml_under_test", _REPO / "bin" / "browser.py")
    tail = base64.b64encode(b"me@example.org").decode()
    console = f"https://platform.claude.com/magic-link#tok123:{tail}"
    claude = f"https://claude.ai/magic-link#tok123:{tail}"
    assert (
        browser._magic_link_email(console, browser._CONSOLE_MAGIC_LINK_RE)
        == "me@example.org"
    )
    # A claude.ai link never passes for a Console link, nor the other way round.
    assert browser._magic_link_email(claude, browser._CONSOLE_MAGIC_LINK_RE) is None
    assert browser._magic_link_email(console) is None
    monkeypatch.delenv("ANTHROPIC_LOGIN_MAIL_FOLDERS", raising=False)
    assert browser._login_mail_folders() == ("INBOX", "Archive")
    monkeypatch.setenv("ANTHROPIC_LOGIN_MAIL_FOLDERS", " INBOX , ")
    assert browser._login_mail_folders() == ("INBOX",)


def test_l_routes_the_console_accounts_to_their_mailbox(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import agent_login_safari as alsafari

    monkeypatch.delenv("CONSOLE_PRIVATE_HIMALAYA_ACCOUNT", raising=False)
    al = _load("agent_login_console_under_test", _REPO / "agent-login.py")
    assert {"console", "console-private"} <= alsafari.MAGIC_LINK_SITES
    env = al._magic_link_env("console-private")
    assert env["CONSOLE_LOGIN_EMAIL"] == al.CONSOLE_ACCOUNTS["console-private"]
    assert env["ANTHROPIC_LOGIN_HIMALAYA_ACCOUNT"] == "gmail"
    assert env["ANTHROPIC_LOGIN_MAIL_FOLDERS"] == "INBOX"
    assert al._magic_link_env("console") == {
        "CONSOLE_LOGIN_EMAIL": al.CONSOLE_ACCOUNTS["console"]
    }
    assert al._magic_link_env("anthropic") == {
        "ANTHROPIC_LOGIN_EMAIL": al.CLAUDE_ACCOUNTS["anthropic"]
    }
    # tp#1426: claude.ai of the Gmail address reads the same Gmail INBOX
    env = al._magic_link_env("anthropic-private")
    assert env == {
        "ANTHROPIC_LOGIN_EMAIL": al.CLAUDE_ACCOUNTS["anthropic-private"],
        "ANTHROPIC_LOGIN_HIMALAYA_ACCOUNT": "gmail",
        "ANTHROPIC_LOGIN_MAIL_FOLDERS": "INBOX",
    }


def test_cloud_credit_is_found_by_its_expiry_not_its_key(
    tmp_path: Path, fake_browser: dict
) -> None:
    status, data, _error = cb.run_account("work", tmp_path, force=False, dry_run=False)
    cloud = data["cloud_credit"]
    assert status == "ok" and "cloud_error" not in data
    assert cloud["granted_usd"] == 250 and cloud["remaining_usd"] == 118.3966
    assert cloud["expires_at"] == "2099-11-05T07:59:00Z" and cloud["measured_at"]
    assert "✅ work:" in cb._summary(
        "work", status, data
    ) and "cloud $118.40 of $250.00" in cb._summary("work", status, data)
    fake_browser["cloud"] = dict(CLOUD, promo_state="not_claimed", meters=[])
    assert (
        cb.run_account("work", tmp_path, force=True, dry_run=True)[1]["cloud_credit"]
        is None
    )


def test_an_expired_credit_is_none(tmp_path: Path, fake_browser: dict) -> None:
    fake_browser["cloud"] = dict(CLOUD, expires_at="2020-01-01T00:00:00Z")
    assert (
        cb.run_account("work", tmp_path, force=True, dry_run=True)[1]["cloud_credit"]
        is None
    )


def test_a_failed_cloud_read_keeps_the_last_good_credit(
    tmp_path: Path, fake_browser: dict
) -> None:
    _s, good, _e = cb.run_account("work", tmp_path, force=False, dry_run=False)
    for bad in (
        {"state": "logged_out"},
        dict(CLOUD, email="someone@example.org"),
        dict(CLOUD, promo_status=500),
        dict(CLOUD, meters=[]),  # active credit, no meter ending with it
    ):
        fake_browser["cloud"] = bad
        status, data, _error = cb.run_account(
            "work", tmp_path, force=True, dry_run=True
        )
        assert status == "ok" and data["cloud_error"]
        assert data["cloud_credit"] == good["cloud_credit"]
        assert data["promo"] == good["promo"]  # the Console reading is untouched
    fake_browser["cloud_rc"] = 124
    assert (
        "no answer"
        in cb.run_account("work", tmp_path, force=True, dry_run=True)[1]["cloud_error"]
    )


@pytest.mark.parametrize(
    ("live", "status", "calls"),
    # a down one is started; it never answered, so it is not stopped (tp#3307)
    [("unknown", "busy", []), ("down", "browser_down", [("up",)])],
)
def test_an_unresponsive_instance_is_neither_started_nor_stopped(
    monkeypatch: pytest.MonkeyPatch, live: str, status: str, calls: list
) -> None:
    """tp#3206: a private instance whose CDP did not answer is "busy" (not
    read, a later run reads it) — no `up`, no `down`; only a confirmed down
    one is started for the read and stopped again."""
    ran: list = []

    def browser(*args: str, **_k: Any) -> int:
        ran.append(args)
        return 0

    monkeypatch.setattr(cb, "browser_liveness", lambda: live)
    monkeypatch.setattr(cb, "_browser", browser)
    monkeypatch.setattr(cb, "instance_users", lambda: None)
    monkeypatch.setattr(cb, "UP_WAIT_S", 0.0)
    monkeypatch.setattr(cb, "run_browser", lambda *_a, **_k: pytest.fail("read"))
    got, why, data = cb.read_account("private")
    assert (got, data) == (status, None) and why
    assert ran == calls


def _recorder(ran: list, rc: int):
    """A `_browser` stand-in: records its args, answers `rc`."""

    def browser(*args: str, **_k: Any) -> int:
        ran.append(args)
        return rc

    return browser


def test_eval_fresh_exit_76_reads_busy(tmp_path: Path, fake_browser: dict) -> None:
    fake_browser["rc"] = 76
    status, data, _e = cb.run_account("work", tmp_path, force=True, dry_run=True)
    assert status == data["status"] == "busy" and "76" in data["error"]


def test_a_page_error_names_eval_freshs_reason(
    tmp_path: Path, fake_browser: dict, capsys
) -> None:
    """tp#3307: the last stderr line, printable only; clipped in the file to
    ccc's card line, whole in the log line."""
    reason = "eval-fresh: the tab crashed while loading platform.claude.com"
    fake_browser["rc"] = 1
    fake_browser["stderr"] = f"some progress\n\x1b{reason}\x07\n\n"
    assert cb.main(["-a", "work", "-o", str(tmp_path)]) == 1
    assert f"❌ work: page_error — {reason}" in capsys.readouterr().out
    error = json.loads((tmp_path / "work.json").read_text())["error"]
    assert len(error) == cb.CARD_LINE_MAX and error == reason[:33] + "…"
    fake_browser["stderr"] = ""
    status, data, _e = cb.run_account("work", tmp_path, force=True, dry_run=True)
    assert (status, data["error"]) == ("page_error", "browser.py eval-fresh exit 1")


def test_a_down_shared_browser_reads_browser_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran: list = []
    monkeypatch.setattr(cb, "browser_liveness", lambda: "down")
    monkeypatch.setattr(cb, "_browser", _recorder(ran, 0))
    monkeypatch.setattr(cb, "run_browser", lambda *_a, **_k: pytest.fail("read"))
    assert cb.read_account("work") == (
        "browser_down",
        "the shared browser is down",
        None,
    )
    assert not ran  # the shared browser is never started nor stopped


@pytest.mark.parametrize(
    ("scheduled", "why"),
    [("1", "not started from launchd (tp#1663)"), (None, "browser.py up refused")],
)
def test_a_refused_private_start_costs_no_wait_and_stops_nothing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys,
    scheduled: str | None,
    why: str,
) -> None:
    """tp#3307: `up` exit 75 (launchd refusal or busy) → browser_down at once,
    no 60 s wait, no `down` of an instance this run did not start, exit 0."""
    ran: list = []

    def browser(*args: str, **_k: Any) -> int:
        ran.append(args)
        return 75 if args[:1] == ("up",) else 0

    if scheduled is None:
        monkeypatch.delenv(cb.SCHEDULED_ENV, raising=False)
    else:
        monkeypatch.setenv(cb.SCHEDULED_ENV, scheduled)
    monkeypatch.setattr(cb, "browser_liveness", lambda: "down")
    monkeypatch.setattr(cb, "_browser", browser)
    monkeypatch.setattr(cb, "instance_users", lambda: None)
    monkeypatch.setattr(cb.time, "sleep", lambda _s: pytest.fail("waited"))
    monkeypatch.setattr(cb, "run_browser", lambda *_a, **_k: pytest.fail("read"))
    assert cb.main(["-a", "private", "-o", str(tmp_path)]) == 0
    assert ran == [("up",)]
    assert f"⏸  private: browser_down — {why}" in capsys.readouterr().out
    data = json.loads((tmp_path / "private.json").read_text())
    assert data["status"] == "browser_down" and data["error"].startswith(why)
    assert len(data["error"]) <= cb.CARD_LINE_MAX


def test_a_start_that_never_answers_is_not_stopped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`up` ran but the instance never answered: this run did not start it,
    so no `down` (tp#3307)."""
    ran: list = []
    monkeypatch.setattr(cb, "browser_liveness", lambda: "down")
    monkeypatch.setattr(cb, "_browser", _recorder(ran, 1))
    monkeypatch.setattr(cb, "instance_users", lambda: None)
    monkeypatch.setattr(cb, "UP_WAIT_S", 0.0)
    monkeypatch.setattr(cb, "run_browser", lambda *_a, **_k: pytest.fail("read"))
    got = cb.read_account("private")
    assert got == ("browser_down", "the browser instance did not start", None)
    assert ran == [("up",)]


def test_an_instance_this_run_started_is_stopped_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran: list = []
    lives = iter(["down", "headless"])
    monkeypatch.setattr(cb, "browser_liveness", lambda: next(lives))
    monkeypatch.setattr(cb, "_browser", _recorder(ran, 0))
    monkeypatch.setattr(cb, "instance_users", lambda: None)
    monkeypatch.setattr(cb, "_eval", lambda *_a: _Run(1, "", "boom"))
    assert cb.read_account("private") == ("page_error", "boom", None)
    assert ran == [("up",), ("down",)]
