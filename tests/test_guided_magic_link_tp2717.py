"""tp#2717 B4: the guided private claude.ai login reads the magic link first.

`login anthropic -e EMAIL` (`_anthropic_expect_owned`) runs `_claude_auto_login`
when $ANTHROPIC_LOGIN_EMAIL is EMAIL and himalaya resolves, done once the tab's
``/api/account`` is EMAIL; otherwise it waits as before, never mailing twice.
`claude_login_by_hand` sets the account's mailbox env for that call. Fake
mailbox, fake page — no browser, no himalaya, no real waits.

Run: uv run pytest -q tests/test_guided_magic_link_tp2717.py   (from the repo root)
"""

from __future__ import annotations

# Tests reach into browser.py's private helpers on purpose (it is a script, not
# a package, so there is no public API), and build throwaway stub classes.
# pylint: disable=protected-access,too-few-public-methods
# pylint: disable=missing-function-docstring,missing-class-docstring,unused-argument
import importlib.util
import os
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
_BROWSER_PY = _REPO / "bin" / "browser_impl.py"
sys.path.insert(0, str(_REPO))

import agent_login_claude as claude  # noqa: E402  pylint: disable=wrong-import-position
import agent_login_jobs as jobs  # noqa: E402  pylint: disable=wrong-import-position


def _load_browser_module():
    """Import bin/browser_impl.py as a module (it has no module-level playwright import)."""
    spec = importlib.util.spec_from_file_location("browser_tp2717_b4", _BROWSER_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["browser_tp2717_b4"] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load_browser_module()

WANT = "private@example.org"
LINK = "https://claude.ai/magic-link#tok:cHJpdmF0ZUBleGFtcGxlLm9yZw=="


class FakePage:
    """The owned tab: logged out until the magic link (or, with
    `login_after_polls`, Albert) logs it into `account`."""

    def __init__(self, account=WANT, login_after_polls=None):
        self.url = "about:blank"
        self.account = account
        self.logged_in = False
        self.login_after_polls = login_after_polls
        self.polls = 0
        self.gotos: list[str] = []
        self.clock = [0.0]

    def goto(self, url, wait_until=None):
        self.gotos.append(url)
        if url == LINK:
            self.logged_in = True
            self.url = "https://claude.ai/new"
        else:
            self.url = url

    def wait_for_timeout(self, ms):
        self.clock[0] += ms / 1000

    def evaluate(self, js):
        assert js == browser._CLAUDE_ACCOUNT_JS, js
        return self.account if self.logged_in else ""


@pytest.fixture(name="env")
def fixture_env(monkeypatch):
    """Stubs around `_anthropic_expect_owned`: a fake mailbox that yields LINK
    (``mail``: the links still to deliver), the email-form calls recorded."""
    state: dict = {"fills": [], "mail": [LINK], "events": [], "page": None}

    def fill(page, email):
        state["fills"].append(email)
        return True

    def next_link(*_a, **_k):
        return state["mail"].pop(0) if state["mail"] else None

    def monotonic():
        page = state["page"]
        return page.clock[0] if page else 0.0

    def sleep(s):
        state["page"].clock[0] += s

    monkeypatch.setenv("ANTHROPIC_LOGIN_EMAIL", WANT)
    monkeypatch.setenv("ANTHROPIC_LOGIN_MAIL_TIMEOUT", "10")
    monkeypatch.setattr(browser, "_himalaya_bin", lambda: "/fake/himalaya")
    monkeypatch.setattr(
        browser, "_login_mail_senders", lambda: (("no-reply@mail.anthropic.com",), None)
    )
    monkeypatch.setattr(
        browser, "_himalaya_login_link_baseline", lambda *_a, **_k: set()
    )
    monkeypatch.setattr(browser, "_claude_next_magic_link", next_link)
    monkeypatch.setattr(browser, "_claude_fill_email_and_continue", fill)
    monkeypatch.setattr(browser, "_claude_link_refused", lambda p, e: "")
    monkeypatch.setattr(browser, "_claude_dismiss_consent", lambda page: None)
    monkeypatch.setattr(browser, "_claude_page_loading", lambda page: False)
    monkeypatch.setattr(browser, "_bring_to_front", lambda *a, **k: None)
    monkeypatch.setattr(
        browser,
        "_record_login_event",
        lambda site, mode: state["events"].append((site, mode)),
    )
    monkeypatch.setattr(browser, "_claude_logged_in", pytest.fail)  # Team check
    monkeypatch.setattr(browser.time, "monotonic", monotonic)
    monkeypatch.setattr(browser.time, "sleep", sleep)
    monkeypatch.setattr(browser, "EXPECT_ACCOUNT_WAIT_S", 60.0)
    return state


def _run(state, page) -> int:
    state["page"] = page
    return int(browser._anthropic_expect_owned(9223, page, WANT))


def test_link_is_opened_in_the_owned_tab_and_exits_0(env, capsys):
    page = FakePage()
    assert _run(env, page) == 0
    assert page.gotos == [browser.CLAUDE_LOGIN_URL, LINK]
    assert env["fills"] == [WANT]
    assert env["events"] == [("anthropic", "auto")]
    assert f"as {WANT}" in capsys.readouterr().out


def test_link_for_the_wrong_account_session_is_not_ok(env):
    page = FakePage(account="someone@else.example")
    assert _run(env, page) == 2  # the wait names the other account
    assert env["fills"] == [WANT]
    assert ("anthropic", "auto") not in env["events"]


def test_submitted_without_a_link_waits_and_never_mails_twice(env, monkeypatch):
    env["mail"].clear()  # no link arrives
    page = FakePage()

    def poll(ms):
        page.clock[0] += ms / 1000
        page.polls += 1
        if page.polls >= 3:  # Albert opens the link in the tab himself
            page.logged_in = True

    monkeypatch.setattr(page, "wait_for_timeout", poll)
    assert _run(env, page) == 0
    assert env["fills"] == [WANT]  # one email only: the auto path's
    assert env["events"] == [("anthropic", "assisted")]


def test_not_submitted_fills_the_form_once_for_the_wait(env, monkeypatch):
    monkeypatch.setattr(
        browser, "_himalaya_login_link_baseline", lambda *_a, **_k: None
    )
    page = FakePage()
    assert _run(env, page) == 1  # nobody logs in → timeout
    assert env["fills"] == [WANT]


def test_without_mailbox_env_the_auto_path_is_not_called(env, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_LOGIN_EMAIL")
    monkeypatch.setattr(browser, "_claude_auto_login", pytest.fail)
    page = FakePage()
    assert _run(env, page) == 1
    assert env["fills"] == [WANT]
    assert LINK not in page.gotos


def test_another_email_in_the_env_is_not_auto_logged_in(env, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_LOGIN_EMAIL", "work@example.org")
    monkeypatch.setattr(browser, "_claude_auto_login", pytest.fail)
    assert _run(env, FakePage()) == 1


def test_without_himalaya_the_auto_path_is_not_called(env, monkeypatch):
    monkeypatch.setattr(browser, "_himalaya_bin", lambda: None)
    monkeypatch.setattr(browser, "_claude_auto_login", pytest.fail)
    assert _run(env, FakePage()) == 1


def test_already_the_account_skips_auto_and_form(env, monkeypatch):
    monkeypatch.setattr(browser, "_claude_auto_login", pytest.fail)
    page = FakePage()
    page.logged_in = True
    assert _run(env, page) == 0
    assert not env["fills"]


def test_claude_login_by_hand_runs_inside_the_mailbox_env(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_LOGIN_EMAIL", raising=False)
    monkeypatch.delenv("ANTHROPIC_LOGIN_HIMALAYA_ACCOUNT", raising=False)
    monkeypatch.delenv("ANTHROPIC_LOGIN_MAIL_FOLDERS", raising=False)
    seen: list[dict] = []

    def fake_run(*args, timeout_s, capture=False, quiet=False):
        seen.append(
            {k: os.environ.get(k) for k in claude.magic_link_env("anthropic-private")}
        )
        return jobs.BrowserRun(0, False, "", 0.0)

    monkeypatch.setattr(claude, "run_browser", fake_run)
    claude.claude_login_by_hand("anthropic-private")
    assert seen == [claude.magic_link_env("anthropic-private")]
    assert "ANTHROPIC_LOGIN_EMAIL" not in os.environ  # restored afterwards
