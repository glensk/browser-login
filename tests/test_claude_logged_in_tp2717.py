"""tp#2717 B3: `_claude_logged_in` proves the private instance by its session.

The ``private`` instance (a private claude.ai account, no Team admin surface)
asks ``/api/account`` on a claude.ai page; every other instance keeps the
billing page + invoice sentinel. Fake pages only — no browser, no real waits.

Run: uv run pytest -q tests/test_claude_logged_in_tp2717.py   (from the repo root)
"""

from __future__ import annotations

# Tests reach into browser.py's private helpers on purpose (it is a script, not
# a package, so there is no public API), and build throwaway stub classes.
# pylint: disable=protected-access,too-few-public-methods
# pylint: disable=missing-function-docstring,missing-class-docstring,unused-argument
import importlib.util
import sys
from pathlib import Path

import pytest

_BROWSER_PY = Path(__file__).resolve().parent.parent / "bin" / "browser_impl.py"


def _load_browser_module():
    """Import bin/browser_impl.py as a module (it has no module-level playwright import)."""
    spec = importlib.util.spec_from_file_location("browser_tp2717_b3", _BROWSER_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["browser_tp2717_b3"] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load_browser_module()


class FakePage:
    """A page whose session probe answers `session` (one value, or a list
    consumed per call, the last repeating) and whose challenge check answers
    `challenged`."""

    def __init__(self, session="session", url="about:blank", challenged=False):
        self.url = url
        self.answers = list(session) if isinstance(session, list) else [session]
        self.challenged = challenged
        self.gotos: list[str] = []
        self.probes = 0

    def goto(self, url, wait_until=None):
        self.gotos.append(url)
        self.url = url

    def wait_for_timeout(self, _ms):
        return None

    def evaluate(self, js):
        if js == browser.CHALLENGE_JS:
            return self.challenged
        assert js == browser.CLAUDE_SESSION_JS, js
        self.probes += 1
        if len(self.answers) > 1:
            return self.answers.pop(0)
        return self.answers[0]


@pytest.fixture(name="private")
def _private(monkeypatch):
    monkeypatch.setattr(browser, "INSTANCE", "private")
    monkeypatch.setattr(browser, "CHALLENGE_CLEAR_WAIT_S", 0.0)

    def _no_billing(_page):
        raise AssertionError("billing sentinel read in the private instance")

    monkeypatch.setattr(browser, "_claude_billing_sentinel", _no_billing)


def test_private_session_is_logged_in_without_billing(private):
    page = FakePage("session")
    assert browser._claude_logged_in(page) is True
    assert page.gotos == [browser.CLAUDE_HOME_URL]
    assert page.gotos[0].startswith("https://claude.ai/")
    assert not any("billing" in u for u in page.gotos)


def test_private_already_on_app_is_not_navigated(private):
    page = FakePage("session", url="https://claude.ai/new")
    assert browser._claude_logged_in(page) is True
    assert not page.gotos


def test_private_on_magic_link_loads_home(private):
    page = FakePage("session", url="https://claude.ai/magic-link#token")
    assert browser._claude_logged_in(page) is True
    assert page.gotos == [browser.CLAUDE_HOME_URL]


def test_private_401_is_logged_out(private):
    page = FakePage("logged_out")
    assert browser._claude_logged_in(page) is False
    assert page.probes == 1


def test_private_login_url_is_logged_out(private):
    page = FakePage("session")
    page.goto = lambda url, wait_until=None: setattr(  # type: ignore[method-assign]
        page, "url", "https://claude.ai/login"
    )
    assert browser._claude_logged_in(page) is False
    assert page.probes == 0


def test_private_403_under_challenge_is_not_an_immediate_false(private):
    # The challenge persists for the first 403s, then the session answers.
    page = FakePage(["logged_out", "logged_out", "session"], challenged=True)
    assert browser._claude_logged_in(page) is True
    assert page.probes == 3


def test_private_unknown_throughout_is_false(private):
    page = FakePage("unknown")
    assert browser._claude_logged_in(page) is False
    assert page.probes == 30


class BillingPage:
    """A page for the billing path: goto lands where asked."""

    def __init__(self):
        self.url = "about:blank"
        self.gotos: list[str] = []

    def goto(self, url, wait_until=None):
        self.gotos.append(url)
        self.url = url

    def wait_for_timeout(self, _ms):
        return None

    def evaluate(self, _js):
        raise AssertionError("session probe outside the private instance")


@pytest.mark.parametrize("instance", ["", "admin"])
@pytest.mark.parametrize("sentinel", [True, False])
def test_other_instances_use_billing(monkeypatch, instance, sentinel):
    monkeypatch.setattr(browser, "INSTANCE", instance)
    reads: list[str] = []

    def _sentinel(page):
        reads.append(page.url)
        return sentinel

    monkeypatch.setattr(browser, "_claude_billing_sentinel", _sentinel)
    page = BillingPage()
    assert browser._claude_logged_in(page) is sentinel
    assert page.gotos == [browser.CLAUDE_BILLING_URL]
    assert reads and reads[0] == browser.CLAUDE_BILLING_URL
