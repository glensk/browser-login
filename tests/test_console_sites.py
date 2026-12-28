"""The Claude Console sites (tp#1421) of agent-login and browser.py: fixtures only."""

from __future__ import annotations

# pylint: disable=protected-access,import-outside-toplevel,missing-function-docstring
# pylint: disable=import-error
import importlib.util
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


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
    browser = _load("browser_console_under_test", _REPO / "bin" / "browser_impl.py")
    names = {s.name: s for s in browser._sites()}
    assert names["console"].logged_in is browser.cmd_console_logged_in
    assert "platform.claude.com" in names["console"].aliases
    assert browser.GUIDED_START_URLS["console"] == "https://platform.claude.com/login"


def test_console_magic_link_is_its_own_host(monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    browser = _load("browser_console_ml_under_test", _REPO / "bin" / "browser_impl.py")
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
