"""A target without a browser context must not break the Playwright attach.

Seen live (Chrome 156, Playwright 1.62): a zombie ``service_worker`` whose
browser context had been disposed was listed without ``browserContextId``;
Playwright's ``CRBrowser._onAttachedToTarget`` asserts on that field, so every
``connect_over_cdp`` killed the driver and every owned tab / login failed until
a browser restart. `_connect` now attaches through `_CdpAttachRelay` while such
a target exists; the relay hides it from Playwright and detaches its session.
"""

from __future__ import annotations

# pylint: disable=missing-function-docstring,redefined-outer-name
# `cache` is used for its side effect (coordination files in tmp_path); the
# playwright import is deferred like browser.py's own.
# pylint: disable=unused-argument,import-outside-toplevel
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from fake_cdp import FakeCdp

_BROWSER_PY = Path(__file__).resolve().parent.parent / "bin" / "browser_impl.py"
ZOMBIE = "60499E3597E49AFE79DF08901423F10E"
SW_URL = "https://decide-lan.example.org/sw.js?tok=LEAKTOKEN"


def _load_browser_module():
    spec = importlib.util.spec_from_file_location("browser_ctxless_test", _BROWSER_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["browser_ctxless_test"] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load_browser_module()


@pytest.fixture
def fake():
    srv = FakeCdp()
    yield srv
    srv.close()


@pytest.fixture
def cache(tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_BROWSER_LEASE_HELD", raising=False)
    monkeypatch.setattr(browser, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(browser, "CLIENTS_DIR", tmp_path / "clients")
    monkeypatch.setattr(browser, "REGISTRY_GATE", tmp_path / "clients" / ".lock")
    monkeypatch.setattr(browser, "INTERACTION_LOCK", tmp_path / "interaction.lock")
    monkeypatch.setattr(browser, "LIFECYCLE_FILE", tmp_path / "lifecycle.json")
    monkeypatch.setattr(browser, "_ATTACH_RELAYS", {})
    return tmp_path


def _add_zombie(fake: FakeCdp) -> None:
    fake.add(
        ZOMBIE,
        SW_URL,
        "Service Worker",
        type="service_worker",
        context=None,
    )


def _attached(sid: str, tid: str, ctx: str | None, outer: str | None = None) -> str:
    info: dict = {"targetId": tid, "type": "service_worker", "url": "", "title": ""}
    if ctx is not None:
        info["browserContextId"] = ctx
    msg: dict = {
        "method": "Target.attachedToTarget",
        "params": {"sessionId": sid, "targetInfo": info, "waitingForDebugger": False},
    }
    if outer is not None:
        msg["sessionId"] = outer
    return json.dumps(msg)


# --- the filter ---------------------------------------------------------------


def test_filter_hides_a_contextless_attach_and_detaches_it():
    filt = browser._RelayFilter()
    forward, command = filt.from_browser(_attached("Z1", ZOMBIE, None))
    assert forward is False and command is not None
    cmd = json.loads(command)
    assert cmd["method"] == "Target.detachFromTarget"
    assert cmd["params"] == {"sessionId": "Z1"}
    assert cmd["id"] > browser.RELAY_ID_BASE
    assert filt.skipped == [ZOMBIE]
    # Everything that follows for that session stays hidden, our own reply too.
    assert filt.from_browser(json.dumps({"id": cmd["id"], "result": {}})) == (
        False,
        None,
    )
    inner = json.dumps({"method": "Runtime.consoleAPICalled", "sessionId": "Z1"})
    assert filt.from_browser(inner) == (False, None)
    gone = json.dumps(
        {"method": "Target.detachedFromTarget", "params": {"sessionId": "Z1"}}
    )
    assert filt.from_browser(gone) == (False, None)
    assert not filt.dropped


def test_filter_passes_everything_else_unchanged():
    filt = browser._RelayFilter()
    with_ctx = _attached("P1", "PAGE0001", "CTX")
    nested = _attached("W1", "WORKER01", None, outer="P1")  # a page's own worker
    reply = json.dumps({"id": 7, "result": {"targetInfos": []}})
    for raw in (with_ctx, nested, reply, "not json", b"\x00binary"):
        assert filt.from_browser(raw) == (True, None)
    assert not filt.skipped


# --- the pre-check and the endpoint choice ---------------------------------------


def test_contextless_targets_names_only_the_zombie(fake):
    fake.add("PAGE0001", "https://example.com/", "Example")
    _add_zombie(fake)
    found = browser._contextless_targets(fake.port)
    assert [t["targetId"] for t in found] == [ZOMBIE]


def test_contextless_targets_is_empty_when_the_list_fails(fake):
    _add_zombie(fake)
    fake.get_targets_fail = True
    assert browser._contextless_targets(fake.port) == []


def test_attach_endpoint_is_direct_without_a_zombie(fake, cache):
    fake.add("PAGE0001", "https://example.com/", "Example")
    assert browser._attach_endpoint(fake.port) == f"http://127.0.0.1:{fake.port}"
    assert not browser._ATTACH_RELAYS


def test_attach_endpoint_relays_and_warns_origin_only(fake, cache, capsys):
    _add_zombie(fake)
    first = browser._attach_endpoint(fake.port)
    again = browser._attach_endpoint(fake.port)
    assert first.startswith("ws://127.0.0.1:") and first.endswith("/devtools/browser/b")
    assert again == first and len(browser._ATTACH_RELAYS) == 1  # one per endpoint
    err = capsys.readouterr().err
    assert err.count("⚠ attach:") == 1  # once per process and endpoint
    assert "hiding 1 target(s) without a browser context" in err
    assert "service_worker" in err and "[id 60499E35]" in err
    assert "LEAKTOKEN" not in err and "/sw.js" not in err


# --- the real Playwright attach ---------------------------------------------------


def _attach(endpoint: str) -> tuple[bool, str]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        try:
            b = pw.chromium.connect_over_cdp(endpoint, timeout=20_000)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # A dead driver surfaces as a bare Exception, not playwright's Error.
            return False, str(exc)
        b.close()
    return True, ""


def test_direct_attach_dies_on_the_zombie(fake, cache):
    """The fake reproduces the incident: a direct attach kills the driver."""
    _add_zombie(fake)
    ok, why = _attach(f"http://127.0.0.1:{fake.port}")
    assert not ok and "Connection closed" in why, why


def test_relayed_attach_survives_the_zombie(fake, cache):
    """Through the relay Playwright connects, and the zombie's session is
    detached upstream."""
    _add_zombie(fake)
    endpoint = browser._attach_endpoint(fake.port)
    ok, why = _attach(endpoint)
    assert ok, why
    relay = browser._ATTACH_RELAYS[browser._browser_ws_url(fake.port)]
    assert relay.filters and relay.filters[-1].skipped == [ZOMBIE]
    detaches = [
        m for m in fake.browser_log if m.get("method") == "Target.detachFromTarget"
    ]
    assert any(m["params"].get("sessionId") for m in detaches)
