"""tp#1900 B4: `open` on a real disposable Chromium keeps a URL's #fragment.

`open` creates its tab on the owner marker (`about:blank#owned-…`) and then
navigates it; a fragment URL (a pairing code, an OAuth token) must arrive
untouched and the navigation must verifiably leave the marker. One open per
case against a local `http.server` that answers instantly (never the shared
browser: free port, temp profile, temp cache dir).

The same browser proves `eval --url` over raw CDP: the results, a page of
another browser context, a tab on an error page, a navigation under way, a
frozen tab.
"""

from __future__ import annotations

# pylint: disable=protected-access,import-error,wrong-import-position
# pylint: disable=redefined-outer-name
import http.server
import json
import re
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from chromium_page import REPO, disposable_chromium, load_script
from pw_bound import bound_test, chrome_mark

sys.path.insert(0, str(REPO))

browser = load_script("bin/browser_impl.py", "openfragchromium_browser")

CDP_START_S = 60  # the disposable Chromium's DevTools port answers (load-tolerant)
EVAL_BUDGET_S = 20.0
CHROME = chrome_mark()
READY_JS = (
    "new Promise(r => document.readyState === 'complete' ? r(1)"
    " : addEventListener('load', () => r(1)))"
)

# Deliberately no history.replaceState: the real hub's /pair rewrites its own
# hash on mount, which would hide the fragment this test reads back.
PAIR_HTML = b"<!doctype html><title>pair</title><p>pair</p>"


@pytest.fixture(autouse=True)
def _playwright_bound(request: pytest.FixtureRequest) -> Iterator[None]:
    """The main-thread bound of every `launches_chrome` test here."""
    yield from bound_test(request, 180)


class _Handler(http.server.BaseHTTPRequestHandler):
    """`/pair` → a static page; anything else → 404."""

    def do_GET(self) -> None:  # pylint: disable=invalid-name
        """Answer instantly (`/pair?slow`: after a second)."""
        if self.path == "/pair?slow":
            time.sleep(1)
        ok = self.path.split("?")[0] == "/pair"
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAIR_HTML) if ok else 0))
        self.end_headers()
        if ok:
            self.wfile.write(PAIR_HTML)

    def log_message(self, *args: Any) -> None:  # pylint: disable=arguments-differ
        """Quiet."""


@pytest.fixture
def chromium_and_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[int, int]]:
    """A throwaway headless Chromium on a free port plus a local server;
    yields (cdp port, server port). Both are stopped in a `finally`."""
    files = {
        "CACHE_DIR": "",
        "LIFECYCLE_FILE": ".browser-lifecycle.json",
        "CLIENTS_DIR": "clients",
        "REGISTRY_GATE": "clients/.registry.lock",
        "INTERACTION_LOCK": "interaction.lock",
        "MAINTENANCE_FILE": "maintenance.json",
        "MAINTENANCE_LOCK": ".maintenance.lock",
    }
    for name, rel in files.items():
        monkeypatch.setattr(browser, name, tmp_path / rel if rel else tmp_path)
    monkeypatch.setenv("CLAUDE_BROWSER_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("CLAUDE_BROWSER_LEASE_HELD", raising=False)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with disposable_chromium(
            tmp_path / "profile", CDP_START_S, browser.INSTANCE_PORTS.values()
        ) as (port, _version):
            yield port, int(httpd.server_address[1])
    finally:
        httpd.shutdown()
        httpd.server_close()


def _open_and_read_hash(port: int, url: str, capsys: pytest.CaptureFixture[str]) -> str:
    """`cmd_open(url)` → exit 0; return `location.hash` read with `eval -T`."""
    rc = browser.cmd_open(port, url, new=True)
    out = capsys.readouterr().out
    found = re.search(r"^target=(\S+)$", out, re.MULTILINE)
    assert found, out
    tid = found.group(1)
    try:
        assert rc == 0
        rc = browser._eval_target_raw(port, tid, "location.hash", EVAL_BUDGET_S)
        assert rc == 0
        return str(json.loads(capsys.readouterr().out.strip()))
    finally:
        browser._cdp_close_target(port, tid)


@pytest.mark.launches_chrome
@CHROME
@pytest.mark.parametrize(
    ("suffix", "want"),
    [("", ""), ("#code-123", "#code-123")],
    ids=["plain", "fragment"],
)
def test_open_keeps_fragment(
    chromium_and_server: tuple[int, int],
    capsys: pytest.CaptureFixture[str],
    suffix: str,
    want: str,
) -> None:
    """`open` on `/pair` and `/pair#code-123` exits 0 and the page sees the
    fragment exactly as requested (none for the plain URL)."""
    port, srv = chromium_and_server
    got = _open_and_read_hash(port, f"http://127.0.0.1:{srv}/pair{suffix}", capsys)
    assert got == want


@pytest.fixture
def eval_url(
    chromium_and_server: tuple[int, int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> Iterator[tuple[int, str, Any]]:
    """The browser on `/pair`; yields (cdp port, server, `eval --url`), which
    gives (exit code, stdout). Its watchdog would end the test process."""
    port, srv = chromium_and_server
    fired: list[float] = []
    monkeypatch.setattr(browser, "_eval_watchdog_fire", fired.append)
    assert browser.cmd_open(port, f"http://127.0.0.1:{srv}/pair", new=True) == 0
    capsys.readouterr()

    def run(url: str, js: str) -> tuple[int, str]:
        rc = browser.cmd_eval(port, js, url, timeout_s=EVAL_BUDGET_S)
        return rc, capsys.readouterr().out

    yield port, f"127.0.0.1:{srv}", run
    assert not fired


@pytest.mark.browser
@pytest.mark.launches_chrome
@CHROME
def test_eval_url_results_and_tabs_it_must_not_match(
    eval_url: tuple[int, str, Any],
) -> None:
    """Regression: `eval --url` lost Playwright's result handling, or evaluated
    in another browser context's page or in an error page."""
    # pylint: disable-next=import-outside-toplevel
    from playwright.sync_api import sync_playwright

    port, site, run = eval_url
    for js, want in (
        ("({a: 1})", {"a": 1}),
        ("new Promise(r => setTimeout(() => r([location.pathname]), 50))", ["/pair"]),
        ("undefined", None),
    ):
        rc, out = run(site, js)
        assert (rc, json.loads(out)) == (0, want)
    assert run(site, "(() => { const a = {}; a.a = a; return a; })()") == (1, "")
    with sync_playwright() as pw:
        other = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}").new_context()
        other.new_page().goto(f"http://{site}/pair?foreign")
        assert run("pair?foreign", "1") == (1, "")
        other.close()
    # The target list keeps the URL that failed; the tab shows an error page.
    assert run(site, "(location.assign('http://127.0.0.1:1/dead'), 1)")[0] == 0
    ws_url = browser._browser_ws_url(port)
    deadline = time.monotonic() + EVAL_BUDGET_S
    while not any(
        "/dead" in t["url"] for t in browser._default_context_pages(ws_url) or []
    ):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    assert run("127.0.0.1:1/dead", "1") == (1, "")


@pytest.mark.browser
@pytest.mark.launches_chrome
@CHROME
def test_eval_url_during_a_navigation_ends_within_its_budget(
    eval_url: tuple[int, str, Any],
) -> None:
    """Regression: the document an expression runs in goes away with the
    navigation; the command must say so, not wait for a reply forever."""
    _port, site, run = eval_url
    assert run(site, "(setTimeout(() => location.assign('/pair?slow'), 0), 1)")[0] == 0
    rc, out = run(site, "new Promise(r => setTimeout(() => r('kept'), 3000))")
    assert (rc, out.strip()) in ((0, '"kept"'), (1, ""))


@pytest.mark.browser
@pytest.mark.launches_chrome
@CHROME
def test_eval_wakes_a_frozen_tab_and_raises_nothing(
    eval_url: tuple[int, str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: in a frozen tab a timer or a request never settled (the
    Playwright attach used to wake it); waking it must not take the focus from
    the front tab nor keep the emulated focus after the connection."""
    port, site, run = eval_url
    ws_url = browser._browser_ws_url(port)
    base = f"{ws_url.rsplit('/devtools/', 1)[0]}/devtools/page/"

    def plain(tid: str, method: str, **params: Any) -> Any:
        """One command on its own connection, without the wake-up."""
        res = browser._cdp_ws_call(base + tid, method, params, EVAL_BUDGET_S)
        assert res.status == "ok" and not res.error, res
        return res.result.get("result", {}).get("value")

    def look(tid: str) -> Any:
        js = "[document.visibilityState, document.hasFocus(), window.seen]"
        return plain(tid, "Runtime.evaluate", expression=js, returnByValue=True)

    pages = browser._default_context_pages(ws_url)
    front = next(t["targetId"] for t in pages if site not in t["url"])
    plain(front, "Page.bringToFront")
    new = {"url": f"http://{site}/pair?frozen", "background": True}
    tab = browser._cdp_ws_call(ws_url, "Target.createTarget", new).result["targetId"]
    assert run("pair?frozen", READY_JS)[0] == 0
    watch = (
        "window.seen = []; for (const t of ['blur', 'focus', 'visibilitychange'])"
        " addEventListener(t, () => seen.push(t), true)"
    )
    plain(front, "Runtime.evaluate", expression=watch)
    before = look(front), look(tab)
    assert before[0][:2] == ["visible", True] and before[1][:2] == ["hidden", False]
    for js, want in (
        ("new Promise(r => setTimeout(() => r('fired'), 50))", "fired"),
        ("fetch('/pair').then(r => r.status)", 200),
    ):
        for by_id in (False, True):
            plain(tab, "Page.setWebLifecycleState", state="frozen")
            if by_id:
                rc = browser._eval_target_raw(port, tab, js, EVAL_BUDGET_S)
                out = capsys.readouterr().out
            else:
                rc, out = run("pair?frozen", js)
            assert (rc, json.loads(out or "null")) == (0, want)
    assert (look(front), look(tab)) == before
