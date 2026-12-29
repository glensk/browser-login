#!/usr/bin/env python3
"""Unit tests for tab selection, the zero-tab guard (tp#317) and the
origin-only no-match hint (tp#337).

Three failure modes are pinned here:

* ``eval --url SUBSTR`` used to fall back to an arbitrary tab when nothing
  matched — a SharePoint query then ran inside the Slack tab and returned
  Slack's HTML, which reads like an API error instead of a wrong-tab result.
  `_match_page` (reserved for `eval --url`, tp#845) must return no page at all.
* A Chromium whose last tab was closed keeps running with zero page targets,
  and `connect_over_cdp` then fails for every consumer. `_ensure_page_target`
  creates exactly one blank tab first — and creates none when a tab exists.
* The `eval --url` no-match error used to list every open tab's URL path — a
  reset-token path, a magic-link token or a whole ``data:`` body went into the
  caller's log and the LLM transcript. `_tab_hint` renders origins only,
  fails closed on malformed URLs, and the message never points at `status`.
* Two consumers attaching at the same moment used to BOTH see zero tabs and
  each create one (tp#338). The check-and-create is flocked; the second one
  re-checks under the lock and finds the first one's tab.

Run: python3 -m pytest tests/ -q     (from the repo root)
"""

from __future__ import annotations

# Tests reach into browser.py's private helpers on purpose (it is a script, not
# a package, so there is no public API), and build throwaway stub classes.
# pylint: disable=protected-access,too-few-public-methods
# pylint: disable=missing-function-docstring,missing-class-docstring,import-error
# pylint: disable=unused-argument
import threading
import time

import pytest
from chromium_page import load_script

browser = load_script("bin/browser_impl.py", "browser_under_test")


@pytest.fixture(autouse=True)
def _tab_lock_in_tmp(tmp_path, monkeypatch):
    """Keep the zero-tab flock out of the real ~/.cache/claude-browser."""
    monkeypatch.setattr(browser, "TAB_BOOTSTRAP_LOCK", tmp_path / "tab.lock")


class _Page:
    def __init__(self, url: str) -> None:
        self.url = url


class _Ctx:
    def __init__(self, urls: list[str]) -> None:
        self.pages = [_Page(u) for u in urls]
        self.created = 0

    def new_page(self) -> _Page:
        self.created += 1
        page = _Page("about:blank")
        self.pages.append(page)
        return page


class _Browser:
    def __init__(self, urls: list[str]) -> None:
        self.contexts = [_Ctx(urls)]

    def close(self) -> None:  # cmd_* call browser.close() in their finally
        pass


class _Playwright:
    def stop(self) -> None:
        pass


# --- _match_page (eval --url only; tp#845) -----------------------------------


def test_match_refuses_a_non_matching_tab():
    br = _Browser(["https://app.slack.com/client/T1/C1"])
    ctx, page = browser._match_page(br, "epflch.sharepoint.com")
    assert page is None
    assert ctx.created == 0  # and it did not open one either


def test_match_still_returns_the_matching_tab():
    br = _Browser(["https://app.slack.com/client/T1", "https://portal.cscs.ch/"])
    _ctx, page = browser._match_page(br, "portal.cscs.ch")
    assert page is not None and page.url == "https://portal.cscs.ch/"


def test_no_substring_prefers_a_content_tab_over_a_blank_one():
    br = _Browser(["https://example.com/", "about:blank"])
    _ctx, page = browser._match_page(br, None)
    assert page is not None and page.url == "https://example.com/"


def test_owned_marker_tabs_are_never_matched_and_never_blank():
    marker = browser._owned_marker_url("ab" * 16)
    assert not browser._is_blank(marker)
    br = _Browser([marker])
    assert browser._match_page(br, None)[1] is None
    assert browser._match_page(br, "about:blank")[1] is None
    assert browser._match_page(br, "owned")[1] is None
    br = _Browser(["about:blank", marker])
    assert browser._match_page(br, None)[1].url == "about:blank"


# --- several --url matches: the tab `open` created last (tp#1283) ----------


class _IdPage(_Page):
    """A page whose CDP target id `_page_target_id` (patched) reads."""

    def __init__(self, url: str, tid: str | None) -> None:
        super().__init__(url)
        self.tid = tid


def _id_browser(pages: list[tuple[str, str | None]]) -> _Browser:
    br = _Browser([])
    br.contexts[0].pages = [_IdPage(u, t) for u, t in pages]
    return br


def _with_state(monkeypatch, targets) -> None:
    monkeypatch.setattr(browser, "_page_target_id", lambda pg: pg.tid)

    def _read() -> dict:
        if isinstance(targets, Exception):
            raise targets
        return {"v": 1, "targets": targets, "keep_origins": []}

    monkeypatch.setattr(browser, "_tabstate_read", _read)


def test_several_matches_pick_the_tab_open_created_last(monkeypatch, capsys):
    br = _id_browser(
        [
            ("https://x.test/old", "T_OLD"),
            ("https://x.test/new", "T_NEW"),
            ("https://x.test/mid", "T_MID"),
            ("https://other.test/", "T_OTHER"),
        ]
    )
    _with_state(
        monkeypatch,
        {
            "T_OLD": {"created": 100.0, "last_used": 900.0},
            "T_NEW": {"created": 300.0},
            "T_MID": {"created": 200.0},
            "T_OTHER": {"created": 999.0},  # does not match: never chosen
        },
    )
    _ctx, page = browser._match_page(br, "x.test")
    assert page is not None and page.tid == "T_NEW"
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert "3 tabs match" in err and "target=T_NEW" in err and "-T <id>" in err


def test_several_matches_without_records_keep_the_first(monkeypatch, capsys):
    br = _id_browser([("https://x.test/a", "T_A"), ("https://x.test/b", None)])
    _with_state(monkeypatch, {"T_A": {"first_seen": 5.0}})  # no `created`
    _ctx, page = browser._match_page(br, "x.test")
    assert page is not None and page.tid == "T_A"
    err = capsys.readouterr().err
    assert "2 tabs match" in err and "target=T_A" in err and "-T <id>" in err


def test_several_matches_on_an_unreadable_state_keep_the_first(monkeypatch, capsys):
    br = _id_browser([("https://x.test/a", "T_A"), ("https://x.test/b", "T_B")])
    _with_state(monkeypatch, browser.TabStateError("broken"))
    _ctx, page = browser._match_page(br, "x.test")
    assert page is not None and page.tid == "T_A"
    assert "target=T_A" in capsys.readouterr().err


def test_a_single_match_is_unchanged_and_silent(monkeypatch, capsys):
    br = _id_browser([("https://x.test/a", "T_A"), ("https://y.test/", "T_Y")])

    def _no_lookup(_pg):
        raise AssertionError("a single match needs no target id")

    monkeypatch.setattr(browser, "_page_target_id", _no_lookup)
    _ctx, page = browser._match_page(br, "x.test")
    assert page is not None and page.tid == "T_A"
    assert capsys.readouterr().err == ""


# --- eval --url over raw CDP: the same choice without Playwright ------------


class _RawCdp:
    """`_cdp_ws_call` and ``/json/list`` over a list of tabs ``T0``, ``T1``, …"""

    def __init__(self, *urls: str) -> None:
        self.infos = [
            {"targetId": f"T{i}", "type": "page", "url": u, "browserContextId": "DEF"}
            for i, u in enumerate(urls)
        ]
        self.shown: dict[str, str] = {}  # tid → document, where not the URL
        self.reply: object = {"result": {"value": "ok"}}  # or a CdpResult
        self.evaluated: list[tuple[str, dict]] = []

    def get(self, _port: int, path: str, **_kw) -> object:
        assert path == "/json/list"
        return [
            {"id": t["targetId"], "webSocketDebuggerUrl": f"ws://x/{t['targetId']}"}
            for t in self.infos
        ]

    def call(self, ws_url: str, method: str, params: dict, _budget: float, _first=()):
        tid = ws_url.rsplit("/", 1)[1]
        result: object
        if method == "Target.getTargets":
            result = {"targetInfos": self.infos}
        elif method == "Target.getBrowserContexts":
            result = {"browserContextIds": ["OTHER"]}
        elif method == "Page.getFrameTree":
            url = next(t["url"] for t in self.infos if t["targetId"] == tid)
            result = {"frameTree": {"frame": {"url": self.shown.get(tid, url)}}}
        else:
            assert method == "Runtime.evaluate"
            self.evaluated.append((tid, params))
            result = self.reply
        if isinstance(result, browser.CdpResult):
            return result
        return browser.CdpResult("ok", opened=True, sent=True, result=result)


def _raw_eval(
    monkeypatch, cdp: _RawCdp, url: str | None, records=None, attached=None
) -> int:
    """`eval --url url` against `cdp`; Playwright (`attached`: the tabs it
    sees) fails the test unless given."""

    def _connect(_port: int):
        assert attached is not None, "attached Playwright"
        return _Playwright(), attached

    monkeypatch.setattr(browser, "_connect", _connect)
    monkeypatch.setattr(browser, "_require_up", lambda _port: "up")
    monkeypatch.setattr(browser, "_registry_register", lambda *_a: lambda: None)
    monkeypatch.setattr(browser, "_browser_ws_url", lambda _p: "ws://x/devtools/b/1")
    monkeypatch.setattr(browser, "_cdp_get", cdp.get)
    monkeypatch.setattr(browser, "_cdp_ws_call", cdp.call)
    monkeypatch.setattr(browser, "_tabstate_touch", lambda _tid: None)
    monkeypatch.setattr(browser, "_touch_page", lambda _page: None)
    _with_state(monkeypatch, records or {})
    rc: int = browser.cmd_eval(9222, "location.host", url)
    return rc


class _EvalPage(_IdPage):
    """A tab as Playwright sees it; evaluating returns its id."""

    def evaluate(self, _js: str) -> str:
        return f"playwright:{self.tid}"


def _attached(*urls: str) -> _Browser:
    br = _Browser([])
    br.contexts[0].pages = [_EvalPage(u, f"T{i}") for i, u in enumerate(urls)]
    return br


def test_eval_url_evaluates_in_the_one_matching_tab(monkeypatch, capsys):
    """Regression: the match skips a foreign owned tab, a page of another
    browser context, a prerendered page and a worker on the same site."""
    marker = browser._owned_marker_url("ab" * 16)
    x = "https://x.test/"
    cdp = _RawCdp(f"{marker}?x.test", x, x, x, "https://y.test/", x)
    cdp.infos[1]["browserContextId"] = "OTHER"
    cdp.infos[2]["subtype"] = "prerender"
    cdp.infos[3]["type"] = "service_worker"
    assert _raw_eval(monkeypatch, cdp, "x.test") == 0
    out, err = capsys.readouterr()
    assert out.strip() == '"ok"' and err == ""
    want = {
        "expression": "(() => (location.host))()",
        "awaitPromise": True,
        "returnByValue": True,
    }
    assert cdp.evaluated == [("T5", want)]


def test_eval_url_with_several_matches_takes_the_recorded_one(monkeypatch, capsys):
    cdp = _RawCdp("https://x.test/a", "https://x.test/b", "https://x.test/c")
    records = {"T0": {"created": 1.0}, "T1": {"created": 2.0}}
    assert _raw_eval(monkeypatch, cdp, "x.test", records) == 0
    assert [tid for tid, _params in cdp.evaluated] == ["T1"]
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert "3 tabs match" in err and "target=T1" in err and "-T <id>" in err


@pytest.mark.parametrize("case", ["no record", "other document", "unreadable"])
def test_eval_url_leaves_an_unclear_choice_to_playwright(monkeypatch, capsys, case):
    """Regression: a tab is never guessed. The target list names the URL a tab
    is loading or failed to load; another document may still be in it."""
    urls = ["https://x.test/a"]
    if case == "no record":
        urls.append("https://x.test/b")
    cdp = _RawCdp(*urls)
    if case == "other document":
        cdp.shown["T0"] = "chrome-error://chromewebdata/"
    if case == "unreadable":
        monkeypatch.setattr(browser, "_default_context_pages", lambda _ws: None)
    assert _raw_eval(monkeypatch, cdp, "x.test", attached=_attached(*urls)) == 0
    assert not cdp.evaluated
    assert capsys.readouterr().out.strip() == '"playwright:T0"'


def test_eval_without_url_attaches(monkeypatch, capsys):
    cdp = _RawCdp("https://x.test/")
    assert _raw_eval(monkeypatch, cdp, None, attached=_attached("https://x.test/")) == 0
    assert not cdp.evaluated
    assert capsys.readouterr().out.strip() == '"playwright:T0"'


@pytest.mark.parametrize(
    ("reply", "said"),
    [
        (
            {
                "exceptionDetails": {
                    "exception": {"description": "TypeError: no\n at x"}
                }
            },
            "❌ eval --url: TypeError: no\n",
        ),
        (
            browser.CdpResult("timeout", opened=True, sent=True),
            "❌ eval: no result after 60s",
        ),
        (
            browser.CdpResult("ok", opened=True, sent=True, error="context gone"),
            "❌ eval --url [id T0]: context gone",
        ),
    ],
    ids=["exception", "timeout", "navigated"],
)
def test_eval_url_failure_is_exit_1_and_never_repeated(
    monkeypatch, capsys, reply, said
):
    """Regression: once sent, an expression may have written something, so no
    failure may run it again through Playwright."""
    cdp = _RawCdp("https://x.test/")
    cdp.reply = reply
    assert _raw_eval(monkeypatch, cdp, "x.test") == 1
    assert len(cdp.evaluated) == 1
    out, err = capsys.readouterr()
    assert out == "" and said in err


def test_eval_url_silent_tab_is_not_evaluated(monkeypatch, capsys):
    """Regression: a tab that cannot say which document it shows must not
    receive the expression late."""
    cdp = _RawCdp("https://x.test/")
    silent = browser.CdpResult("timeout", opened=True, sent=True)
    monkeypatch.setattr(browser, "_cdp_tab_call", lambda *_a: silent)
    assert _raw_eval(monkeypatch, cdp, "x.test") == 1
    assert not cdp.evaluated
    assert "no result after 60s" in capsys.readouterr().err


def test_tab_call_repeats_only_a_missed_handshake(monkeypatch):
    """Regression: a loaded Mac misses the 1 s handshake cap (nothing sent yet:
    try again); a command that went out is never sent twice."""
    missed = browser.CdpResult("timeout")
    sent = browser.CdpResult("timeout", opened=True, sent=True)
    answers = [missed, missed, sent]
    monkeypatch.setattr(browser, "_cdp_ws_call", lambda *_a: answers.pop(0))
    assert browser._cdp_tab_call("ws://x", "M", {}, lambda: 9.0) is sent
    assert not answers


# --- the zero-tab guard -----------------------------------------------------


def test_page_targets_ignores_non_page_targets(monkeypatch):
    targets = [
        {"type": "service_worker", "url": "chrome-extension://x/sw.js"},
        {"type": "browser_ui", "url": "chrome://webui-toolbar.top-chrome/"},
        {"type": "page", "url": "about:blank"},
    ]
    monkeypatch.setattr(browser, "_cdp_get", lambda *a, **k: targets)
    assert [t["url"] for t in browser._page_targets(9222)] == ["about:blank"]


def test_page_targets_on_an_unreachable_browser(monkeypatch):
    monkeypatch.setattr(browser, "_cdp_get", lambda *a, **k: None)
    assert browser._page_targets(9222) == []


def test_ensure_page_target_creates_one_tab_when_there_are_none(monkeypatch):
    state: dict = {"pages": [], "created": 0}

    def _new_tab(port: int, url: str = "about:blank", timeout: float = 5.0) -> bool:
        state["created"] += 1
        state["pages"] = [{"type": "page", "url": url}]
        return True

    monkeypatch.setattr(browser, "_cdp_get", lambda *a, **k: state["pages"])
    monkeypatch.setattr(browser, "_cdp_new_tab", _new_tab)
    browser._ensure_page_target(9222)
    assert state["created"] == 1


def test_ensure_page_target_is_a_no_op_when_a_tab_exists(monkeypatch):
    calls: list[int] = []

    def _new_tab(*_a, **_k) -> bool:
        calls.append(1)
        return True

    monkeypatch.setattr(
        browser, "_cdp_get", lambda *a, **k: [{"type": "page", "url": "about:blank"}]
    )
    monkeypatch.setattr(browser, "_cdp_new_tab", _new_tab)
    browser._ensure_page_target(9222)
    assert not calls


def test_ensure_page_target_gives_up_instead_of_hanging(monkeypatch):
    # Tab creation refused → return at once and let connect_over_cdp raise the
    # real error, rather than masking it with one of our own.
    monkeypatch.setattr(browser, "_cdp_get", lambda *a, **k: [])
    monkeypatch.setattr(browser, "_cdp_new_tab", lambda *a, **k: False)
    browser._ensure_page_target(9222, timeout=30.0)  # must not sleep for 30 s


# --- the origin-only no-match hint (tp#337) ---------------------------------

_SECRETS = ("SECRET-IN-PATH", "HIDDEN", "secret-body", "user:pw", "99999")

# (url, expected hint) — plain tables, not pytest.mark.parametrize, so the
# module stays importable without pytest (the plan's verification scripts
# import it under `uv run`, whose venv has no pytest).
_HINT_TABLE = [
    (
        "https://example.test/reset/SECRET-IN-PATH?code=HIDDEN#frag",
        "https://example.test",
    ),
    ("https://user:pw@example.test:8443/x?y=z", "https://example.test:8443"),
    ("HTTPS://EXAMPLE.TEST/", "https://example.test"),
    ("http://[::1]:8080/p", "http://[::1]:8080"),
    ("chrome://newtab/", "chrome://newtab"),
    ("about:blank", "about:blank"),  # the "use `open`" signal, kept verbatim
    ("about:srcdoc", "about:…"),
    ("data:text/html,<b>secret-body</b>#frag", "data:…"),
    ("blob:https://example.test/0b1e-uuid", "blob:…"),
    ("file:///Users/x/reset-SECRET-IN-PATH.html", "file:…"),
    ("javascript:alert(document.cookie)", "javascript:…"),
    ("https:", "https:…"),
    ("", "(empty)"),
    ("http://[::1/x", "<unparseable url>"),  # malformed IPv6 → urlsplit raises
    ("http://h:99999/", "<unparseable url>"),  # .port raises: out of range
    ("http://h:abc/", "<unparseable url>"),  # .port raises: not an int
    ("https://exa\x00mple.test/x", "<unparseable url>"),  # control char in host
    ("ht\x00tps://h/x", "<unparseable url>"),  # control char breaks the scheme
    ("example.test/no-scheme", "<unparseable url>"),
]

_MALFORMED = [
    "http://[::1/LEAKMARK",  # malformed IPv6 literal
    "http://LEAKMARK:99999/",  # port out of range
    "http://LEAKMARK:abc/",  # port not an int
    "https://LEAK\x00MARK.test/x",  # control character in the host
    "LEAK\x00MARK://h/x",  # control character breaks the scheme
    "LEAKMARK.test/no-scheme",
]


def test_tab_hint_is_origin_only_and_fails_closed():
    for url, hint in _HINT_TABLE:
        assert browser._tab_hint(url) == hint, url


def test_tab_hint_leaks_no_byte_of_a_malformed_url():
    # Fail closed: the placeholder is a FIXED literal chosen without looking at
    # the input, so neither the marker, the offending port nor the control
    # character can reach the error line.
    for url in _MALFORMED:
        assert browser._tab_hint(url) == "<unparseable url>", url


def test_eval_no_match_names_open_tabs_by_origin_only(monkeypatch, capsys):
    marker = browser._owned_marker_url("ab" * 16)
    cdp = _RawCdp(
        "https://user:pw@example.test/reset/SECRET-IN-PATH?code=HIDDEN",
        "data:text/html,<b>secret-body</b>#frag",
        "blob:https://example.test/SECRET-IN-PATH",
        "http://h:99999/",
        "",
        "https://app.slack.com/client/T1/C1",
        "https://app.slack.com/client/T1/C2",
        marker,
    )
    assert _raw_eval(monkeypatch, cdp, "epflch.sharepoint.com") == 1
    assert not cdp.evaluated
    out, err = capsys.readouterr()
    assert out == ""
    for secret in _SECRETS:
        assert secret not in err and secret not in out
    assert "status" not in err
    assert "No tab matching 'epflch.sharepoint.com' — nothing evaluated." in err
    assert err.rstrip("\n").endswith(
        "Open tabs: https://example.test, data:…, blob:…, <unparseable url>, "
        f"(empty), https://app.slack.com ×2, {browser._tab_hint(marker)}"
    )


def test_eval_no_match_dedups_before_capping(monkeypatch, capsys):
    # 12 tabs over 10 origins: a repeat inside the listed 8 (position 1) and a
    # repeat of an omitted origin (position 11 repeats position 9). The cap and
    # the "+N more" count are in ORIGINS, so a duplicate tab can neither push a
    # unique origin out of the list nor inflate the tail count (12-8 would be 4).
    origins = [f"https://o{i}.test" for i in range(10)]
    urls = [f"{o}/p/{n}?t=SECRET" for n, o in enumerate(origins)]
    urls.insert(1, f"{origins[0]}/dup?t=SECRET")
    urls.append(f"{origins[8]}/dup?t=SECRET")
    assert len(urls) == 12 and len({browser._tab_hint(u) for u in urls}) == 10
    assert _raw_eval(monkeypatch, _RawCdp(*urls), "nothing.test") == 1
    err = capsys.readouterr().err
    assert "SECRET" not in err and "/p/" not in err
    listed = err.split("Open tabs: ", 1)[1].rstrip("\n")
    assert listed == (
        "https://o0.test ×2, https://o1.test, https://o2.test, https://o3.test, "
        "https://o4.test, https://o5.test, https://o6.test, https://o7.test, "
        "… (+2 more origins)"
    )


def test_eval_matching_still_uses_the_full_url():
    # Only the PRINTED hint shrinks; a path substring still selects the tab.
    br = _Browser(["https://x.test/sites/foo/a", "https://x.test/other"])
    _ctx, page = browser._match_page(br, "/sites/foo")
    assert page is not None and page.url.endswith("/a")


# --- close URL mode (tp#786): exact base-URL match, http(s) only -------------


def _pages(*urls: str) -> list[dict]:
    return [{"id": f"T{i}", "type": "page", "url": u} for i, u in enumerate(urls)]


def test_close_matches_ignores_query_fragment_and_trailing_slash():
    pages = _pages(
        "https://app.example.com/login?next=x",
        "https://app.example.com/login#frag",
        "https://app.example.com/login/",
        "https://app.example.com/login",
    )
    got = browser._close_matches(pages, ["https://app.example.com/login"])
    assert [t["id"] for t in got] == ["T0", "T1", "T2", "T3"]


def test_close_matches_never_matches_a_different_path_or_non_page():
    pages = _pages(
        "https://app.example.com/login/other",
        "https://app.example.com/log",
        "https://other.example.com/login",
    )
    pages.append(
        {"id": "W", "type": "service_worker", "url": "https://app.example.com/login"}
    )
    assert browser._close_matches(pages, ["https://app.example.com/login"]) == []


def test_close_refusal_refuses_non_http_and_hostless_urls():
    for bad in (
        "chrome://settings",
        "about:blank",
        "data:text/html,<p>x</p>",
        "file:///etc/hosts",
        "https:///nohost",
        "http://[::1",  # unparseable
    ):
        assert browser._close_refusal(bad), bad
    assert browser._close_refusal("https://app.example.com/login?x=1") is None
    assert browser._close_refusal("http://127.0.0.1:8080/") is None


def test_target_label_is_origin_only_and_fail_closed():
    label = browser._target_label(
        "https://a.example/reset?tok=SECRET", "Reset", "ABCDEF0123456789"
    )
    assert label == "Reset  →  https://a.example  [id ABCDEF01]"
    assert browser._id8("bad\nid") == "[id ?]"


def test_ensure_page_target_creates_one_tab_under_concurrent_consumers(monkeypatch):
    # tp#338: two consumers connect while the browser has zero tabs. Chrome
    # takes a moment between PUT /json/new and the tab showing in /json/list;
    # the stub models that gap so an unlocked check-and-create sees 0 twice.
    state: dict = {"pages": [], "created": 0}
    start = threading.Barrier(2)

    def _new_tab(port: int, url: str = "about:blank", timeout: float = 5.0) -> bool:
        state["created"] += 1
        time.sleep(0.3)
        state["pages"] = [{"type": "page", "url": url}]
        return True

    def _consumer() -> None:
        start.wait()
        browser._ensure_page_target(9222)

    monkeypatch.setattr(browser, "_cdp_get", lambda *a, **k: list(state["pages"]))
    monkeypatch.setattr(browser, "_cdp_new_tab", _new_tab)
    threads = [threading.Thread(target=_consumer) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert not any(t.is_alive() for t in threads)
    assert state["created"] == 1, f"concurrent creations={state['created']}"
