"""A busy shared browser no longer spends a promotion trial (tp#3206 B2).

Under load the shared Chromium answered CDP too late; `login` exited "Shared
browser is down" and its result record (``unknown/internal`` or the free
check's ``client-proof/indeterminate``) made `trial_refund` spend the trial.
Pinned here, through `cmd_login` with a fake CDP (a scripted `_cdp_liveness`
verdict) and a spy on the broker ``login`` request:

* (a) the first probe is unresponsive → ``precheck/browser_unresponsive``,
  ``submitted`` False, zero broker requests, exit 76;
* (b) the free check records ``client-proof/indeterminate``, the next probe is
  unresponsive → the same precheck record (overwritten);
* (c) a refused connection → ``browser_down``, exit 1;
* (d) the probe fails after the broker request → the breadcrumb's phase stays,
  ``submitted`` None — spent;
* `trial_refund` (unchanged) refunds (a)-(c), spends (d), a broker
  ``recipe``/``submitted False`` failure and the two records of the incident.

Hermetic: no Chrome, no broker; the agent-login state dir is the per-test tmp
dir (conftest).
"""

from __future__ import annotations

# pylint: disable=protected-access,missing-function-docstring,missing-class-docstring
# pylint: disable=import-error,wrong-import-position,too-few-public-methods
# pylint: disable=redefined-outer-name
import contextlib
import importlib.util
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import agent_login_state as als  # noqa: E402
from broker import phases  # noqa: E402


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load("browser_trial_stop_test", REPO / "bin" / "browser_impl.py")

ENTRY = {
    "site": "shop",
    "check_url": "https://www.shop.example/account",
    "logged_in_selector": "#me",
    "cookie_hosts": ["shop.example"],
}
BUSY_LINE = "did not answer CDP within 15s (busy or overloaded, not down)"


class _Pw:
    def stop(self) -> None:
        pass


class _Browser:
    contexts: list = []

    def close(self) -> None:
        pass


@contextlib.contextmanager
def _no_deadline(*_a: Any, **_k: Any) -> Iterator[None]:
    yield None


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    """`cmd_login shop` down to the browser gates: `cdp["v"]` is what every
    CDP probe answers; `sent` the broker requests; `free_check` the free
    check's body (default: the real owned background page)."""
    st: dict[str, Any] = {
        "v": "up",
        "sent": [],
        "result": tmp_path / "result.json",
        "free_check": None,
    }
    monkeypatch.setattr(browser, "_cdp_liveness", lambda _p, budget_s=15.0: st["v"])
    monkeypatch.setattr(browser, "_login_deadline", _no_deadline)
    monkeypatch.setattr(
        browser, "_resolve_site", lambda *_a, **_k: browser._broker_site_obj("shop")
    )
    lone = [{"site": "shop", "cookie_hosts": ["shop.example"]}]
    monkeypatch.setattr(browser, "_broker_sites", lambda: lone)
    monkeypatch.setattr(browser, "_broker_login_entry", lambda _s: (dict(ENTRY), 0))
    monkeypatch.setattr(browser, "_broker_entry_or_rc", lambda _s: (dict(ENTRY), 0))
    monkeypatch.setattr(
        browser, "_interaction_lease", lambda _w: contextlib.nullcontext()
    )

    def connect(port: int) -> tuple[Any, Any]:  # the real gate, a fake attach
        browser._require_up(port)
        return _Pw(), _Browser()

    monkeypatch.setattr(browser, "_connect", connect)

    def free_check(port: int, _site: str) -> int:
        body: Callable[[int], int] | None = st["free_check"]
        if body is not None:
            return int(body(port))
        got = browser._background_page_run(port, ENTRY["check_url"], None, bool)
        return 0 if got else 2

    monkeypatch.setattr(browser, "_broker_logged_in", free_check)

    def request(op: str, **kw: Any) -> dict:
        st["sent"].append((op, kw))
        return st.get("reply") or {"ok": False, "error": "internal"}

    monkeypatch.setattr(browser, "_broker_request", request)
    return st


def _login(st: dict[str, Any]) -> tuple[object, dict]:
    with pytest.raises(SystemExit) as exc:
        browser.cmd_login(9, "shop", result_file=str(st["result"]))
    return exc.value.code, json.loads(st["result"].read_text(encoding="utf-8"))


def test_a_first_probe_unresponsive_is_a_refunded_precheck_stop(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    env["v"] = "unresponsive"
    code, rec = _login(env)
    assert code == browser.UNRESPONSIVE_RC == 76
    assert (rec["phase"], rec["code"], rec["submitted"]) == (
        "precheck",
        "browser_unresponsive",
        False,
    )
    assert rec["rc"] == 76 and rec["request_sent"] is False
    assert not env["sent"]
    assert BUSY_LINE in capsys.readouterr().err
    assert als.trial_refund(rec)


def test_b_free_check_indeterminate_then_unresponsive_is_overwritten(
    env: dict[str, Any],
) -> None:
    def free_check(_port: int) -> int:
        browser._result_fail("client-proof", "indeterminate")
        env["v"] = "unresponsive"  # the page load failed under load
        return 2

    env["free_check"] = free_check
    code, rec = _login(env)
    assert code == 76
    assert (rec["phase"], rec["code"], rec["submitted"]) == (
        "precheck",
        "browser_unresponsive",
        False,
    )
    assert not env["sent"]
    assert als.trial_refund(rec)


def test_c_refused_is_browser_down_exit_1(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    env["v"] = "down"
    code, rec = _login(env)
    assert code == "Shared browser is down. Run: browser.py up"
    assert rec["rc"] == 1
    assert (rec["phase"], rec["code"], rec["submitted"]) == (
        "precheck",
        "browser_down",
        False,
    )
    assert not env["sent"]
    assert BUSY_LINE not in capsys.readouterr().err
    assert als.trial_refund(rec)


def test_d_probe_fails_after_the_request_keeps_the_phase_and_spends(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    env["free_check"] = lambda _p: 2  # logged out: the gated login goes on

    def request(op: str, **kw: Any) -> dict:
        env["sent"].append((op, kw))
        env["v"] = "unresponsive"  # the browser stops answering meanwhile
        return {"ok": True, "bundle": {"cookies": []}}

    monkeypatch.setattr(browser, "_broker_request", request)
    monkeypatch.setattr(browser, "_broker_bundle_refusal", lambda *_a: None)
    monkeypatch.setattr(browser, "_broker_replace_cookies", lambda *_a: 0)
    monkeypatch.setattr(browser, "_broker_write_storage", lambda *_a: 0)
    monkeypatch.setattr(browser, "_broker_bundle_keys", lambda _b: 0)

    def verify(port: int, *_a: Any, **_k: Any) -> int:  # the real owned page
        got = browser._background_page_run(port, ENTRY["check_url"], None, bool)
        return 0 if got else 2

    monkeypatch.setattr(browser, "_broker_check_entry", verify)
    code, rec = _login(env)
    assert code == 76
    assert [op for op, _kw in env["sent"]] == ["login"]
    assert rec["request_sent"] is True
    assert (rec["phase"], rec["code"], rec["submitted"]) == (
        "client-proof",  # the breadcrumb `broker:verify`
        "browser_unresponsive",
        None,
    )
    assert not als.trial_refund(rec)


def test_a_late_deadline_and_the_access_sweep_keep_the_stop_record(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sweep in `cmd_login`'s finally finds the browser again (its own
    gate may stop it) and a firing deadline: neither rewrites the record."""
    env["v"] = "unresponsive"
    swept: list[str] = []

    def sweep(port: int, why: str) -> Any:
        swept.append(why)
        env["v"] = "down"
        with contextlib.suppress(SystemExit):
            browser._require_up(port)
        browser._result_timeout("bg:adopt")
        return browser.AccessSweep("down")

    monkeypatch.setattr(browser, "_access_team_sweep", sweep)
    code, rec = _login(env)
    assert swept == ["login shop"] and code == 76
    assert (rec["phase"], rec["code"], rec["submitted"]) == (
        "precheck",
        "browser_unresponsive",
        False,
    )
    assert not any(k.startswith("_") for k in rec)


def test_owned_tab_websocket_lookup_carries_the_verdict(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The gate passed, then ``/json/version`` gave no websocket: the
    verdict exits (76), the marker entry is dropped, nothing was created."""
    dropped: list[Any] = []

    class _Ledger:
        def pending(self, _m: str) -> None:
            env["v"] = "unresponsive"

        def drop(self, ids: list, markers: list) -> None:
            dropped.append((ids, markers))

    monkeypatch.setattr(browser, "_browser_ws_url", lambda _p: None)
    monkeypatch.setattr(browser, "_marker_target", lambda _p, _m: None)
    with pytest.raises(SystemExit) as exc:
        browser._create_owned_target(9, "m1", _Ledger())
    assert exc.value.code == 76
    assert dropped == [([], ["m1"])]
    del tmp_path


@pytest.mark.parametrize(
    "rec",
    [
        {"phase": "recipe", "code": "login_failed", "submitted": False},
        {"phase": "unknown", "code": "internal"},  # incident run 1
        {"phase": "client-proof", "code": "indeterminate", "submitted": None},  # run 2
    ],
)
def test_trial_refund_still_spends(rec: dict[str, Any]) -> None:
    assert not als.trial_refund(rec)


def test_browser_unresponsive_has_its_text() -> None:
    assert phases.CODE_TEXT["browser_unresponsive"] == (
        "the shared Chromium did not answer (busy) — not checked"
    )
