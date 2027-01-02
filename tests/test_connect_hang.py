"""One wedged tab must not hang `open`/`eval`/`doctor` (tp#693).

Playwright's ``connect_over_cdp`` attaches to every page target and waits until
each answers its initialisation commands; a tab whose renderer answers no CDP
command stalled the attach for Playwright's 180 s launch default. Pinned here:

* the REAL `_connect` (in a subprocess) gives up after
  ``CLAUDE_BROWSER_CONNECT_TIMEOUT_S`` and names the hung tab, origin only;
* `_probe_targets` classifies responsive / silent / event-spamming / stalled
  handshake / stalled close targets under one budget, caps its threads, and
  reports a failed ``/json/list`` as indeterminate;
* `close-hung` closes only the tab that failed three probes, skips one that
  recovered, and closes nothing when the prompt is declined;
* `status -p` marks only the silent tab;
* `eval -t` exits 1 at its deadline even while the attach is stuck;
* `eval --url` never waits for a wedged tab it does not evaluate in;
* `_cdp_browser_close` gives up within its 5 s budget on a silent browser;
* `doctor` reports a wedged tab or a stalled attach as ❌, closes its probe
  tab by id, and still re-reads the desktop afterwards.

No real browser: a fake CDP endpoint (``fake_cdp.FakeCdp``: stdlib HTTP for
``/json/*``, a ``websockets`` server for the browser and page sockets, raw
sockets for the stalled-handshake / stalled-close cases) runs on ephemeral
127.0.0.1 ports, and every coordination file lives under ``tmp_path``.

Run: uv run pytest -q tests/test_connect_hang.py     (from the repo root)
"""

from __future__ import annotations

# Tests reach into browser.py's private helpers on purpose (it is a script, not
# a package, so there is no public API).
# pylint: disable=protected-access,missing-function-docstring,import-error
# pylint: disable=redefined-outer-name,unused-argument,too-many-instance-attributes
# pylint: disable=missing-class-docstring,too-few-public-methods
# One module on purpose: every test here shares the FakeCdp endpoint.
# pylint: disable=too-many-lines
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from fake_cdp import FakeCdp

_BROWSER_PY = Path(__file__).resolve().parent.parent / "bin" / "browser.py"
_BROWSER_IMPL_PY = _BROWSER_PY.with_name("browser_impl.py")


def _load_browser_module():
    """Import bin/browser_impl.py as a module (it has no module-level playwright import)."""
    spec = importlib.util.spec_from_file_location("browser_hang_test", _BROWSER_IMPL_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["browser_hang_test"] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load_browser_module()

HUNG_URL = "https://albertha.cloudflareaccess.com/cdn-cgi/access/login?tok=LEAKTOKEN"
HUNG_TITLE = "Sign in ・ Cloudflare Access"


# --- the fake CDP endpoint: tests/fake_cdp.py ------------------------------


@pytest.fixture
def fake():
    srv = FakeCdp()
    yield srv
    srv.close()


@pytest.fixture
def cache(tmp_path, monkeypatch):
    """Point every coordination file browser.py writes at tmp_path."""
    monkeypatch.delenv("CLAUDE_BROWSER_LEASE_HELD", raising=False)
    monkeypatch.setattr(browser, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(browser, "CLIENTS_DIR", tmp_path / "clients")
    monkeypatch.setattr(browser, "REGISTRY_GATE", tmp_path / "clients" / ".lock")
    monkeypatch.setattr(browser, "INTERACTION_LOCK", tmp_path / "interaction.lock")
    monkeypatch.setattr(browser, "LIFECYCLE_FILE", tmp_path / "lifecycle.json")
    return tmp_path


def _run_cli(fake: FakeCdp, tmp_path: Path, *argv: str, env: dict, deadline: float):
    full_env = {
        **os.environ,
        "CLAUDE_BROWSER_CACHE_DIR": str(tmp_path),
        **env,
    }
    full_env.pop("CLAUDE_BROWSER_LEASE_HELD", None)
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(_BROWSER_PY), "--cdp-port", str(fake.port), *argv],
        capture_output=True,
        text=True,
        env=full_env,
        timeout=deadline,
        check=False,
    )
    return proc, time.monotonic() - t0


def _startup_s(fake: FakeCdp, tmp_path: Path, env: dict) -> float:
    """The CLI's start-up cost right now: same interpreter, same env, an
    invocation (`eval -t 0`) that is rejected before any CDP work. Subtracting
    it leaves the time a bound below is really about (attach, probe, watchdog)
    instead of interpreter start and the `browser.py` import under load."""
    proc, took = _run_cli(fake, tmp_path, "eval", "-t", "0", "1", env=env, deadline=60)
    assert proc.returncode == 2 and "must be > 0" in proc.stderr, proc.stderr
    # Rejected while parsing: no registration a later check could mistake.
    assert not list((tmp_path / "clients").glob("*.json"))
    startup: float = took
    return startup


# --- the real _connect -------------------------------------------------------


def test_real_connect_times_out_and_names_the_hung_tab_origin_only(fake, tmp_path):
    fake.add("AAAA0001", "https://example.com/", "Example", mode="ok")
    fake.add("EEE09E93FFFF", HUNG_URL, HUNG_TITLE, mode="silent")
    env = {"CLAUDE_BROWSER_CONNECT_TIMEOUT_S": "2"}
    # No wall-clock bound: the span is load-dependent. The regression guard is
    # the deadline below: a fall-back to Playwright's 180 s launch default ends
    # in `subprocess.TimeoutExpired`. The message content is asserted in-process.
    proc, _took = _run_cli(  # `open -r`: the one `open` mode that still attaches
        fake, tmp_path, "open", "-r", "https://example.com", env=env, deadline=90
    )
    assert proc.returncode == 1, proc.stderr
    err = proc.stderr
    assert "within 2s" in err
    assert "LEAKTOKEN" not in err and "/cdn-cgi" not in err


def test_connect_timeout_is_passed_to_the_attach_and_the_message_names_the_hung_tab(
    fake, cache, tmp_path, monkeypatch
):
    """In-process, no clock: the attach gets the timeout in ms, and a timed-out
    attach is worded from the probe (origin only, short id, remedy)."""
    fake.add("AAAA0001", "https://example.com/", "Example", mode="ok")
    fake.add("EEE09E93FFFF", HUNG_URL, HUNG_TITLE, mode="silent")
    assert cache == tmp_path
    seen: dict = {"stopped": 0}

    class _StubTimeout(Exception):
        pass

    class _StubChromium:
        @staticmethod
        def connect_over_cdp(endpoint, timeout=None):
            seen["endpoint"] = endpoint
            seen["timeout"] = timeout
            raise _StubTimeout

    class _StubPw:
        chromium = _StubChromium()

        @staticmethod
        def stop():
            seen["stopped"] += 1

    class _StubStarter:
        @staticmethod
        def start():
            return _StubPw()

    stub_api = types.ModuleType("playwright.sync_api")
    stub_api.TimeoutError = _StubTimeout  # type: ignore[attr-defined]
    stub_api.sync_playwright = _StubStarter  # type: ignore[attr-defined]
    stub_pkg = types.ModuleType("playwright")
    stub_pkg.sync_api = stub_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", stub_pkg)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", stub_api)

    exits: list = []
    monkeypatch.setattr(browser, "TAB_BOOTSTRAP_LOCK", tmp_path / "tab-bootstrap.lock")
    monkeypatch.setattr(browser, "CONNECT_TIMEOUT_S", 2.0)
    monkeypatch.setattr(browser, "_contextless_targets", lambda *_a, **_k: [])
    monkeypatch.setattr(
        browser.atexit, "register", lambda fn, *a, **k: exits.append(fn)
    )
    monkeypatch.setattr(
        browser,
        "_probe_targets",
        lambda *_a, **_k: browser.ProbeReport(
            [
                browser.TargetProbe(
                    "AAAA0001", "https://example.com/", "Example", "responsive"
                ),
                browser.TargetProbe(
                    "EEE09E93FFFF", HUNG_URL, HUNG_TITLE, "unresponsive"
                ),
            ]
        ),
    )
    try:
        with pytest.raises(browser.BrowserAttachTimeout) as excinfo:
            browser._connect(fake.port)
    finally:
        for fn in exits:
            fn()
    msg = str(excinfo.value)
    assert seen["timeout"] == 2000
    assert seen["endpoint"] == f"http://127.0.0.1:{fake.port}"
    assert seen["stopped"] == 1
    for needle in (
        "within 2s",
        "https://albertha.cloudflareaccess.com",
        "[id EEE09E93]",
        "close-hung",
    ):
        assert needle in msg, msg
    for leak in ("LEAKTOKEN", "/cdn-cgi", "example.com"):
        assert leak not in msg, msg


def test_eval_watchdog_exits_at_its_deadline_while_the_attach_is_stuck(
    fake, tmp_path, cache
):
    fake.add("EEE09E93FFFF", HUNG_URL, HUNG_TITLE, mode="silent")
    env = {"CLAUDE_BROWSER_CONNECT_TIMEOUT_S": "60"}
    # No wall-clock bound (it measured 10.9 s under load): the 55 s subprocess
    # deadline is the regression guard, under the 60 s attach timeout. A 15 s
    # watchdog leaves the start-up (registration) room to finish first.
    proc, _took = _run_cli(
        fake, tmp_path, "eval", "-t", "15", "1+1", env=env, deadline=55
    )
    assert proc.returncode == 1
    assert "no result after 15s" in proc.stderr
    # os._exit skips atexit, but the registration's flock died with the process:
    # the listing reaps the file instead of reporting a live client.
    assert list((cache / "clients").glob("*.json")), "eval never registered"
    assert browser._registry_live_clients() == []
    assert not list((cache / "clients").glob("*.json"))


def test_eval_rejects_a_non_positive_timeout(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(_BROWSER_PY), "eval", "-t", "0", "1"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 2
    assert "must be > 0" in proc.stderr


def test_connect_timeout_env_parsing():
    parse = browser._connect_timeout_s
    assert parse(None) == 30.0
    assert parse("7.5") == 7.5
    for bad in ("0", "-3", "abc", "nan", ""):
        assert parse(bad) == 30.0, bad


# --- _probe_targets ----------------------------------------------------------


def test_probe_classifies_each_target_within_one_budget(fake):
    fake.add("OK000001", "https://ok.example/", "ok", mode="ok")
    fake.add("SILENT01", "https://silent.example/", "silent", mode="silent")
    fake.add("SPAM0001", "https://spam.example/", "spam", mode="spam")
    fake.add("HSHAKE01", "https://handshake.example/", "hs", mode="raw-handshake")
    fake.add("CLOSE001", "https://close.example/", "close", mode="raw-close")
    budget = 1.5
    t0 = time.monotonic()
    report = browser._probe_targets(fake.port, budget_s=budget)
    took = time.monotonic() - t0
    got = {t.target_id: t.outcome for t in report.targets}
    assert report.indeterminate is None
    assert got == {
        "OK000001": "responsive",
        "SILENT01": "unresponsive",
        "SPAM0001": "unresponsive",  # events never extend the deadline
        "HSHAKE01": "indeterminate",  # the socket never opened: cannot tell
        "CLOSE001": "responsive",  # replied; an unanswered close is not a hang
    }
    assert took < budget + 1.5, took


def test_probe_caps_threads_at_32_and_marks_the_rest_indeterminate(fake):
    for n in range(33):
        fake.add(f"T{n:07d}", f"https://t{n}.example/", str(n), mode="ok")
    report = browser._probe_targets(fake.port, budget_s=3.0)
    outcomes = [t.outcome for t in report.targets]
    assert outcomes.count("responsive") == 32
    assert outcomes.count("indeterminate") == 1
    assert "not probed" in report.with_outcome("indeterminate")[0].detail


def test_probe_is_indeterminate_when_the_target_list_fails(fake):
    fake.add("OK000001", "https://ok.example/", "ok")
    fake.list_fail = True
    report = browser._probe_targets(fake.port, budget_s=1.0)
    assert report.indeterminate
    assert report.targets == []


def test_probe_sends_only_runtime_evaluate_one(fake, monkeypatch):
    sent: list[tuple[str, dict | None]] = []
    real = browser._cdp_ws_call

    def spy(ws_url, method, params=None, budget_s=5.0):
        sent.append((method, params))
        return real(ws_url, method, params, budget_s)

    monkeypatch.setattr(browser, "_cdp_ws_call", spy)
    fake.add("OK000001", "https://ok.example/", "ok")
    fake.add("SILENT01", "https://silent.example/", "silent", mode="silent")
    browser._probe_targets(fake.port, budget_s=1.0)
    assert sent and all(m == ("Runtime.evaluate", {"expression": "1"}) for m in sent)


# --- close-hung --------------------------------------------------------------


def test_close_hung_yes_closes_only_the_silent_tab(fake, cache, monkeypatch, capsys):
    monkeypatch.setattr(browser, "PROBE_BUDGET_S", 1.0)
    fake.add("OK000001", "https://ok.example/", "ok")
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    rc = browser.cmd_close_hung(fake.port, assume_yes=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert fake.closed == ["SILENT01"]
    assert "closed:" in out and "LEAKTOKEN" not in out


def _scripted_probes(monkeypatch, reports):
    """Patch `_probe_targets` to return `reports` in order; return the `only_ids` log."""
    calls: list[object] = []
    queue = list(reports)

    def fake_probe(_port, budget_s=None, only_ids=None):
        del budget_s
        calls.append(None if only_ids is None else list(only_ids))
        if not queue:
            raise AssertionError("_probe_targets called more often than scripted")
        return queue.pop(0)

    monkeypatch.setattr(browser, "_probe_targets", fake_probe)
    return calls


def test_close_hung_skips_a_tab_that_recovers_before_the_final_probe_scripted(
    fake, cache, monkeypatch, capsys
):
    url = "https://flaky.example/"
    fake.add("RECOVER1", url, "flaky")

    def report(outcome):
        return browser.ProbeReport(
            [browser.TargetProbe("RECOVER1", url, "flaky", outcome)]
        )

    calls = _scripted_probes(
        monkeypatch,
        [report("unresponsive"), report("unresponsive"), report("responsive")],
    )
    rc = browser.cmd_close_hung(fake.port, assume_yes=True)
    assert rc == 0
    assert not fake.closed
    assert "skipped (recovered)" in capsys.readouterr().out
    assert calls == [None, ["RECOVER1"], ["RECOVER1"]]


class _TtyStdin:
    @staticmethod
    def isatty() -> bool:
        return True


def test_close_hung_declined_confirmation_closes_nothing(
    fake, cache, monkeypatch, capsys
):
    monkeypatch.setattr(browser, "PROBE_BUDGET_S", 1.0)
    monkeypatch.setattr(sys, "stdin", _TtyStdin())
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    rc = browser.cmd_close_hung(fake.port, assume_yes=False)
    assert rc == 1
    assert not fake.closed
    assert "Nothing closed" in capsys.readouterr().out


def test_close_hung_without_tty_and_without_yes_closes_nothing(
    fake, cache, monkeypatch
):
    monkeypatch.setattr(browser, "PROBE_BUDGET_S", 1.0)
    monkeypatch.setattr(sys, "stdin", type("S", (), {"isatty": lambda self: False})())
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    assert browser.cmd_close_hung(fake.port) == 1
    assert not fake.closed


# --- status -p ---------------------------------------------------------------


def test_status_probe_marks_only_the_silent_tab(fake, cache, monkeypatch, capsys):
    monkeypatch.setattr(browser, "PROBE_BUDGET_S", 1.0)
    monkeypatch.setattr(browser, "_lifecycle_problems", lambda _port: [])
    fake.add("OK000001", "https://ok.example/", "Fine")
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    rc = browser.cmd_status(fake.port, probe=True)
    out = capsys.readouterr().out
    assert rc == 0
    lines = {ln for ln in out.splitlines() if "→" in ln}
    fine = next(ln for ln in lines if "ok.example" in ln)
    hung = next(ln for ln in lines if "cloudflareaccess" in ln)
    assert "unresponsive" not in fine and "indeterminate" not in fine
    assert hung.endswith("⚠ unresponsive")
    assert "LEAKTOKEN" not in out


def test_status_probe_exits_1_when_the_list_is_unreadable(
    fake, cache, monkeypatch, capsys
):
    monkeypatch.setattr(browser, "_lifecycle_problems", lambda _port: [])
    fake.add("OK000001", "https://ok.example/", "Fine")
    fake.list_fail = True
    assert browser.cmd_status(fake.port, probe=True) == 1
    assert "probe indeterminate" in capsys.readouterr().out


# --- _cdp_browser_close ------------------------------------------------------


def test_browser_close_gives_up_within_its_budget_on_a_silent_browser(fake):
    fake.browser_mode = "silent"
    t0 = time.monotonic()
    assert browser._cdp_browser_close(fake.port) is False
    assert time.monotonic() - t0 < 5 + 1.5
    assert any(m.get("method") == "Browser.close" for m in fake.browser_log)


def test_browser_close_counts_a_reply_as_sent(fake):
    assert browser._cdp_browser_close(fake.port, budget_s=2.0) is True


# --- doctor ------------------------------------------------------------------


class _Windows:
    """`_window_snapshot` stand-in (no Quartz, no osascript); counts calls."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return {"frontmost": "iTerm2", "owners": ["iTerm2"]}


def _doctor_world(monkeypatch, cache) -> _Windows:
    monkeypatch.setattr(browser, "_lifecycle_problems", lambda _port: [])
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda _port, **_kw: [])
    windows = _Windows()
    monkeypatch.setattr(browser, "_window_snapshot", windows)
    monkeypatch.setattr(browser, "PROBE_BUDGET_S", 1.0)
    return windows


def test_doctor_names_a_wedged_tab_and_skips_the_playwright_probe(
    fake, cache, monkeypatch, capsys
):
    windows = _doctor_world(monkeypatch, cache)

    def no_connect(*_a, **_k):
        raise AssertionError("the Playwright probe must be skipped")

    monkeypatch.setattr(browser, "_connect", no_connect)
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    rc = browser.cmd_doctor(fake.port)
    out = capsys.readouterr().out
    assert rc == 1
    assert "❌ tab responsiveness" in out and "close-hung" in out
    assert windows.calls == 2  # windows-after still ran
    assert "LEAKTOKEN" not in out


class _FakeSession:
    def __init__(self, fake: FakeCdp) -> None:
        self.fake = fake

    def send(self, method, params=None):
        assert method == "Target.createTarget"
        self.fake.add("PROBE0001", browser.DOCTOR_PROBE_URL, "doctor-probe")
        return {"targetId": "PROBE0001"}


class _FakeBrowser:
    def __init__(self, fake: FakeCdp) -> None:
        self.fake = fake

    def new_browser_cdp_session(self):
        return _FakeSession(self.fake)

    def close(self) -> None:
        return


class _FakePw:
    def stop(self) -> None:
        return


def test_doctor_stalled_reattach_is_a_fail_line_and_the_probe_tab_is_closed_by_id(
    fake, cache, monkeypatch, capsys
):
    windows = _doctor_world(monkeypatch, cache)
    calls = []

    def connect(port, purpose=""):
        calls.append(port)
        if len(calls) == 1:
            return _FakePw(), _FakeBrowser(fake)
        raise browser.BrowserAttachTimeout("attach timed out\n   - some tab")

    monkeypatch.setattr(browser, "_connect", connect)
    fake.add("OK000001", "https://ok.example/", "Fine")
    rc = browser.cmd_doctor(fake.port)
    out = capsys.readouterr().out
    assert rc == 1
    assert len(calls) == 2
    assert "❌ attach: attach timed out" in out
    assert fake.closed == ["PROBE0001"]  # closed by id, over raw CDP
    assert windows.calls == 2


# --- doctor: context-less targets (tp#3035) ------------------------------------
# A target without a browserContextId makes a raw Playwright attach assert;
# doctor names every one (origin only) as ⚠ and never changes its exit code.


def _no_probe(monkeypatch) -> list[int]:
    calls: list[int] = []
    monkeypatch.setattr(browser, "_doctor_probe", lambda _log, port: calls.append(port))
    return calls


def test_doctor_names_every_contextless_target_origin_only(
    fake, cache, monkeypatch, capsys
):
    _doctor_world(monkeypatch, cache)
    _no_probe(monkeypatch)
    fake.add("PAGE0001", "https://ok.example/", "Fine")
    fake.add("BROWSER1", "", "", type="browser", context=None)
    rc_clean = browser.cmd_doctor(fake.port)
    capsys.readouterr()
    for n in range(4):
        fake.add(
            f"ZOMBIE0{n}",
            f"https://sw{n}.example/secret/path/sw.js?tok=LEAKTOKEN{n}",
            "",
            type="service_worker",
            context=None,
        )
    rc = browser.cmd_doctor(fake.port)
    out = capsys.readouterr().out
    assert rc == rc_clean
    assert "⚠ context-less targets: 4 without a browser context" in out
    for n in range(4):
        assert f"sw{n}.example" in out and f"[id ZOMBIE0{n}]" in out
    assert "service_worker" in out
    assert "PAGE0001" not in out.split("context-less targets")[1].split("\n✅")[0]
    assert "[id BROWSER1]" not in out
    assert "LEAKTOKEN" not in out and "secret/path" not in out and "tok=" not in out
    assert "filtering relay" in out and "browser.py down && " in out


def test_doctor_contextless_clean_inventory_is_ok(fake, cache, monkeypatch, capsys):
    _doctor_world(monkeypatch, cache)
    _no_probe(monkeypatch)
    fake.add("PAGE0001", "https://ok.example/", "Fine")
    browser.cmd_doctor(fake.port)
    assert "✅ context-less targets: 0" in capsys.readouterr().out


def test_doctor_contextless_inventory_unavailable(fake, cache, monkeypatch, capsys):
    _doctor_world(monkeypatch, cache)
    _no_probe(monkeypatch)
    fake.add("PAGE0001", "https://ok.example/", "Fine")
    fake.get_targets_fail = True
    browser.cmd_doctor(fake.port)
    assert "⚠ context-less targets: inventory unavailable" in capsys.readouterr().out


def test_doctor_wedged_tab_still_prints_the_contextless_inventory(
    fake, cache, monkeypatch, capsys
):
    _doctor_world(monkeypatch, cache)
    probes = _no_probe(monkeypatch)
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    fake.add(
        "ZOMBIE01", "https://sw.example/sw.js", "", type="service_worker", context=None
    )
    rc = browser.cmd_doctor(fake.port)
    out = capsys.readouterr().out
    assert rc == 1 and not probes
    assert "❌ tab responsiveness" in out
    assert "⚠ context-less targets: 1 without a browser context" in out
    assert out.index("context-less targets") < out.index("tab responsiveness")
    assert "LEAKTOKEN" not in out


# --- open -N / eval -T / close (tp#786) ----------------------------------------
# A caller owns its tab by CDP target id: `open -N` creates it over raw CDP and
# prints the id, `eval -T` evaluates in exactly that target, `close -i` closes
# exactly that id — under the lease, re-checked right before the close, never
# the last page, inside one deadline.


def _hold_lease(cache: Path) -> int:
    import fcntl  # pylint: disable=import-outside-toplevel

    fd = os.open(str(cache / "interaction.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _lease_is_held(cache: Path) -> bool:
    import fcntl  # pylint: disable=import-outside-toplevel

    fd = os.open(str(cache / "interaction.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True
    finally:
        os.close(fd)
    return False


def test_close_id_leaves_same_url_foreign_tab_open(fake, cache, capsys):
    url = "https://app.smartsheet.com/sheets/X?tok=LEAKTOKEN"
    fake.add("FOREIGN1", url, "Sheet")
    fake.add("OURS0001", url, "Sheet")
    rc = browser.cmd_close(fake.port, None, ["OURS0001"])
    out = capsys.readouterr().out
    assert rc == 0
    assert fake.closed == ["OURS0001"]
    assert "FOREIGN1" in fake.targets
    assert "✓ closed:" in out and "[id OURS0001]" in out
    assert "LEAKTOKEN" not in out and "/sheets/" not in out


def test_close_id_missing_is_gone_and_rc0(fake, cache, capsys):
    fake.add("OTHER001", "https://ok.example/", "ok")
    assert browser.cmd_close(fake.port, None, ["NOPE0001"]) == 0
    assert "- gone: [id NOPE0001]" in capsys.readouterr().out
    assert not fake.closed


def test_close_url_mode_skips_tab_that_navigated_between_list_and_close(
    fake, cache, capsys
):
    fake.add("LITTER01", "https://app.example.com/login?next=x", "Login")
    fake.add("OTHER001", "https://ok.example/", "ok")

    def navigate_after_first_listing(f: FakeCdp) -> None:
        if f.list_reads >= 2:
            f.targets["LITTER01"].url = "https://app.example.com/home"

    fake.list_hook = navigate_after_first_listing
    rc = browser.cmd_close(fake.port, ["https://app.example.com/login"], None)
    assert rc == 0
    assert not fake.closed
    assert "skipped (changed)" in capsys.readouterr().out


def test_close_url_mode_matches_exact_base_url_only(fake, cache, capsys):
    fake.add("LITTER01", "https://app.example.com/login/?next=a#f", "Login")
    fake.add("LITTER02", "https://app.example.com/login?next=b", "Login")
    fake.add("KEEP0001", "https://app.example.com/login/other", "Other")
    rc = browser.cmd_close(fake.port, ["https://app.example.com/login"], None)
    assert rc == 0
    assert sorted(fake.closed) == ["LITTER01", "LITTER02"]
    assert "KEEP0001" in fake.targets
    assert "next=" not in capsys.readouterr().out


def test_close_url_mode_dry_run_closes_nothing(fake, cache, capsys):
    fake.add("LITTER01", "https://app.example.com/login?next=a", "Login")
    fake.add("OTHER001", "https://ok.example/", "ok")
    rc = browser.cmd_close(
        fake.port, ["https://app.example.com/login"], None, dry_run=True
    )
    out = capsys.readouterr().out
    assert rc == 0 and not fake.closed
    assert "would close:" in out and "[id LITTER01]" in out


def test_close_url_mode_refuses_non_http_url(fake, cache, capsys):
    fake.add("BLANK001", "about:blank")
    assert browser.cmd_close(fake.port, ["chrome://settings"], None) == 1
    assert not fake.closed
    assert "refusing" in capsys.readouterr().err


def test_close_creates_keepalive_when_list_changes_to_last_tab(fake, cache):
    fake.add("OURS0001", "https://ok.example/a", "ours")
    fake.add("OTHER001", "https://ok.example/b", "other")

    def drop_other_after_first_listing(f: FakeCdp) -> None:
        if f.list_reads >= 2:
            f.targets.pop("OTHER001", None)

    fake.list_hook = drop_other_after_first_listing
    rc = browser.cmd_close(fake.port, None, ["OURS0001"])
    assert rc == 0
    methods = [m.get("method") for m in fake.browser_log]
    assert "Target.createTarget" in methods
    assert methods.index("Target.createTarget") < methods.index("Target.closeTarget")
    assert fake.closed == ["OURS0001"]
    assert [t.url for t in fake.targets.values()] == ["about:blank"]


def test_close_keepalive_failure_keeps_tab_rc1(fake, cache, capsys):
    fake.add("OURS0001", "https://ok.example/a", "ours")
    fake.create_fail = True
    rc = browser.cmd_close(fake.port, None, ["OURS0001"])
    assert rc == 1
    assert not fake.closed and "OURS0001" in fake.targets
    assert "keep-alive" in capsys.readouterr().err


def test_close_lease_timeout_closes_nothing(fake, cache):
    fake.add("OURS0001", "https://ok.example/a", "ours")
    fake.add("OTHER001", "https://ok.example/b", "other")
    fd = _hold_lease(cache)
    try:
        t0 = time.monotonic()
        with pytest.raises(SystemExit) as exc:
            browser.cmd_close(fake.port, None, ["OURS0001"], wait_s=0.5)
        assert time.monotonic() - t0 < 3
    finally:
        os.close(fd)
    assert "holds the lease" in str(exc.value.code)
    assert not fake.closed
    assert browser._registry_live_clients() == []  # released in the finally


def test_close_deadline_bounds_silent_browser(fake, cache, capsys):
    fake.browser_mode = "silent"
    fake.add("OURS0001", "https://ok.example/a", "ours")
    fake.add("OTHER001", "https://ok.example/b", "other")
    t0 = time.monotonic()
    rc = browser.cmd_close(fake.port, None, ["OURS0001"], deadline_s=1.0)
    took = time.monotonic() - t0
    assert rc == 1
    assert took < 2.5, took
    assert "❌ failed" in capsys.readouterr().err


def test_close_works_while_another_tab_is_silent(fake, cache):
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    fake.add("OURS0001", "https://ok.example/a", "ours")
    t0 = time.monotonic()
    assert browser.cmd_close(fake.port, None, ["OURS0001"]) == 0
    assert time.monotonic() - t0 < 3
    assert fake.closed == ["OURS0001"]


def test_close_unreadable_list_closes_nothing(fake, cache, capsys):
    fake.add("OURS0001", "https://ok.example/a", "ours")
    fake.add("OTHER001", "https://ok.example/b", "other")
    fake.list_fail = True
    assert browser.cmd_close(fake.port, None, ["OURS0001"]) == 1
    assert not fake.closed
    assert "closed nothing" in capsys.readouterr().err


def test_close_unreadable_relist_closes_nothing(fake, cache, capsys):
    fake.add("OURS0001", "https://ok.example/a", "ours")
    fake.add("OTHER001", "https://ok.example/b", "other")

    def fail_after_first_listing(f: FakeCdp) -> None:
        f.list_fail = f.list_reads >= 2

    fake.list_hook = fail_after_first_listing
    assert browser.cmd_close(fake.port, None, ["OURS0001"]) == 1
    assert not fake.closed
    assert "tab list unreadable" in capsys.readouterr().err


def test_close_registers_and_releases(fake, cache):
    fake.add("OURS0001", "https://ok.example/a", "ours")
    fake.add("OTHER001", "https://ok.example/b", "other")
    seen: list[tuple[int, bool]] = []

    def snapshot(f: FakeCdp) -> None:
        seen.append((len(browser._registry_live_clients()), _lease_is_held(cache)))

    fake.list_hook = snapshot
    assert browser.cmd_close(fake.port, None, ["OURS0001"]) == 0
    assert seen and all(s == (1, True) for s in seen), seen
    assert browser._registry_live_clients() == []
    assert not _lease_is_held(cache)


def _open_ours(fake: FakeCdp, url: str = "https://app.example.com/sheets/X") -> str:
    """`open -N` in-process: the tab state records THIS caller as the opener."""
    before = set(fake.targets)
    assert browser.cmd_open(fake.port, url, new=True) == 0
    (tid,) = set(fake.targets) - before
    return tid


def test_close_id_owned_skips_a_held_lease(fake, cache, capsys):
    """tp#1765: a login holds the lease; the caller's own tab still closes."""
    fake.add("OTHER001", "https://ok.example/b", "other")
    tid = _open_ours(fake)
    fd = _hold_lease(cache)
    try:
        t0 = time.monotonic()
        rc = browser.cmd_close(fake.port, None, [tid], wait_s=0.5)
        assert time.monotonic() - t0 < 3
    finally:
        os.close(fd)
    assert rc == 0
    assert fake.closed == [tid]
    assert "✓ closed:" in capsys.readouterr().out
    assert browser._registry_live_clients() == []


def test_close_id_owned_keeps_keepalive_and_gone_recheck(fake, cache, capsys):
    fake.add("OTHER001", "https://ok.example/b", "other")
    tid = _open_ours(fake)
    fake.targets.pop("OTHER001")  # ours is now the last page
    creates = len(fake.created)
    fd = _hold_lease(cache)
    try:
        assert browser.cmd_close(fake.port, None, [tid], wait_s=0.5) == 0
        assert len(fake.created) == creates + 1  # the blank keep-alive
        assert fake.closed == [tid]
        fake.targets.pop(tid, None)
        assert browser.cmd_close(fake.port, None, [tid], wait_s=0.5) == 0
        assert "- gone:" in capsys.readouterr().out
    finally:
        os.close(fd)


@pytest.mark.parametrize(
    "spoil",
    ["session", "pid", "unrecorded", "recycled_pid", "url_mode", "mixed"],
)
def test_close_not_owned_still_waits_for_the_lease(fake, cache, monkeypatch, spoil):
    """Foreign / unprovable ownership, or URL mode: the lease is taken."""
    fake.add("OTHER001", "https://ok.example/b", "other")
    fake.add("FOREIGN1", "https://ok.example/f", "foreign")
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "session-a")
    tid = _open_ours(fake)
    ids: list[str] | None = [tid]
    urls: list[str] | None = None
    if spoil == "session":
        monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "session-b")
    elif spoil == "pid":
        monkeypatch.setenv("CLAUDE_PID", "999999")
    elif spoil == "unrecorded":
        ids = ["FOREIGN1"]
    elif spoil == "recycled_pid":  # the opener pid started after the tab
        monkeypatch.setattr(
            browser, "_proc_lstart", lambda _pid: "Fri Dec 31 23:59:59 2100"
        )
    elif spoil == "url_mode":
        ids, urls = None, ["https://app.example.com/sheets/X"]
    else:
        ids = [tid, "FOREIGN1"]
    fd = _hold_lease(cache)
    try:
        with pytest.raises(SystemExit) as exc:
            browser.cmd_close(fake.port, urls, ids, wait_s=0.5)
    finally:
        os.close(fd)
    assert "holds the lease" in str(exc.value.code)
    assert not fake.closed


def test_close_id_in_the_callers_live_ledger_skips_the_lease(fake, cache):
    """A tab in the parent process's live owned-tab ledger is the caller's."""
    fake.add("OTHER001", "https://ok.example/b", "other")
    fake.add("LEDGER01", "https://ok.example/l", "ledgered")
    owned = cache / "owned"
    owned.mkdir()
    ppid = os.getppid()
    rec = {
        "pid": ppid,
        "pid_start_time": browser._proc_lstart(ppid),
        "entries": [{"marker": "m", "tid": "LEDGER01", "parent": None}],
    }
    (owned / f"{ppid}-abcd1234.json").write_text(json.dumps(rec))
    fd = _hold_lease(cache)
    try:
        assert browser.cmd_close(fake.port, None, ["LEDGER01"], wait_s=0.5) == 0
        # Somebody else's ledger (another pid) proves nothing.
        fake.add("LEDGER02", "https://ok.example/m", "theirs")
        rec2 = {**rec, "pid": 1, "entries": [{"marker": "n", "tid": "LEDGER02"}]}
        (owned / "1-abcd1234.json").write_text(json.dumps(rec2))
        with pytest.raises(SystemExit):
            browser.cmd_close(fake.port, None, ["LEDGER02"], wait_s=0.5)
    finally:
        os.close(fd)
    assert fake.closed == ["LEDGER01"]


def test_cli_open_new_then_close_id_while_lease_is_held(fake, tmp_path):
    """tp#1765 end to end: two CLI children of one caller, a held lease."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    proc, _took = _run_cli(
        fake, tmp_path, "open", "-N", "https://example.org/", env={}, deadline=60
    )
    assert proc.returncode == 0, proc.stderr
    ids = [ln[7:] for ln in proc.stdout.splitlines() if ln.startswith("target=")]
    fd = _hold_lease(tmp_path)
    try:
        proc, _took = _run_cli(
            fake, tmp_path, "close", "-w", "1", "-i", ids[0], env={}, deadline=60
        )
        assert proc.returncode == 0, proc.stderr
        assert fake.closed == ids
        proc, _took = _run_cli(
            fake, tmp_path, "close", "-w", "1", "-i", "EXIST001", env={}, deadline=60
        )
        assert proc.returncode == 1 and "holds the lease" in proc.stderr
    finally:
        os.close(fd)
    assert "EXIST001" in fake.targets


def test_close_browser_down_is_rc0(cache, capsys):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    assert browser.cmd_close(dead, None, ["OURS0001"]) == 0
    assert "down" in capsys.readouterr().out


def test_open_new_twice_gives_distinct_targets(fake, cache, capsys):
    fake.add("EXIST001", "https://ok.example/", "ok")
    url = "https://app.example.com/sheets/X"
    rcs: list[int] = []
    threads = [
        threading.Thread(
            target=lambda: rcs.append(browser.cmd_open(fake.port, url, new=True))
        )
        for _ in range(2)
    ]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=20)
    out = capsys.readouterr().out
    ids = [ln.split("=", 1)[1] for ln in out.splitlines() if ln.startswith("target=")]
    assert rcs == [0, 0]
    assert len(ids) == 2 and len(set(ids)) == 2
    assert set(ids) == set(fake.created)
    creates = [m for m in fake.browser_log if m.get("method") == "Target.createTarget"]
    # Created on an owned marker, then navigated to the URL (tp#1792).
    assert all(browser._is_owned_marker(m["params"]["url"]) for m in creates)
    assert all(m["params"]["background"] is True for m in creates)
    assert all(fake.targets[t].url == url for t in ids)
    assert "EXIST001" in fake.targets  # never reused, never navigated


def test_open_new_create_failure_rc1(fake, cache, capsys):
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.create_fail = True
    assert browser.cmd_open(fake.port, "https://x.example/", new=True) == 1
    assert "target=" not in capsys.readouterr().out


def test_open_new_lost_create_reply_closes_the_late_tab(
    fake, cache, monkeypatch, capsys
):
    """tp#1792: the create reply is lost but the tab exists — found by its
    marker and closed, never left behind as an unowned content tab."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.create_lose_reply = True
    monkeypatch.setattr(browser, "OWNED_CREATE_BUDGET_S", 0.5)
    assert browser.cmd_open(fake.port, "https://x.example/", new=True) == 1
    assert "target=" not in capsys.readouterr().out
    (tid,) = fake.created
    assert tid in fake.closed and tid not in fake.targets
    assert set(fake.targets) == {"EXIST001"}
    marker = browser._marker_of_url(fake.create_params[0]["url"])
    assert marker is not None
    assert browser._marker_owner(marker)[0] == os.getpid()


def test_open_new_late_tab_after_the_poll_is_an_orphan_marker(fake, cache, monkeypatch):
    """tp#1792: a tab that appears only after the poll is still on a v2
    marker naming this process — the orphan-marker rule's case."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.create_stall = True
    monkeypatch.setattr(browser, "OWNED_CREATE_BUDGET_S", 0.2)
    monkeypatch.setattr(browser, "OWNED_CREATE_POLL_S", 0.2)
    assert browser.cmd_open(fake.port, "https://x.example/", new=True) == 1
    url = fake.create_params[0]["url"]
    fake.add("LATE0001", url)  # the browser creates it after all, too late
    marker = browser._marker_of_url(url)
    assert marker is not None
    snap = [fake.info(t) for t in fake.targets.values()]
    found = browser._orphan_markers(
        snap, (set(), set()), {}, time.time(), lambda _m: "dead"
    )
    assert [(i["targetId"], kind) for i, kind in found] == [("LATE0001", "v2")]


def test_open_new_navigate_failure_closes_the_tab(fake, cache, capsys):
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.navigate_fail = True
    assert browser.cmd_open(fake.port, "https://x.example/", new=True) == 1
    assert "target=" not in capsys.readouterr().out
    (tid,) = fake.created
    assert tid in fake.closed and set(fake.targets) == {"EXIST001"}


@pytest.mark.parametrize("refused", [False, True], ids=["wake", "wake-refused"])
def test_eval_target_hits_named_target(fake, cache, capsys, refused):
    """Regression: the expression ran in another tab, or not at all because the
    browser refused the command that wakes a frozen tab."""
    fake.add("TAB00001", "https://a.example/", "a").eval_value = "from-A"
    fake.add("TAB00002", "https://b.example/", "b").eval_value = {"k": "from-B"}
    fake.targets["TAB00002"].focus_refused = refused
    rc = browser.cmd_eval(
        fake.port, "location.host", None, timeout_s=5, target="TAB00002"
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert json.loads(out) == {"k": "from-B"}
    sent = fake.targets["TAB00002"].received
    assert [m["method"] for m in sent] == [
        "Emulation.setFocusEmulationEnabled",
        "Runtime.evaluate",
    ]
    assert sent[1]["params"] == {
        "expression": "(() => (location.host))()",
        "awaitPromise": True,
        "returnByValue": True,
    }
    assert not fake.targets["TAB00001"].received
    rc = browser.cmd_eval(fake.port, "1", None, timeout_s=5, target="UNKNOWN1")
    assert rc == 1
    assert "no tab with target id [id UNKNOWN1]" in capsys.readouterr().err


def test_eval_target_undefined_prints_null_and_exception_is_rc1(fake, cache, capsys):
    tab = fake.add("TAB00001", "https://a.example/", "a")
    tab.eval_value = None
    assert (
        browser.cmd_eval(fake.port, "void 0", None, timeout_s=5, target="TAB00001") == 0
    )
    assert capsys.readouterr().out.strip() == "null"
    tab.eval_exception = "ReferenceError: nope is not defined\n    at <anonymous>:1:1"
    assert (
        browser.cmd_eval(fake.port, "nope", None, timeout_s=5, target="TAB00001") == 1
    )
    err = capsys.readouterr().err
    assert "ReferenceError: nope is not defined" in err and "<anonymous>" not in err


def test_eval_url_ignores_a_wedged_other_tab(fake, cache, monkeypatch, capsys):
    """Regression: `eval --url` attached Playwright to every tab, so one wedged
    foreign tab stalled it until the attach timeout."""
    monkeypatch.setattr(browser, "_connect", lambda _p: pytest.fail("attached"))
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    fake.add("TAB00001", "https://a.example/x", "a").eval_value = {"k": "v"}
    assert browser.cmd_eval(fake.port, "1", "a.example", timeout_s=30) == 0
    assert json.loads(capsys.readouterr().out) == {"k": "v"}
    assert not fake.targets["SILENT01"].received
    assert not list((cache / "clients").glob("*.json"))  # registration released


def test_eval_target_times_out_on_silent_tab(fake, cache, monkeypatch, capsys):
    # The raw budget expires first; the watchdog (here: never) is the backstop.
    monkeypatch.setattr(browser, "_eval_watchdog_fire", lambda _t: None)
    fake.add("SILENT01", HUNG_URL, HUNG_TITLE, mode="silent")
    t0 = time.monotonic()
    assert browser.cmd_eval(fake.port, "1", None, timeout_s=1, target="SILENT01") == 1
    assert time.monotonic() - t0 < 2.5
    assert "no result after 1s" in capsys.readouterr().err


def test_cli_open_new_then_close_id(fake, tmp_path):
    fake.add("EXIST001", "https://ok.example/", "ok")
    proc, _took = _run_cli(
        fake, tmp_path, "open", "-N", "https://example.org/", env={}, deadline=60
    )
    assert proc.returncode == 0, proc.stderr
    ids = [ln[7:] for ln in proc.stdout.splitlines() if ln.startswith("target=")]
    assert len(ids) == 1 and ids[0] in fake.targets
    proc, _took = _run_cli(fake, tmp_path, "close", "-i", ids[0], env={}, deadline=60)
    assert proc.returncode == 0, proc.stderr
    assert "✓ closed:" in proc.stdout
    assert fake.closed == ids
    assert "EXIST001" in fake.targets


def test_cli_close_rejects_ids_and_urls_together(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(_BROWSER_PY), "close", "https://a.example/", "-i", "T1"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 2
    assert "not both" in proc.stderr


# --- open verifies the navigation (tp#1900) ----------------------------------

FRAG_URL = "https://hub.example.test/pair#code-123"


def _navigate_params(fake: FakeCdp, tid: str) -> list[str]:
    return [
        m["params"]["url"]
        for m in fake.targets[tid].received
        if m.get("method") == "Page.navigate"
    ]


@pytest.mark.parametrize(
    "url", [FRAG_URL, "https://hub.example.test/pair"], ids=["fragment", "plain"]
)
def test_open_passes_the_url_through_untouched(fake, cache, capsys, url):
    """(a)/(b) the fragment reaches Page.navigate byte for byte; the marker is
    only ever the createTarget URL."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    assert browser.cmd_open(fake.port, url, new=True) == 0
    (tid,) = fake.created
    assert f"target={tid}" in capsys.readouterr().out
    assert _navigate_params(fake, tid) == [url]
    (create,) = fake.create_params
    assert browser._is_owned_marker(create["url"])
    marker = browser._marker_of_url(create["url"])
    assert marker is not None
    assert marker not in _navigate_params(fake, tid)[0]
    assert fake.targets[tid].url == url


def test_open_that_never_leaves_its_marker_fails_and_closes_the_tab(
    fake, cache, monkeypatch, capsys
):
    """(c) a navigate acknowledged without a loader that never commits."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.navigate_noop = True
    monkeypatch.setattr(browser, "OPEN_LOAD_BUDGET_S", 0.3, raising=False)
    assert browser.cmd_open(fake.port, FRAG_URL, new=True) == 1
    cap = capsys.readouterr()
    assert "target=" not in cap.out
    assert cap.err.count("❌") == 1
    assert "hub.example.test" in cap.err
    assert "code-123" not in cap.err + cap.out
    (tid,) = fake.created
    assert tid in fake.closed and set(fake.targets) == {"EXIST001"}


def test_open_redirect_to_another_origin_succeeds_with_one_warning(fake, cache, capsys):
    """(d)"""
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.navigate_redirect_to = "https://sso.example.test/login?next=secret"
    assert browser.cmd_open(fake.port, FRAG_URL, new=True) == 0
    cap = capsys.readouterr()
    (tid,) = fake.created
    assert f"target={tid}" in cap.out
    assert cap.err.count("⚠") == 1
    assert "redirected to" in cap.err and "sso.example.test" in cap.err
    assert "secret" not in cap.err and "code-123" not in cap.err
    assert tid not in fake.closed


def test_open_wait_option_reaches_cmd_open_and_is_clamped(cache, monkeypatch):
    """(e) `-w` parses; cmd_open clamps it to OPEN_WAIT_MAX_S (50 s)."""
    real_open = browser.cmd_open
    seen: list[object] = []

    def fake_open(_port, _url, **kw):
        seen.append(kw.get("wait_s"))
        return 0

    monkeypatch.setattr(browser, "cmd_open", fake_open)
    monkeypatch.setattr(browser, "_preflight", lambda *_a, **_k: None)
    monkeypatch.setattr(browser, "_ensure_cmd_deps", lambda *_a: None)
    monkeypatch.setattr(
        sys, "argv", ["browser.py", "--cdp-port", "1", "open", "-w", "7", FRAG_URL]
    )
    rc = browser.main()
    assert (rc, seen) == (0, [7.0])

    raw: list[object] = []

    def fake_raw(_port, _url, **kw):
        raw.append(kw["wait_s"])
        return 0

    monkeypatch.setattr(browser, "_open_new_raw", fake_raw)
    monkeypatch.setattr(browser, "cmd_open", real_open)
    assert browser.cmd_open(1, FRAG_URL, wait_s=90.0) == 0
    assert browser.cmd_open(1, FRAG_URL, wait_s=7.0) == 0
    assert browser.cmd_open(1, FRAG_URL) == 0
    assert raw == [50.0, 7.0, None]


def test_open_about_blank_succeeds_once_the_tab_left_its_marker(fake, cache):
    """(f)"""
    fake.add("EXIST001", "https://ok.example/", "ok")
    assert browser.cmd_open(fake.port, "about:blank", new=True) == 0
    (tid,) = fake.created
    assert fake.targets[tid].url == "about:blank"
    assert tid not in fake.closed


def test_open_commit_to_a_data_url_succeeds(fake, cache, capsys):
    """(g) a non-http(s) commit needs no origin comparison."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.navigate_redirect_to = "data:text/html,x"
    assert browser.cmd_open(fake.port, FRAG_URL, new=True) == 0
    cap = capsys.readouterr()
    (tid,) = fake.created
    assert f"target={tid}" in cap.out
    assert "❌" not in cap.err
    assert tid not in fake.closed


def test_open_stuck_after_an_error_text_fails_and_closes_the_tab(
    fake, cache, monkeypatch, capsys
):
    """(h) tp#1900 B8: Page.navigate answered errorText but no error page
    committed — the tab is still on its marker at the deadline: exit 1."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.navigate_error_text = "net::ERR_ABORTED"
    monkeypatch.setattr(browser, "OPEN_LOAD_BUDGET_S", 0.3, raising=False)
    assert browser.cmd_open(fake.port, FRAG_URL, new=True) == 1
    cap = capsys.readouterr()
    assert "target=" not in cap.out
    assert cap.err.count("❌") == 1
    assert "ERR_ABORTED" in cap.err and "hub.example.test" in cap.err
    assert "/pair" not in cap.err + cap.out
    assert "code-123" not in cap.err + cap.out
    (tid,) = fake.created
    assert tid in fake.closed and set(fake.targets) == {"EXIST001"}


def test_open_wait_extends_the_navigate_budget(fake, cache, monkeypatch, capsys):
    """(i) tp#1900 B8: `-w` is the navigate's budget too — a Page.navigate
    answering after the default deadline (and after the old 10 s navigate
    cap, scaled down here) still succeeds within `-w`."""
    fake.add("EXIST001", "https://ok.example/", "ok")
    fake.navigate_delay_s = 0.4
    monkeypatch.setattr(browser, "OPEN_LOAD_BUDGET_S", 0.3, raising=False)
    monkeypatch.setattr(browser, "OPEN_NAVIGATE_BUDGET_S", 0.3, raising=False)
    assert browser.cmd_open(fake.port, FRAG_URL, new=True, wait_s=1.0) == 0
    cap = capsys.readouterr()
    (tid,) = fake.created
    assert f"target={tid}" in cap.out
    assert "❌" not in cap.err
    assert tid not in fake.closed
