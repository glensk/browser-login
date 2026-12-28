"""CDP liveness is tri-state: up / down / unresponsive (tp#3206 B1).

A busy or overloaded Chromium (load ~100+) answered `/json/version` too late,
and every probe called it DOWN: `login` exited "Shared browser is down",
`status` printed DOWN and agent-login started `browser.py up`. Pinned here,
against real local sockets (no Chrome):

* a listening socket that never answers is ``unresponsive``, a closed port is
  ``down``, a JSON answer is ``up`` (`_cdp_liveness`); the retry schedule is
  2, 4, 8 s per try inside one 15 s budget;
* `_is_up` is `_cdp_liveness` with a 2 s budget (the stubbable seam);
* `status` prints the UNRESPONSIVE line and exits 76 (`-p` too); `status -a`
  prints one JSON object and exits 0 / 1 / 76 without tabs, registration or
  lifecycle reads;
* `_sweep_endpoint` classifies exactly as before (shared refused helper);
* `_require_up`, `up`, the launch guard and `_established_cdp_clients` act only on a
  confirmed ``down``.

Run: python3 -m pytest tests/ -q     (from the repo root)
"""

from __future__ import annotations

# pylint: disable=protected-access,missing-function-docstring,import-error
# pylint: disable=redefined-outer-name,unused-argument
import http.server
import importlib.util
import json
import socket
import sys
import threading
import types
from collections.abc import Iterator
from pathlib import Path

import pytest

_BROWSER_PY = Path(__file__).resolve().parent.parent / "bin" / "browser_impl.py"


def _load_browser_module():
    spec = importlib.util.spec_from_file_location(
        "browser_liveness_under_test", _BROWSER_PY
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["browser_liveness_under_test"] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load_browser_module()

WS_URL = "ws://127.0.0.1/devtools/browser/abc"


@pytest.fixture
def fast_tries(monkeypatch):
    """Short per-try timeouts so the silent socket costs well under a second."""
    monkeypatch.setattr(browser, "CDP_LIVENESS_TRIES_S", (0.1, 0.2))


@pytest.fixture
def silent_port() -> Iterator[int]:
    """A socket that listens (the kernel completes the handshake) and never
    answers — the busy browser."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()


@pytest.fixture
def closed_port() -> int:
    """A port nothing listens on: connecting is refused."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return int(port)


class _Version(http.server.BaseHTTPRequestHandler):
    body = json.dumps(
        {"Browser": "HeadlessChrome/151.0", "webSocketDebuggerUrl": WS_URL}
    ).encode()

    def do_GET(self):  # noqa: N802  (http.server's name)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args):  # keep pytest output clean
        return


@pytest.fixture
def answering_port() -> Iterator[int]:
    """A minimal `/json/version` endpoint."""
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Version)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


# --- _cdp_liveness ------------------------------------------------------------


def test_silent_listener_is_unresponsive(fast_tries, silent_port):
    assert browser._cdp_liveness(silent_port) == "unresponsive"


def test_closed_port_is_down(closed_port):
    assert browser._cdp_liveness(closed_port) == "down"


def test_json_answer_is_up(answering_port):
    assert browser._cdp_liveness(answering_port) == "up"


def test_retry_schedule_and_budget(monkeypatch):
    """2, 4, 8 s per try inside 15 s; each try cut to what is left."""
    clock = {"t": 100.0}
    tries: list[float] = []

    def probe(_port, timeout):
        tries.append(timeout)
        clock["t"] += timeout  # every try runs into its timeout
        return "unresponsive"

    monkeypatch.setattr(browser, "_cdp_probe_once", probe)
    monkeypatch.setattr(
        browser, "time", types.SimpleNamespace(monotonic=lambda: clock["t"])
    )
    assert browser._cdp_liveness(1) == "unresponsive"
    assert tries == [2.0, 4.0, 8.0]
    tries.clear()
    assert browser._cdp_liveness(1, budget_s=2.0) == "unresponsive"
    assert tries == [2.0]
    tries.clear()
    assert browser._cdp_liveness(1, budget_s=5.0) == "unresponsive"
    assert tries == [2.0, 3.0]


@pytest.mark.parametrize("verdict", ["up", "down"])
def test_first_definite_answer_wins(monkeypatch, verdict):
    answers = iter(["unresponsive", verdict, "unresponsive"])
    monkeypatch.setattr(browser, "_cdp_probe_once", lambda _p, _t: next(answers))
    assert browser._cdp_liveness(1) == verdict


@pytest.mark.parametrize(
    ("verdict", "up"), [("up", True), ("down", False), ("unresponsive", False)]
)
def test_is_up_is_liveness_with_a_two_second_budget(monkeypatch, verdict, up):
    budgets: list[float] = []

    def liveness(_port, budget_s=15.0):
        budgets.append(budget_s)
        return verdict

    monkeypatch.setattr(browser, "_cdp_liveness", liveness)
    assert browser._is_up(1) is up
    assert budgets == [2.0]


def test_unresponsive_rc_is_not_busy():
    assert browser.UNRESPONSIVE_RC == 76
    assert browser.UNRESPONSIVE_RC != browser.BUSY_RC


# --- status / status -a --------------------------------------------------------


def _no_side_effects(monkeypatch):
    """`status -a` (and the unresponsive `status`) list no tabs, register no
    client and read no lifecycle."""

    def boom(*_a, **_k):
        raise AssertionError("side effect")

    monkeypatch.setattr(browser, "_registry_register", boom)
    monkeypatch.setattr(browser, "_print_lifecycle", boom)
    monkeypatch.setattr(browser, "_lifecycle_read", boom)
    monkeypatch.setattr(browser, "_page_targets", boom)


def _dispatch(monkeypatch, port: int, *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", ["browser.py", *argv])
    return int(browser._dispatch(browser.parse_args(), port))


@pytest.mark.parametrize("argv", [["status"], ["status", "-p"], ["status", "--probe"]])
def test_status_on_a_silent_listener_is_unresponsive_76(
    monkeypatch, capsys, fast_tries, silent_port, argv
):
    _no_side_effects(monkeypatch)
    assert _dispatch(monkeypatch, silent_port, *argv) == 76
    out = capsys.readouterr().out
    assert out.splitlines() == [
        f"? Shared browser is UNRESPONSIVE (CDP on port {silent_port} did not "
        "answer within 15s) — not restarted"
    ]
    assert "DOWN" not in out


def test_status_on_a_closed_port_is_down_1(monkeypatch, capsys, closed_port):
    lifecycle: list[int] = []
    monkeypatch.setattr(browser, "_print_lifecycle", lifecycle.append)
    assert browser.cmd_status(closed_port) == 1
    out = capsys.readouterr().out
    assert out.startswith("✗ Shared browser is DOWN (no CDP on ")
    assert lifecycle == [closed_port]


def test_status_availability_unresponsive(monkeypatch, capsys, fast_tries, silent_port):
    _no_side_effects(monkeypatch)
    monkeypatch.setattr(browser, "_browser_mode", lambda _p: pytest.fail("no mode"))
    assert _dispatch(monkeypatch, silent_port, "status", "-a") == 76
    assert json.loads(capsys.readouterr().out) == {
        "state": "unresponsive",
        "mode": None,
    }


def test_status_availability_down(monkeypatch, capsys, closed_port):
    _no_side_effects(monkeypatch)
    assert _dispatch(monkeypatch, closed_port, "status", "--availability") == 1
    assert json.loads(capsys.readouterr().out) == {"state": "down", "mode": None}


def test_status_availability_up(monkeypatch, capsys, answering_port):
    _no_side_effects(monkeypatch)
    monkeypatch.setattr(browser, "_browser_mode", lambda _p: "headless")
    assert _dispatch(monkeypatch, answering_port, "status", "-a") == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert json.loads(out) == {"state": "up", "mode": "headless"}


# --- _sweep_endpoint unchanged ----------------------------------------------------


def test_sweep_endpoint_closed_port_is_down(closed_port):
    assert browser._sweep_endpoint(closed_port, 1.0) == ("down", None)


def test_sweep_endpoint_silent_listener_is_a_failure(silent_port):
    probe, ws_url = browser._sweep_endpoint(silent_port, 0.2)
    assert probe.startswith("no endpoint answer (")
    assert ws_url is None


def test_sweep_endpoint_answer(answering_port):
    assert browser._sweep_endpoint(answering_port, 2.0) == ("ok", WS_URL)


def test_sweep_endpoint_spent_budget():
    assert browser._sweep_endpoint(1, 0) == (
        "sweep budget spent before the endpoint lookup",
        None,
    )


@pytest.mark.parametrize(
    ("exc", "refused"),
    [
        (ConnectionRefusedError(), True),
        (browser.urllib.error.URLError(ConnectionRefusedError()), True),
        (TimeoutError(), False),
        (ConnectionResetError(), False),
        (browser.urllib.error.URLError(TimeoutError()), False),
        (ValueError("bad json"), False),
    ],
)
def test_conn_refused_helper(exc, refused):
    assert browser._conn_refused(exc) is refused


# --- only a confirmed down launches, restarts or exits "down" --------------------


def test_require_up(monkeypatch, capsys):
    verdict = {"v": "up"}
    monkeypatch.setattr(
        browser, "_cdp_liveness", lambda _p, budget_s=15.0: verdict["v"]
    )
    assert browser._require_up(1) == "up"
    verdict["v"] = "down"
    with pytest.raises(SystemExit) as down:
        browser._require_up(1)
    assert down.value.code == "Shared browser is down. Run: browser.py up"
    verdict["v"] = "unresponsive"
    with pytest.raises(SystemExit) as busy:
        browser._require_up(1)
    assert busy.value.code == 76
    err = capsys.readouterr().err
    assert "did not answer CDP within 15s (busy or overloaded, not down)" in err
    assert "not restarted" in err


def test_up_never_launches_over_an_unresponsive_browser(monkeypatch, capsys):
    monkeypatch.setattr(browser, "_desired_mode_write", lambda: None)
    monkeypatch.setattr(browser, "_browser_mode", lambda _p: None)
    monkeypatch.setattr(
        browser, "_cdp_liveness", lambda _p, budget_s=15.0: "unresponsive"
    )
    monkeypatch.setattr(
        browser, "_launch_and_record", lambda *_a: pytest.fail("launched")
    )
    monkeypatch.setattr(browser, "_gate_acquire", lambda *_a: pytest.fail("gate"))
    assert browser.cmd_up(1) == 76
    assert "UNRESPONSIVE" in capsys.readouterr().err


def test_launch_guard_refuses_an_unresponsive_endpoint(monkeypatch, tmp_path):
    monkeypatch.setattr(browser, "PROFILE_DIR", tmp_path / "profile")
    monkeypatch.setattr(browser, "_find_root_pids", lambda _p: [])
    monkeypatch.setattr(
        browser, "_cdp_liveness", lambda _p, budget_s=15.0: "unresponsive"
    )
    reason = browser._launch_guard(1)
    assert reason is not None and "busy or wedged, not down" in reason


def test_launch_guard_passes_a_confirmed_down(monkeypatch, tmp_path):
    monkeypatch.setattr(browser, "PROFILE_DIR", tmp_path / "profile")
    monkeypatch.setattr(browser, "LIFECYCLE_FILE", tmp_path / "lifecycle.json")
    monkeypatch.setattr(browser, "_find_root_pids", lambda _p: [])
    monkeypatch.setattr(browser, "_cdp_liveness", lambda _p, budget_s=15.0: "down")
    assert browser._launch_guard(1) is None


@pytest.mark.parametrize(
    ("verdict", "expected"), [("down", []), ("unresponsive", None)]
)
def test_established_clients_empty_lsof_is_empty_only_when_down(
    monkeypatch, verdict, expected
):
    def fake_run(cmd, **_kw):
        return browser.subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr(browser.subprocess, "run", fake_run)
    monkeypatch.setattr(browser, "_is_up", lambda _p: False)
    monkeypatch.setattr(browser, "_cdp_liveness", lambda _p, budget_s=15.0: verdict)
    assert browser._established_cdp_clients(1) == expected


def test_shutdown_skips_the_graceful_close_only_when_down(monkeypatch):
    closes: list[int] = []
    verdict = {"v": "unresponsive"}
    monkeypatch.setattr(browser, "_lifecycle_read", lambda: None)
    monkeypatch.setattr(browser, "_validated_root_pid", lambda _r: None)
    monkeypatch.setattr(browser, "_is_up", lambda _p: False)
    monkeypatch.setattr(
        browser, "_cdp_liveness", lambda _p, budget_s=15.0: verdict["v"]
    )
    monkeypatch.setattr(browser, "_cdp_browser_close", closes.append)
    monkeypatch.setattr(browser, "_wait_for_roots_gone", lambda *_a: True)
    monkeypatch.setattr(browser, "_find_root_pids", lambda _p: [])
    monkeypatch.setattr(browser, "_clear_lock_after_shutdown", lambda _p: None)
    assert browser._shutdown_browser(1) is True
    verdict["v"] = "down"
    assert browser._shutdown_browser(1) is True
    assert closes == [1]


@pytest.mark.parametrize(("verdict", "rc"), [("unresponsive", 76), ("down", 1)])
def test_switch_recheck_reports_down_only_when_confirmed(
    monkeypatch, capsys, verdict, rc
):
    monkeypatch.setattr(browser, "_browser_mode", lambda _p: None)
    monkeypatch.setattr(browser, "_cdp_liveness", lambda _p, budget_s=15.0: verdict)
    assert browser._switch_recheck(1, "headless", revert=False) == rc
    err = capsys.readouterr().err
    assert ("went down meanwhile" in err) is (verdict == "down")
    assert ("UNRESPONSIVE" in err) is (verdict == "unresponsive")
