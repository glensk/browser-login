"""tp#3431 B8: the outcome reports of the browser-login launchd jobs.

Under mac-regular-running-tasks' ``log-ts.py`` a job's environment carries
``JOB_OUTCOME_FILE``; each job writes ONE line ``<outcome> <summary>`` there
(`job_outcome.report`). Pinned here, every report point with a temp file:
`agent-login.py` -c / -R / -k / -S, `bin/access_sweep.py -A -q -S` (through
``browser.py sweep-access``), ``browser.py reap -A -q`` (the parent is the
only writer; its children run without the variable and hand back a tally)
and `console-balance.py -q`. Fakes only: no browser, no Safari, no broker.
"""

from __future__ import annotations

# pylint: disable=protected-access,missing-function-docstring,import-error
# pylint: disable=wrong-import-position,redefined-outer-name
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO), str(Path(__file__).resolve().parent)]

from ws3_fixtures import load_script  # noqa: E402

import job_outcome  # noqa: E402

al = load_script("agent_login_tp3431_test", "agent-login.py")
browser = load_script("browser_tp3431_test", "bin/browser.py")
cb = load_script("console_balance_tp3431_test", "console-balance.py")
sweep_cli = load_script("access_sweep_tp3431_test", "bin/access_sweep.py")


@pytest.fixture
def outcome(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """``$JOB_OUTCOME_FILE`` → a temp file; the test reads it back."""
    path = tmp_path / "job-outcome.txt"
    monkeypatch.setenv(job_outcome.OUTCOME_ENV, str(path))
    return path


def _line(path: Path) -> str:
    return path.read_text(encoding="utf-8").rstrip("\n")


# --- the helper ---------------------------------------------------------------


def test_report_overwrites_one_line(outcome: Path) -> None:
    outcome.write_text("acted old\nnoop older\n", encoding="utf-8")
    assert job_outcome.report("noop", "all  3\nlogin(s) usable")
    assert outcome.read_text(encoding="utf-8") == "noop all 3 login(s) usable\n"


def test_report_without_the_variable_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = sorted(tmp_path.rglob("*"))
    monkeypatch.delenv(job_outcome.OUTCOME_ENV, raising=False)
    assert not job_outcome.report("acted", "x")
    monkeypatch.setenv(job_outcome.OUTCOME_ENV, "")
    assert not job_outcome.report("acted", "x")
    assert sorted(tmp_path.rglob("*")) == before


def test_report_cuts_the_summary_and_survives_a_failed_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    path = tmp_path / "o.txt"
    monkeypatch.setenv(job_outcome.OUTCOME_ENV, str(path))
    assert job_outcome.report("error", "x" * 300)
    summary = _line(path).split(" ", 1)[1]
    assert len(summary) == job_outcome.SUMMARY_MAX and summary.endswith("…")
    monkeypatch.setenv(job_outcome.OUTCOME_ENV, str(tmp_path / "no" / "dir.txt"))
    assert not job_outcome.report("noop", "x")
    assert "job outcome not written" in capsys.readouterr().err
    with pytest.raises(ValueError):
        job_outcome.report("unknown", "x")


def test_child_env_drops_only_the_variable() -> None:
    env = {job_outcome.OUTCOME_ENV: "/tmp/x", "KEEP": "1"}
    assert job_outcome.child_env(env) == {"KEEP": "1"}
    assert job_outcome.OUTCOME_ENV in env


# --- agent-login.py -c ----------------------------------------------------------


def test_check_offline_is_skipped(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(al, "wait_for_network", lambda *a, **k: False)
    monkeypatch.setattr(al, "overview", lambda *a, **k: {"rows": []})
    monkeypatch.setattr(al, "_record_unchecked", lambda *a: None)
    assert al.check_all() == 0
    assert _line(outcome).startswith("skipped no network (")


def test_check_browser_down_is_error(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(al, "wait_for_network", lambda *a, **k: True)
    monkeypatch.setattr(al, "ensure_browser_up", lambda: "down")
    monkeypatch.setattr(al, "_note_browser_unknown", lambda *a, **k: (0, False))
    monkeypatch.setattr(al, "overview", lambda *a, **k: {"rows": []})
    monkeypatch.setattr(al, "_record_unchecked", lambda *a: None)
    assert al.check_all() == 1
    assert _line(outcome) == (
        "error shared Chromium down, and `browser.py up` did not start it, "
        "no site checked"
    )


@pytest.mark.parametrize(
    ("runs", "rc", "want"),
    [
        (1, 0, "skipped shared Chromium did not answer (busy)"),
        (2, 1, "error shared Chromium did not answer CDP on 2 runs"),
    ],
)
def test_check_unresponsive_browser(
    outcome: Path, monkeypatch: pytest.MonkeyPatch, runs: int, rc: int, want: str
) -> None:
    monkeypatch.setattr(al, "overview", lambda *a, **k: {"rows": []})
    monkeypatch.setattr(al, "_record_unchecked", lambda *a: None)
    monkeypatch.setattr(al, "_note_browser_unknown", lambda *a, **k: (runs, False))
    monkeypatch.setattr(al, "send_mail", lambda *a: True)
    assert al._browser_unknown_run() == rc
    assert _line(outcome) == want


def _full_check(
    monkeypatch: pytest.MonkeyPatch, verdicts: dict[str, bool | None]
) -> None:
    """`check_all` up to its end with `verdicts` recorded by the row checks."""
    monkeypatch.setattr(al, "RUN_VERDICTS", {})
    monkeypatch.setattr(al, "wait_for_network", lambda *a, **k: True)
    monkeypatch.setattr(al, "ensure_browser_up", lambda: "up")
    monkeypatch.setattr(al, "_note_browser_unknown", lambda *a, **k: (0, False))
    monkeypatch.setattr(al, "_browser", lambda *a, **k: 0)
    monkeypatch.setattr(
        al, "overview", lambda *a, **k: {"rows": [], "broker_ok": True, "broker": ""}
    )
    monkeypatch.setattr(al, "report_psl", lambda: "")
    monkeypatch.setattr(al, "toolchain_report", list)

    def rows(_rows: list, failed: list, *_a: Any, **_k: Any) -> None:
        for site, ok in verdicts.items():
            al.RUN_VERDICTS[site] = ok
            if ok is False:
                failed.append((site, "logged out"))

    monkeypatch.setattr(al, "_check_rows", rows)
    monkeypatch.setattr(al, "check_exit", lambda failed: 0)


def test_check_all_usable_is_noop(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _full_check(monkeypatch, {"npm": True, "cscs": True})
    assert al.check_all() == 0
    assert _line(outcome) == "noop all 2 login(s) usable"


def test_check_unusable_logins_are_error(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _full_check(monkeypatch, {"npm": True, "galaxus": False, "abs": False})
    al.check_all()
    assert _line(outcome) == "error 2 of 3 login(s) unusable: abs, galaxus"


def test_record_check_feeds_the_verdicts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(al, "RUN_VERDICTS", {})
    al.record_check("npm", None, "gated")
    al.record_check("npm", True, "logged in")  # the re-check's verdict wins
    al.record_check("abs", False, "logged out")
    assert al.RUN_VERDICTS == {"npm": True, "abs": False}


def test_check_outcome_other_failures_and_unknowns() -> None:
    failed = [("login broker", "not reachable"), ("toolchain", "node moved")]
    assert al.check_outcome(failed, {"npm": True}) == (
        "error",
        "login broker: not reachable (+1 more)",
    )
    assert al.check_outcome([("x", "y")], {"x": False, "a": True})[1] == (
        "1 of 2 login(s) unusable: x"
    )
    assert al.check_outcome([], {"npm": True, "abs": None}) == (
        "noop",
        "1 of 2 login(s) usable, 1 unknown: abs",
    )


# --- agent-login.py -R ----------------------------------------------------------


def _refresh_env(monkeypatch: pytest.MonkeyPatch, rows: list[dict]) -> None:
    monkeypatch.setattr(al, "daily_loaded", lambda: True)
    monkeypatch.setattr(al, "wait_for_network", lambda *a, **k: True)
    monkeypatch.setattr(al, "ensure_browser_up", lambda: "up")
    monkeypatch.setattr(al, "_browser", lambda *a, **k: 0)
    monkeypatch.setattr(al, "overview", lambda *a, **k: {"rows": rows})
    monkeypatch.setattr(al, "probe", lambda site: (0, {}))


@pytest.mark.parametrize(
    ("hows", "rc", "want"),
    [
        (["logged in", "logged in"], 0, "noop all 2 fresh"),
        (
            ["logged in (token renewed)", "logged in"],
            0,
            "acted refreshed 1 login(s): a",
        ),
        (
            ["logged in (token renewed)", "logged in (token refresh failed, exit 1)"],
            1,
            "error 1 of 2 token refresh(es) failed: b",
        ),
    ],
)
def test_refresh_pass_reports(
    outcome: Path,
    monkeypatch: pytest.MonkeyPatch,
    hows: list[str],
    rc: int,
    want: str,
) -> None:
    rows = [{"site": s, "session_refresh": True} for s in ("a", "b")]
    _refresh_env(monkeypatch, rows)
    answers = dict(zip(("a", "b"), hows, strict=True))
    monkeypatch.setattr(al, "refresh_step", lambda site, _c, _h: answers[site])
    assert al.refresh_pass() == rc
    assert _line(outcome) == want


def test_refresh_pass_gates(outcome: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(al, "daily_loaded", lambda: False)
    assert al.refresh_pass() == 0
    assert _line(outcome) == f"skipped {al.LAUNCH_LABEL} not loaded"
    monkeypatch.setattr(al, "daily_loaded", lambda: True)
    monkeypatch.setattr(al, "wait_for_network", lambda *a, **k: True)
    monkeypatch.setattr(al, "ensure_browser_up", lambda: "unknown")
    assert al.refresh_pass() == 0
    assert _line(outcome) == "skipped shared Chromium did not answer (busy)"
    monkeypatch.setattr(al, "ensure_browser_up", lambda: "down")
    assert al.refresh_pass() == 1
    assert _line(outcome).startswith("error shared Chromium down")


# --- agent-login.py -k ----------------------------------------------------------


def test_keepalive_safari_not_running_is_skipped(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(al, "safari_recipe", lambda *a, **k: object())
    monkeypatch.setattr(al, "safari_routed", lambda site: True)
    monkeypatch.setattr(
        al,
        "SAFARI_ROUTES",
        {"cscs": type("R", (), {"proof": "in_safari", "then": None})()},
    )
    monkeypatch.setattr(al.alsafari, "attended_gate", lambda: None)
    monkeypatch.setattr(al, "_safari_py_ready", lambda r: (None, "safari_unavailable"))
    monkeypatch.setattr(al.kal, "KEEPALIVE_SITES", ("cscs",))
    assert al.keepalive_action() == 0
    assert _line(outcome) == "skipped Safari not running (cscs)"


def test_keepalive_probe_logged_in_is_acted(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(al.kal, "KEEPALIVE_SITES", ("cscs",))
    route = type("R", (), {"landing": "https://x/"})()
    monkeypatch.setattr(al, "SAFARI_ROUTES", {"cscs": route})
    recipe = type("Rc", (), {"sentinel": "#s"})()
    monkeypatch.setattr(al, "_keepalive_ready", lambda site: (recipe, object()))
    monkeypatch.setattr(
        al.kal, "probe", lambda *a: al.kal.Probe(state="logged_in", why="sentinel")
    )
    monkeypatch.setattr(al, "_keepalive_tidy", lambda s, r, c, seen: seen)
    monkeypatch.setattr(al.kal, "unproven_runs", lambda *a, **k: 0)
    assert al.keepalive_action() == 0
    assert _line(outcome) == "acted kept 1 Safari login(s) alive: cscs"


def test_keepalive_failed_login_is_error(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(al.kal, "KEEPALIVE_SITES", ("cscs",))
    monkeypatch.setattr(al, "_keepalive_notify", lambda *a: "sent")

    def site(name: str) -> int:
        return int(al._keepalive_stopped(name, 1, "exit 1", "login"))

    monkeypatch.setattr(al, "keepalive_site", site)
    assert al.keepalive_action() == 1
    assert _line(outcome) == "error cscs: keep-alive login stopped (exit 1, exit 1)"


def test_keepalive_gate_stop_is_skipped(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(al.kal, "KEEPALIVE_SITES", ("cscs",))
    monkeypatch.setattr(
        al, "_keepalive_stop", lambda site, now: ("quarantined — release first", False)
    )
    seen = al.kal.Probe(state="unknown", why="no_sentinel")

    def site(name: str) -> int:
        return int(al._keepalive_decide(name, object(), seen)[0])

    monkeypatch.setattr(al, "keepalive_site", site)
    assert al.keepalive_action() == 0
    assert _line(outcome) == "skipped quarantined — release first (cscs)"


# --- agent-login.py -S ----------------------------------------------------------


def _snapshot_env(
    monkeypatch: pytest.MonkeyPatch, before: list, after: list, ok: bool = True
) -> None:
    snaps = iter([before, after])
    monkeypatch.setattr(al, "recover_stale_guided_login", lambda: None)
    monkeypatch.setattr(al, "_snapshot_sites", lambda: next(snaps))
    monkeypatch.setattr(
        al,
        "overview",
        lambda **k: {"rows": [], "broker_ok": ok, "broker": "not reachable"},
    )
    monkeypatch.setattr(al, "prune_removed", lambda data: [])
    monkeypatch.setattr(
        al.agent_login_secrets, "secrets_state", lambda *a, **k: ("", [])
    )
    monkeypatch.setattr(al, "write_agent_summary", lambda data=None: None)
    monkeypatch.setattr(al.agent_login_keychain, "refresh", lambda *a, **k: None)


def test_snapshot_unchanged_is_noop(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sites = [{"site": "npm", "x": 1}]
    _snapshot_env(monkeypatch, sites, [dict(s) for s in sites])
    assert al.snapshot_action() == 0
    assert _line(outcome) == "noop snapshot unchanged"


def test_snapshot_changed_is_acted(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = [{"site": "npm", "x": 1}, {"site": "gone"}]
    after = [{"site": "npm", "x": 2}, {"site": "new"}]
    _snapshot_env(monkeypatch, before, after)
    assert al.snapshot_action() == 0
    assert _line(outcome) == "acted snapshot updated: 3 site(s) (gone, new, npm)"


def test_snapshot_broker_down_is_error(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _snapshot_env(monkeypatch, [], [], ok=False)
    assert al.snapshot_action() == 1
    assert _line(outcome) == "error login broker: not reachable"


# --- access sweep -----------------------------------------------------------------


def test_access_sweep_nothing_up_is_noop(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sweep_cli, "nothing_runs", lambda env: True)
    assert sweep_cli.main(["-A", "-q", "-S"]) == 0
    assert _line(outcome) == "noop no Access cookie (no shared browser up)"


def _sweep_fanout(
    monkeypatch: pytest.MonkeyPatch, plan: dict[str, tuple[int, tuple | None]]
) -> None:
    """Every instance up; `plan[inst]` = (rc, its `_SWEEP_LAST`)."""
    for var in ("CLAUDE_BROWSER_CDP_PORT", "CLAUDE_BROWSER_CACHE_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(browser, "INSTANCE", "")
    monkeypatch.setattr(browser, "_sweep_endpoint", lambda port, _b: ("ok", "ws://x"))

    def _pass(inst: str, *, quiet: bool, dry_run: bool) -> int:
        assert quiet and dry_run in (False, True)
        rc, last = plan.get(inst or "default", (0, ("ok", 0, "")))
        if last is not None:
            with browser._SWEEP_PASSES_LOCK:
                browser._SWEEP_PASSES[inst or "default"] = last
        return rc

    monkeypatch.setattr(browser, "_sweep_access_in", _pass)


def _sweep_all() -> int:
    return int(
        browser.cmd_sweep_access(
            9, all_instances=True, quiet=True, dry_run=False, scheduled=True
        )
    )


def test_sweep_access_drops_are_acted(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sweep_fanout(
        monkeypatch,
        {"default": (0, ("dropped", 2, "")), "admin": (0, ("dropped", 1, ""))},
    )
    assert _sweep_all() == 0
    assert _line(outcome) == "acted dropped 3 Access cookie(s) in 2 browser(s)"


def test_sweep_access_clean_is_noop(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sweep_fanout(monkeypatch, {"alt": (0, ("down", 0, ""))})
    assert _sweep_all() == 0
    assert _line(outcome) == "noop no Access cookie in 3 browser(s)"


def test_sweep_access_failure_is_error_and_busy_is_skipped(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sweep_fanout(monkeypatch, {"private": (1, ("failed", 0, "jar unreadable"))})
    assert _sweep_all() == 1
    assert _line(outcome) == (
        "error Access sweep failed in 1 browser(s): private (jar unreadable)"
    )
    why = "a guided login owns the browser"
    busy = (browser.BUSY_RC, ("busy", 0, why))
    _sweep_fanout(
        monkeypatch, dict.fromkeys(("default", "private", "admin", "alt"), busy)
    )
    assert _sweep_all() == 0  # -S: busy is the next minute's work
    assert _line(outcome) == f"skipped busy: {why} (default, private, admin, alt)"


def test_sweep_access_dry_run_writes_nothing(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sweep_fanout(monkeypatch, {})
    browser.cmd_sweep_access(
        9, all_instances=True, quiet=True, dry_run=True, scheduled=True
    )
    assert not outcome.exists()


# --- browser.py reap -A -----------------------------------------------------------


def _reap_children(
    monkeypatch: pytest.MonkeyPatch, plan: dict[str, tuple[int | None, dict | None]]
) -> list[dict]:
    """`_instance_children` replaced: `plan[inst]` = (rc, its tally); the
    real child env is built by the real code path (`extra_env`)."""
    envs: list[dict] = []

    def children(argv: list, extra_env: dict | None = None) -> list:
        assert argv[0] == "reap"
        out = []
        for inst in browser.INSTANCE_PORTS:
            name = inst or "default"
            rc, tally = plan.get(name, (None, None))
            if rc is not None and tally is not None:
                where = Path((extra_env or {})[browser.REAP_TALLY_DIR_ENV])
                (where / f"{name}.json").write_text(json.dumps(tally))
            envs.append(dict(extra_env or {}))
            out.append((inst, 0, rc, "", ""))
        return out

    for var in ("CLAUDE_BROWSER_CDP_PORT", "CLAUDE_BROWSER_CACHE_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(browser, "INSTANCE", "")
    monkeypatch.setattr(browser, "_instance_children", children)
    return envs


def _reap_all(dry_run: bool = False) -> int:
    opts = browser.ReapOpts(quiet=True, dry_run=dry_run)
    return int(browser.cmd_reap(9, opts, all_instances=True))


def test_reap_two_instances_mixed_results(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    envs = _reap_children(
        monkeypatch,
        {
            "default": (0, {"tabs": 3, "procs": 1, "up": True}),
            "private": (1, {"tabs": 1, "procs": 0, "up": True}),
        },
    )
    assert _reap_all() == 1
    assert _line(outcome) == (
        "error 1 instance(s) failed: private; "
        "closed 4 tab(s), reaped 1 process(es) in 2 instance(s)"
    )
    assert all(browser.REAP_TALLY_DIR_ENV in env for env in envs)


def test_reap_two_instances_acted_with_a_busy_one(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reap_children(
        monkeypatch,
        {
            "default": (0, {"tabs": 2, "procs": 0, "up": True}),
            "admin": (browser.BUSY_RC, {"tabs": 0, "procs": 0, "up": True}),
        },
    )
    assert _reap_all() == browser.BUSY_RC
    assert _line(outcome) == (
        "acted closed 2 tab(s), reaped 0 process(es) in 2 instance(s); busy: admin"
    )


def test_reap_nothing_stale_and_nothing_up(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _reap_children(monkeypatch, {"default": (0, {"tabs": 0, "procs": 0, "up": True})})
    assert _reap_all() == 0
    assert _line(outcome) == "noop nothing stale"
    _reap_children(monkeypatch, {"default": (0, {"tabs": 0, "procs": 0, "up": False})})
    assert _reap_all() == 0
    assert _line(outcome) == "skipped no shared browser up"
    _reap_children(monkeypatch, {})
    assert _reap_all() == 0
    assert _line(outcome) == "skipped no shared browser up"


def test_reap_dry_run_writes_nothing(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(browser, "_reap_idle_fanout", lambda argv: 0)
    assert _reap_all(dry_run=True) == 0
    assert not outcome.exists()


def test_reap_child_hands_back_its_tally_and_never_reports(
    outcome: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    where = tmp_path / "tally"
    where.mkdir()
    monkeypatch.setenv(browser.REAP_TALLY_DIR_ENV, str(where))
    monkeypatch.setattr(browser, "INSTANCE", "admin")

    def one(_port: int, opts: Any) -> int:
        opts.tally.tabs += 2
        opts.tally.procs += 1
        return 0

    monkeypatch.setattr(browser, "_reap_this_instance", one)
    assert browser.cmd_reap(9, browser.ReapOpts(quiet=True), all_instances=False) == 0
    assert json.loads((where / "admin.json").read_text()) == {
        "tabs": 2,
        "procs": 1,
        "up": True,
    }
    assert not outcome.exists()


def test_reap_pinned_all_instances_reports_itself(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLAUDE_BROWSER_CDP_PORT", "9")
    monkeypatch.delenv(browser.REAP_TALLY_DIR_ENV, raising=False)

    def one(_port: int, opts: Any) -> int:
        opts.tally.tabs += 1
        return 0

    monkeypatch.setattr(browser, "_reap_this_instance", one)
    assert _reap_all() == 0
    assert _line(outcome) == (
        "acted closed 1 tab(s), reaped 0 process(es) in 1 instance(s)"
    )


def test_instance_children_strip_the_outcome_file(
    outcome: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[dict] = []

    def run(argv: list, **kw: Any) -> subprocess.CompletedProcess:
        seen.append(kw["env"])
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(browser, "_is_up", lambda port: True)
    monkeypatch.setattr(browser.subprocess, "run", run)
    browser._instance_children(["reap", "-q"], {"EXTRA": "1"})
    assert len(seen) == len(browser.INSTANCE_PORTS)
    assert all(job_outcome.OUTCOME_ENV not in env for env in seen)
    assert all(env["EXTRA"] == "1" for env in seen)
    assert os.environ[job_outcome.OUTCOME_ENV] == str(outcome)


def test_detached_reap_after_up_never_sees_the_outcome_file(
    outcome: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[dict] = []

    class _Popen:  # pylint: disable=too-few-public-methods
        def __init__(self, argv: list, **kw: Any) -> None:
            del argv
            seen.append(kw["env"])

    monkeypatch.setattr(browser, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(browser.subprocess, "Popen", _Popen)
    assert browser._reap_after_up(9)
    assert seen and job_outcome.OUTCOME_ENV not in seen[0]
    assert not outcome.exists()


# --- console-balance.py -----------------------------------------------------------


def _accounts(monkeypatch: pytest.MonkeyPatch, plan: dict[str, tuple]) -> None:
    def run_account(label: str, *_a: Any, **_k: Any) -> tuple:
        status, error = plan[label]
        if status == "file_error":
            raise OSError(13, "Permission denied")
        return status, {"status": status, "error": error}, error

    monkeypatch.setattr(cb, "run_account", run_account)


def test_console_balance_read_is_acted(
    outcome: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _accounts(monkeypatch, {"work": ("ok", ""), "private": ("skipped", "")})
    assert cb.main(["-q", "-o", str(tmp_path)]) == 0
    assert _line(outcome) == "acted 1 account balance(s) refreshed; private skipped"


def test_console_balance_failure_is_error(
    outcome: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _accounts(
        monkeypatch,
        {"work": ("page_error", "no spend-limit block"), "private": ("ok", "")},
    )
    assert cb.main(["-q", "-o", str(tmp_path)]) == 1
    assert _line(outcome) == "error work: page_error — no spend-limit block"
    _accounts(monkeypatch, {"work": ("ok", ""), "private": ("file_error", "")})
    assert cb.main(["-q", "-o", str(tmp_path)]) == 1
    assert _line(outcome) == "error private: file_error — Permission denied"


def test_console_balance_logged_out_is_error_and_gates_skipped(
    outcome: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _accounts(
        monkeypatch,
        {"work": ("busy", "guided login"), "private": ("logged_out", "agent: -L x")},
    )
    assert cb.main(["-q", "-o", str(tmp_path)]) == 0
    assert _line(outcome) == "error private: logged_out — agent: -L x"
    _accounts(
        monkeypatch, {"work": ("browser_down", "down"), "private": ("skipped", "")}
    )
    assert cb.main(["-q", "-o", str(tmp_path)]) == 0
    assert _line(outcome) == "skipped private skipped; work browser_down"
    assert cb.main(["-q", "-n", "-o", str(tmp_path / "dry")]) == 0
