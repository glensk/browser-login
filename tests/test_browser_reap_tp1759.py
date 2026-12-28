"""The shared agent Chromium never piles up (tp#1759, PLAN_browser-reap.md).

Pinned with fakes only — a fake CDP endpoint (tests/fake_cdp.py), never a real
Chrome, never the live browser:

* B1 marker v2: ``p<pid>-<h12>-<hex16>`` names its owner (pid + a hash of the
  RAW ``ps`` lstart string, never an epoch); legacy markers carry no owner;
  an owner whose start time is unknown falls back to the legacy form; a lost
  ``createTarget`` reply whose tab is listed late is still bound and closed.

Run: uv run pytest -q tests/test_browser_reap_tp1759.py     (from the repo root)
"""

from __future__ import annotations

# Tests reach into browser.py's private helpers on purpose (it is a script).
# pylint: disable=protected-access,missing-function-docstring,import-error
# pylint: disable=redefined-outer-name,unused-argument
# The cache fixture mirrors test_owned_ledger's on purpose.
# pylint: disable=duplicate-code
# One module on purpose: the B3 dry-run tests share this file's fixtures/helpers.
# pylint: disable=too-many-lines
import fcntl
import hashlib
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from fake_cdp import FakeCdp

_REPO = Path(__file__).resolve().parent.parent
_BROWSER_PY = _REPO / "bin" / "browser.py"
_BROWSER_IMPL_PY = _BROWSER_PY.with_name("browser_impl.py")


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


browser = _load("browser_reap_tp1759_test", _BROWSER_IMPL_PY)

KEEP = "KEEP0001"
LSTART = "Thu Nov  6 09:16:00 2026"


# --- fixtures -------------------------------------------------------------------


@pytest.fixture
def fake() -> Iterator[FakeCdp]:
    srv = FakeCdp()
    srv.add(KEEP, "https://keep.example/", "keep")  # a page: no keep-alive needed
    yield srv
    srv.close()


@pytest.fixture
def cache(tmp_path, monkeypatch):
    """Every coordination file (and the journal) in tmp_path, for us and children."""
    monkeypatch.setenv("CLAUDE_BROWSER_CACHE_DIR", str(tmp_path))
    monkeypatch.setenv("CLAUDE_BROWSER_JOURNAL_FILE", str(tmp_path / "journal.jsonl"))
    monkeypatch.delenv("CLAUDE_BROWSER_LEASE_HELD", raising=False)
    monkeypatch.delenv(browser.MAINTENANCE_ENV, raising=False)
    for name, value in {
        "CACHE_DIR": tmp_path,
        "LIFECYCLE_FILE": tmp_path / ".browser-lifecycle.json",
        "CLIENTS_DIR": tmp_path / "clients",
        "REGISTRY_GATE": tmp_path / "clients" / ".registry.lock",
        "INTERACTION_LOCK": tmp_path / "interaction.lock",
        "MAINTENANCE_FILE": tmp_path / "maintenance.json",
        "MAINTENANCE_LOCK": tmp_path / ".maintenance.lock",
    }.items():
        monkeypatch.setattr(browser, name, value)
    monkeypatch.setattr(browser, "CLOSE_OWNED_CONFIRM_S", 0.3)
    browser._ACTIVE_DEADLINE.clear()
    browser._SELF_LSTART.clear()
    yield tmp_path
    browser._ACTIVE_DEADLINE.clear()
    browser._SELF_LSTART.clear()


def _dead_pid() -> int:
    with subprocess.Popen([sys.executable, "-c", "pass"]) as proc:  # noqa: S603
        proc.wait()
    return proc.pid


def _ledgers(cache: Path) -> list[str]:
    owned = cache / "owned"
    return sorted(p.name for p in owned.iterdir()) if owned.is_dir() else []


def _v2(pid: int, lstart: str, tail: str = "0123456789abcdef") -> str:
    return f"p{pid}-{browser._lstart_hash(lstart)}-{tail}"


# --- B1: marker v2 --------------------------------------------------------------


def test_marker_round_trip_names_this_process(cache):
    marker = browser._new_owned_marker()
    own = browser._proc_lstart(os.getpid())
    assert own
    assert browser._marker_owner(marker) == (os.getpid(), browser._lstart_hash(own))
    assert browser._marker_owner_state(marker) == "live"
    assert browser._marker_of_url(browser._owned_marker_url(marker)) == marker


def test_marker_hash_is_the_raw_lstart_the_ledger_stores(cache, monkeypatch):
    monkeypatch.setattr(browser, "_proc_lstart", lambda pid: LSTART)
    marker = browser._new_owned_marker()
    want = hashlib.sha256(LSTART.encode()).hexdigest()[:12]  # no epoch conversion
    assert marker.split("-")[1] == want
    ledger = browser._owned_ledger()
    ledger.pending(marker)
    assert ledger.lstart == LSTART  # the ledger's pid_start_time, same raw string
    assert browser._lstart_hash(ledger.lstart) == want
    ledger.drop([], markers=[marker])


def test_legacy_marker_names_no_owner():
    legacy = "0a" * 16
    assert browser._marker_owner(legacy) is None
    assert browser._marker_owner_state(legacy) == "unknown"
    assert browser._marker_of_url(browser._owned_marker_url(legacy)) == legacy
    assert browser._marker_of_url(browser._owned_marker_url("nothex")) is None
    assert browser._marker_of_url(browser._owned_marker_url(legacy) + "x") is None


def test_unknown_own_start_time_falls_back_to_the_legacy_form(cache, monkeypatch):
    monkeypatch.setattr(browser, "_proc_lstart", lambda pid: None)
    marker = browser._new_owned_marker()
    assert browser.OWNED_MARKER_LEGACY_RE.fullmatch(marker)
    assert browser._marker_owner(marker) is None


def test_marker_owner_dead_reused_and_ps_failure(monkeypatch):
    assert browser._marker_owner_state(_v2(_dead_pid(), LSTART)) == "dead"
    reused = _v2(os.getpid(), "Mon Jan  1 00:00:00 2001")  # same pid, other start
    assert browser._marker_owner_state(reused) == "dead"
    monkeypatch.setattr(browser, "_proc_lstart", lambda pid: None)  # ps failed
    assert browser._marker_owner_state(_v2(os.getpid(), LSTART)) == "unknown"


def test_late_listing_within_the_poll_is_bound_and_closed_counted(
    fake, cache, monkeypatch
):
    monkeypatch.setattr(browser, "OWNED_CREATE_BUDGET_S", 0.3)
    monkeypatch.setattr(browser, "OWNED_CREATE_POLL_S", 30.0)
    created: list[tuple[str, str, float]] = []

    def lost_reply(ws_url: str, url: str, budget: float) -> None:
        created.append((ws_url, url, budget))

    monkeypatch.setattr(browser, "_cdp_create_background_target", lost_reply)
    real_marker_target = browser._marker_target
    markers: list[str] = []
    late: list[str] = []

    def spy(port: int, marker: str) -> str | None:
        markers.append(marker)
        if len(markers) == 2:  # the tab is listed on the poll's second look
            fake.add("LATE0001", browser._owned_marker_url(marker))
            late.append("LATE0001")
        found: str | None = real_marker_target(port, marker)
        return found

    monkeypatch.setattr(browser, "_marker_target", spy)
    with pytest.raises(browser.OwnedTabError, match="did not answer"):
        with browser._owned_background_page(fake.port):
            pytest.fail("a lost reply's tab must never be used")
    assert len(created) == 1 and created[0][2] == 0.3
    assert len(markers) >= 2
    assert created[0][1] == browser._owned_marker_url(markers[0])
    assert late == ["LATE0001"]
    assert "LATE0001" in fake.closed and "LATE0001" not in fake.targets
    assert KEEP in fake.targets
    assert not [n for n in _ledgers(cache) if n.endswith(".json")]
    assert browser._marker_owner(markers[0]) is not None


def test_no_listing_within_the_poll_drops_the_entry(fake, cache, monkeypatch):
    fake.create_stall = True
    monkeypatch.setattr(browser, "OWNED_CREATE_BUDGET_S", 0.2)
    monkeypatch.setattr(browser, "OWNED_CREATE_POLL_S", 0.5)
    with pytest.raises(browser.OwnedTabError, match="could not create"):
        with browser._owned_background_page(fake.port):
            pytest.fail("no tab was created")
    assert not [n for n in _ledgers(cache) if n.endswith(".json")]


# --- B2: orphan marker rule + observation pass ------------------------------------


def _marker_url(marker: str) -> str:
    return str(browser._owned_marker_url(marker))


def _own_lstart() -> str:
    got = browser._proc_lstart(os.getpid())
    assert got
    return str(got)


def _write_ledger(cache: Path, name: str, rec: dict | str) -> Path:
    owned = cache / "owned"
    owned.mkdir(parents=True, exist_ok=True)
    path = owned / name
    path.write_text(rec if isinstance(rec, str) else json.dumps(rec), encoding="utf-8")
    return path


def _seen(cache: Path, tid: str, ago_s: float) -> None:
    state = browser._tabstate_empty()
    state["targets"][tid] = {"first_seen": time.time() - ago_s}
    (cache / browser.TABSTATE_NAME).write_text(json.dumps(state), encoding="utf-8")


def _first_seen(cache: Path, tid: str) -> object:
    path = cache / browser.TABSTATE_NAME
    if not path.exists():
        return None
    return json.loads(path.read_text())["targets"].get(tid, {}).get("first_seen")


def test_v2_marker_of_a_dead_owner_is_closed(fake, cache):
    fake.add("ORPH0001", _marker_url(_v2(_dead_pid(), LSTART)))
    report = browser._reap_owned(fake.port, coordinated=False)
    assert report.orphans.closed and "ORPH0001" in fake.closed
    assert KEEP in fake.targets
    events = (cache / "journal.jsonl").read_text()
    assert '"orphan_marker"' in events


def test_v2_marker_of_a_live_owner_is_spared(fake, cache):
    fake.add("LIVE0001", _marker_url(_v2(os.getpid(), _own_lstart())))
    report = browser._reap_owned(fake.port, coordinated=False)
    assert not report.orphans.closed and "LIVE0001" in fake.targets


def test_v2_marker_of_a_reused_pid_is_closed(fake, cache):
    fake.add("REUS0001", _marker_url(_v2(os.getpid(), "Mon Jan  1 00:00:00 2001")))
    browser._reap_owned(fake.port, coordinated=False)
    assert "REUS0001" in fake.closed


def test_ps_failure_spares_a_v2_marker(fake, cache, monkeypatch):
    fake.add("PSF00001", _marker_url(_v2(os.getpid(), LSTART)))
    monkeypatch.setattr(browser, "_proc_lstart", lambda pid: None)
    browser._reap_owned(fake.port, coordinated=False)
    assert "PSF00001" in fake.targets


def test_legacy_marker_within_the_grace_is_spared(fake, cache):
    fake.add("LEG00001", _marker_url("0b" * 16))
    _seen(cache, "LEG00001", browser.ORPHAN_MARKER_GRACE_S - 60)
    browser._reap_owned(fake.port, coordinated=False)
    assert "LEG00001" in fake.targets


def test_legacy_marker_after_the_grace_is_closed(fake, cache):
    fake.add("LEG00002", _marker_url("0c" * 16))
    _seen(cache, "LEG00002", browser.ORPHAN_MARKER_GRACE_S + 60)
    report = browser._reap_owned(fake.port, coordinated=False)
    assert "LEG00002" in fake.closed and report.orphans.closed


@pytest.mark.parametrize("how", ["live", "unknown", "tmp", "tid"])
def test_a_marker_any_ledger_names_is_never_an_orphan(fake, cache, how):
    marker = _v2(_dead_pid(), LSTART)  # would be an orphan on its own
    fake.add("NAMED001", _marker_url(marker))
    entry = {"marker": marker, "tid": None, "parent": None, "created": "x"}
    if how == "tid":
        entry = {"marker": None, "tid": "NAMED001", "parent": None, "created": "x"}
    rec = {"pid": os.getpid(), "pid_start_time": _own_lstart(), "entries": [entry]}
    if how == "unknown":
        rec["pid_start_time"] = None  # live pid, start unknown → owner unknown
    name = f"{os.getpid()}-abcd1234.json"
    if how == "tmp":
        name = f".{os.getpid()}-abcd1234.json.1a2b.tmp"
    _write_ledger(cache, name, rec)
    report = browser._reap_owned(fake.port, coordinated=False)
    assert "NAMED001" in fake.targets and not report.orphans.closed


def test_an_unreadable_ledger_stops_the_rule(fake, cache, capsys):
    fake.add("ORPH0002", _marker_url(_v2(_dead_pid(), LSTART)))
    _write_ledger(cache, f"{os.getpid()}-garbage1.json", "{not json")
    assert browser.cmd_reap_owned(fake.port) == 1
    assert "ORPH0002" in fake.targets
    assert "unreadable" in capsys.readouterr().err


def test_the_last_page_is_never_closed(fake, cache):
    fake.targets.pop(KEEP)
    fake.add("ORPH0003", _marker_url(_v2(_dead_pid(), LSTART)))
    browser._reap_owned(fake.port, coordinated=False)
    assert "ORPH0003" in fake.targets and not fake.closed


def test_a_url_changed_before_the_close_is_spared(fake, cache, monkeypatch):
    fake.add("ORPH0004", _marker_url(_v2(_dead_pid(), LSTART)))
    real = browser._target_snapshot
    calls: list[int] = []

    def snapshot(port, budget_s=3.0):
        calls.append(1)
        if len(calls) > 1:  # the fresh re-check: the tab was navigated meanwhile
            fake.targets["ORPH0004"].url = "https://now.example/"
        return real(port, budget_s)

    monkeypatch.setattr(browser, "_target_snapshot", snapshot)
    browser._reap_owned(fake.port, coordinated=False)
    assert "ORPH0004" in fake.targets and len(calls) >= 2


def test_dry_run_writes_nothing_and_closes_nothing(fake, cache, capsys):
    fake.add("ORPH0005", _marker_url(_v2(_dead_pid(), LSTART)))
    fake.add("LEG00003", _marker_url("0d" * 16))
    before = _snapshot(cache)
    assert browser.cmd_reap_owned(fake.port, dry_run=True) == 0
    assert _snapshot(cache) == before
    assert not fake.closed
    assert not (cache / browser.TABSTATE_NAME).exists()
    out = capsys.readouterr().out
    assert "would close: orphan marker (v2) [id ORPH0005]" in out
    assert "LEG00003" not in out


def test_reap_idle_skipped_75_legacy_marker_still_aged(fake, cache, monkeypatch):
    fake.add("LEG00004", _marker_url("0e" * 16))
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: None)
    rc = browser.cmd_reap_idle(
        fake.port, dry_run=False, idle_h=None, max_n=20, all_instances=False, quiet=True
    )
    assert rc == browser.BUSY_RC
    # The gated run still observes (tp#3013 B2): the marker's clock started.
    gated = _first_seen(cache, "LEG00004")
    assert isinstance(gated, float)
    browser._reap_owned(fake.port, coordinated=False)
    seen = _first_seen(cache, "LEG00004")
    assert seen == gated and "LEG00004" in fake.targets
    _seen(cache, "LEG00004", browser.ORPHAN_MARKER_GRACE_S + 1)
    browser._reap_owned(fake.port, coordinated=False)
    assert "LEG00004" in fake.closed


def test_observation_keeps_opener_created_and_via(fake, cache):
    fake.add("BLANK001", "about:blank")
    state = browser._tabstate_empty()
    state["targets"]["BLANK001"] = {"created": 1.0, "via": "open", "opener": {"pid": 1}}
    (cache / browser.TABSTATE_NAME).write_text(json.dumps(state), encoding="utf-8")
    browser._reap_owned(fake.port, coordinated=False)
    entry = json.loads((cache / browser.TABSTATE_NAME).read_text())["targets"]
    assert entry["BLANK001"]["via"] == "open" and entry["BLANK001"]["created"] == 1.0
    assert entry["BLANK001"]["opener"] == {"pid": 1}
    assert "first_seen" in entry["BLANK001"] and KEEP not in entry


# --- B3: blank trim + about:blank start URL + startup record ------------------------

OLD = 3 * 3600.0  # idle well past BLANK_GRACE_S


def _page(tid: str, url: str) -> dict:
    return {"targetId": tid, "type": "page", "url": url, "title": ""}


def _state(**entries: dict) -> dict:
    state: dict = browser._tabstate_empty()
    state["targets"].update(entries)
    return state


def _ids(infos: list[dict]) -> list[str]:
    return sorted(str(i["targetId"]) for i in infos)


def _extras(pages, state, owned=frozenset(), restricted=False, now=None):
    now = time.time() if now is None else now
    return _ids(browser._blank_extras(pages, state, set(owned), restricted, now))


def test_blank_trim_keeps_exactly_one_and_prefers_about_blank():
    now = time.time()
    pages = [
        _page("NTP1", "chrome://newtab/"),
        _page("B1", "about:blank"),
        _page("B2", "about:blank"),
        _page("W1", "https://work.example/"),
    ]
    state = _state(
        NTP1={"first_seen": now - OLD - 100},  # oldest, but the NTP
        B1={"first_seen": now - OLD - 50},
        B2={"first_seen": now - OLD},
    )
    assert _extras(pages, state, now=now) == ["B2", "NTP1"]


def test_blank_trim_grace_pinned_and_last_page():
    now = time.time()
    pages = [_page("B1", "about:blank"), _page("B2", "about:blank")]
    young = _state(B1={"first_seen": now - OLD}, B2={"first_seen": now - 60})
    assert not _extras(pages, young, now=now)
    pinned = _state(
        B1={"first_seen": now - OLD}, B2={"first_seen": now - OLD + 1, "keep": True}
    )
    # The pinned one is never closed, so it is the survivor: the other goes.
    assert _extras(pages, pinned, now=now) == ["B1"]
    assert not _extras([pages[0]], _state(B1={"first_seen": now - OLD}), now=now)


def test_blank_trim_never_a_ledger_tab():
    now = time.time()
    pages = [_page("B1", "about:blank"), _page("B2", "about:blank")]
    state = _state(B1={"first_seen": now - OLD}, B2={"first_seen": now - OLD})
    assert not _extras(pages, state, owned={"B2"}, now=now)


def test_marker_urls_are_never_blank():
    now = time.time()
    pages = [
        _page("B1", "about:blank"),
        _page("M1", _marker_url("0f" * 16)),
        _page("X1", "about:blank#x"),
        _page("N2", "chrome://newtab/#x"),
    ]
    state = _state(**{t: {"first_seen": now - OLD} for t in ("B1", "M1", "X1", "N2")})
    assert not _extras(pages, state, now=now)


def test_restricted_trims_only_the_ntp_and_the_startup_blank():
    now = time.time()
    pages = [
        _page("S1", "about:blank"),
        _page("NTP1", "chrome://newtab/"),
        _page("B1", "about:blank"),  # maybe an MCP's tab: never in restricted mode
        _page("W1", "https://work.example/"),
    ]
    state = _state(
        S1={"created": now - OLD - 100, "via": "startup"},
        NTP1={"first_seen": now - OLD},
        B1={"first_seen": now - OLD},
    )
    assert _extras(pages, state, restricted=True, now=now) == ["NTP1", "S1"]
    assert _extras(pages, state, restricted=False, now=now) == ["B1", "NTP1"]


def _old_blanks(fake: FakeCdp, cache: Path) -> None:
    fake.add("B1", "about:blank")
    fake.add("B2", "about:blank")
    now = time.time()
    state = _state(B1={"first_seen": now - OLD - 10}, B2={"first_seen": now - OLD})
    (cache / browser.TABSTATE_NAME).write_text(json.dumps(state), encoding="utf-8")


@pytest.mark.parametrize("unknown", [None, [(1, "mcp")]])
def test_unknown_client_or_no_lsof_restricts_the_pass(
    fake, cache, monkeypatch, unknown
):
    _old_blanks(fake, cache)
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: unknown)
    run = browser._blank_trim_pass(fake.port, dry_run=False)
    assert run.restricted and not run.closed and not fake.closed


def test_blank_trim_pass_closes_the_extra_and_drops_its_state(fake, cache, monkeypatch):
    _old_blanks(fake, cache)
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: [])
    run = browser._blank_trim_pass(fake.port, dry_run=False)
    assert fake.closed == ["B2"] and len(run.closed) == 1 and not run.failed
    targets = json.loads((cache / browser.TABSTATE_NAME).read_text())["targets"]
    assert "B2" not in targets and "B1" in targets


def test_blank_trim_dry_run_closes_and_writes_nothing(fake, cache, monkeypatch):
    _old_blanks(fake, cache)
    before = (cache / browser.TABSTATE_NAME).read_text()
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: [])
    run = browser._blank_trim_pass(fake.port, dry_run=True)
    assert len(run.would) == 1 and not fake.closed
    assert (cache / browser.TABSTATE_NAME).read_text() == before


def test_blank_trim_pass_spares_a_ledger_root_and_its_child(fake, cache, monkeypatch):
    _old_blanks(fake, cache)
    fake.targets["B2"].opener = "ROOT0001"  # a popup of a ledgered tab
    fake.add("ROOT0001", "about:blank")
    rec = {
        "pid": os.getpid(),
        "pid_start_time": _own_lstart(),
        "entries": [
            {"marker": None, "tid": "ROOT0001", "parent": None, "created": "x"}
        ],
    }
    _write_ledger(cache, f"{os.getpid()}-abcd1234.json", rec)
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: [])
    run = browser._blank_trim_pass(fake.port, dry_run=False)
    assert not fake.closed and not run.closed


def test_an_unreadable_ledger_trims_nothing(fake, cache, monkeypatch):
    _old_blanks(fake, cache)
    _write_ledger(cache, f"{os.getpid()}-garbage1.json", "{not json")
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: [])
    run = browser._blank_trim_pass(fake.port, dry_run=False)
    assert run.error and not fake.closed


def test_startup_page_is_recorded_as_startup_not_open(fake, cache):
    fake.add("START001", "about:blank")
    browser._tabstate_record_startup(fake.port, wait_s=0.5)
    entry = json.loads((cache / browser.TABSTATE_NAME).read_text())["targets"]
    assert entry["START001"]["via"] == "startup" and "opener" not in entry["START001"]
    assert KEEP not in entry


def test_launch_passes_about_blank_as_the_last_flag(cache, monkeypatch):
    seen: list[list[str]] = []

    class Stop(Exception):
        pass

    def launch(binary, flags, headless=False):
        seen.append(list(flags))
        raise Stop

    monkeypatch.setattr(browser, "PROFILE_DIR", cache / "profile")
    for name, value in {
        "_launch_guard": lambda port: None,
        "_clear_session_restore": lambda: None,
        "_chromium_binary": lambda: "/nonexistent/chrome",
        "_headless_user_agent": lambda binary: None,
        "_proxy_flags": lambda: [],
        "_apply_profile_prefs": lambda: None,
        "_lifecycle_write": lambda *a, **k: {"nonce": "n"},
        "_launch_browser": launch,
    }.items():
        monkeypatch.setattr(browser, name, value)
    with pytest.raises(Stop):
        browser._launch_and_record(1, headless=True)
    assert seen and seen[0][-1] == "about:blank"


# --- B4: MCP orphans ----------------------------------------------------------------

NPM_MCP = "npm exec @playwright/mcp@0.0.76 --cdp-endpoint http://{host}:{port}"
NODE_MCP = (
    "node /Users/x/.npm/_npx/c44b/node_modules/.bin/playwright-mcp "
    "--cdp-endpoint http://{host}:{port}"
)


def _row(pid: int, ppid: int, cmd: str, lstart: str = LSTART):
    return browser.PsRow(pid, ppid, lstart, cmd)


def _pair(npm_pid: int, parent: int, port: int = 9222, host: str = "localhost"):
    return [
        _row(npm_pid, parent, NPM_MCP.format(host=host, port=port)),
        _row(npm_pid + 1, npm_pid, NODE_MCP.format(host=host, port=port)),
    ]


def _groups(rows, port: int = 9222) -> list[list[int]]:
    return [[r.pid for r in g] for g in browser._mcp_orphans(rows, port)]


def test_mcp_group_with_ppid_1_is_an_orphan_npm_and_node_as_one_group():
    rows = _pair(100, 1)
    assert _groups(rows) == [[100, 101]]


def test_mcp_with_a_live_parent_of_any_name_is_spared():
    claude = _row(50, 1, "claude --resume abc")
    other = _row(60, 1, "/usr/bin/python3 some_tool.py")
    rows = [claude, other, *_pair(100, 50), *_pair(200, 60)]
    assert not _groups(rows)


def test_mcp_on_another_port_or_without_endpoint_is_spared():
    rows = [
        *_pair(100, 1, port=9223),
        _row(300, 1, "npm exec @playwright/mcp@0.0.76"),
        _row(400, 1, "node /x/playwright-mcp --cdp-endpoint http://localhost:92221"),
        _row(
            500,
            1,
            "python3 fake.py @playwright/mcp --cdp-endpoint http://localhost:9222",
        ),
    ]
    assert not _groups(rows)
    assert _groups(rows, port=9223) == [[100, 101]]


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_mcp_endpoint_host_localhost_or_loopback(host):
    assert _groups(_pair(100, 1, host=host)) == [[100, 101]]
    assert not _groups(_pair(100, 1, host="10.0.0.5"))


def test_mcp_node_child_orphaned_alone_is_its_own_group():
    rows = [_row(101, 1, NODE_MCP.format(host="127.0.0.1", port=9222))]
    assert _groups(rows) == [[101]]


def test_ps_rows_parse_this_process():
    rows = browser._ps_rows()
    assert rows is not None
    me = next(r for r in rows if r.pid == os.getpid())
    assert me.ppid == os.getppid()
    own = browser._proc_lstart(os.getpid())
    assert own and browser._ws_norm(own) == me.lstart


class _Procs:
    """A fake process table: pid → lstart; os.kill records and may kill."""

    def __init__(self, table: dict[int, str], dies_on: dict[int, int]):
        self.table = dict(table)
        self.dies_on = dies_on  # pid → the signal that ends it
        self.sent: list[tuple[int, int]] = []

    def lstart(self, pid: int) -> str | None:
        return self.table.get(pid)

    def kill(self, pid: int, sig: int) -> None:
        if pid not in self.table:
            raise ProcessLookupError(pid)
        self.sent.append((pid, sig))
        if self.dies_on.get(pid) == sig:
            del self.table[pid]


def _fake_procs(monkeypatch, procs: _Procs) -> None:
    monkeypatch.setattr(browser, "_proc_lstart", procs.lstart)
    monkeypatch.setattr(browser.os, "kill", procs.kill)
    monkeypatch.setattr(browser, "MCP_TERM_WAIT_S", 0.3)
    monkeypatch.setattr(browser, "MCP_REAP_BUDGET_S", 0.8)


def test_mcp_kill_term_then_kill_with_lstart_recheck(cache, monkeypatch):

    group = _pair(100, 1)
    procs = _Procs(
        {100: LSTART, 101: LSTART},
        {100: signal.SIGTERM, 101: signal.SIGKILL},
    )
    _fake_procs(monkeypatch, procs)
    run = browser.McpReapRun()
    browser._mcp_kill_groups([group], run)
    assert procs.sent == [
        (100, signal.SIGTERM),
        (101, signal.SIGTERM),
        (101, signal.SIGKILL),
    ]
    assert len(run.killed) == 1 and not run.failed


def test_mcp_pid_reused_between_signals_is_never_killed(cache, monkeypatch):

    group = _pair(100, 1)
    procs = _Procs({100: LSTART, 101: LSTART}, {100: signal.SIGTERM})

    def kill(pid: int, sig: int) -> None:
        procs.sent.append((pid, sig))
        if pid == 101:  # 101 exits on TERM and its pid is taken by a newcomer
            procs.table[101] = "Fri Nov  7 10:00:00 2026"
        elif procs.dies_on.get(pid) == sig:
            del procs.table[pid]

    monkeypatch.setattr(browser, "_proc_lstart", procs.lstart)
    monkeypatch.setattr(browser.os, "kill", kill)
    monkeypatch.setattr(browser, "MCP_TERM_WAIT_S", 0.3)
    run = browser.McpReapRun()
    browser._mcp_kill_groups([group], run)
    assert (101, signal.SIGKILL) not in procs.sent
    assert procs.sent == [(100, signal.SIGTERM), (101, signal.SIGTERM)]
    assert len(run.killed) == 1


def test_mcp_pid_reused_before_the_first_signal_is_never_signalled(cache, monkeypatch):
    group = _pair(100, 1)
    procs = _Procs({100: "Fri Nov  7 10:00:00 2026"}, {})
    _fake_procs(monkeypatch, procs)
    run = browser.McpReapRun()
    browser._mcp_kill_groups([group], run)
    assert not procs.sent and len(run.killed) == 1


def test_mcp_refused_signal_is_a_failure(cache, monkeypatch):

    group = _pair(100, 1)
    procs = _Procs({100: LSTART, 101: LSTART}, {101: signal.SIGTERM})

    def kill(pid: int, sig: int) -> None:
        if pid == 100:
            raise PermissionError(pid)
        procs.kill(pid, sig)

    monkeypatch.setattr(browser, "_proc_lstart", procs.lstart)
    monkeypatch.setattr(browser.os, "kill", kill)
    monkeypatch.setattr(browser, "MCP_TERM_WAIT_S", 0.3)
    run = browser.McpReapRun()
    browser._mcp_kill_groups([group], run)
    assert run.failed and not run.killed


def test_mcp_pass_dry_run_and_ps_failure(cache, monkeypatch):
    monkeypatch.setattr(browser, "_ps_rows", lambda: _pair(100, 1))
    monkeypatch.setattr(
        browser, "_mcp_kill_groups", lambda *a: pytest.fail("dry run killed")
    )
    run = browser._mcp_reap_pass(9222, dry_run=True)
    assert run.would == ["orphaned playwright-mcp pid 100 (+1 child)"]
    monkeypatch.setattr(browser, "_ps_rows", lambda: None)
    run = browser._mcp_reap_pass(9222, dry_run=False)
    assert run.error and not run.killed


# --- B5: `reap` umbrella + detached reap after `up` ---------------------------------


def _reapable(fake: FakeCdp, cache: Path) -> None:
    """A dead owner's v2 marker, two old blanks (one extra) — all reapable."""
    _old_blanks(fake, cache)
    fake.add("ORPH0001", _marker_url(_v2(_dead_pid(), LSTART)))


def _step_spies(monkeypatch, rcs: dict[str, object]) -> list[str]:
    called: list[str] = []

    def spy(name: str):
        def step(port, opts):
            called.append(name)
            rc = rcs.get(name, 0)
            if isinstance(rc, BaseException):
                raise rc
            return rc

        return step

    for name in ("owned", "blank", "idle", "mcp"):
        monkeypatch.setattr(browser, f"_reap_step_{name}", spy(name))
    return called


def test_reap_dry_run_persists_closes_and_kills_nothing(
    fake, cache, monkeypatch, capsys
):
    _reapable(fake, cache)
    before = (cache / browser.TABSTATE_NAME).read_text()
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: [])
    monkeypatch.setattr(browser, "_ps_rows", lambda: _pair(100, 1, port=fake.port))
    monkeypatch.setattr(browser, "_mcp_kill_groups", lambda *a: pytest.fail("killed"))
    rc = browser._reap_this_instance(fake.port, browser.ReapOpts(dry_run=True))
    out = capsys.readouterr().out
    assert rc == 0 and not fake.closed
    assert (cache / browser.TABSTATE_NAME).read_text() == before
    assert not (cache / "clients").exists() or not list((cache / "clients").iterdir())
    assert "would close: orphan marker (v2)" in out and "would close: blank" in out
    assert "would kill: orphaned playwright-mcp pid 100" in out


def test_reap_real_run_closes_marker_and_extra_blank(fake, cache, monkeypatch):
    _reapable(fake, cache)
    monkeypatch.setattr(browser, "_unknown_cdp_clients", lambda port, **_kw: [])
    monkeypatch.setattr(browser, "_ps_rows", lambda: [])
    rc = browser._reap_this_instance(fake.port, browser.ReapOpts(quiet=True))
    assert rc == 0
    assert sorted(fake.closed) == ["B2", "ORPH0001"] and KEEP in fake.targets


def test_reap_orphans_only_skips_blank_idle_and_mcp(fake, monkeypatch):
    called = _step_spies(monkeypatch, {})
    opts = browser.ReapOpts(orphans_only=True)
    assert browser._reap_this_instance(fake.port, opts) == 0
    assert called == ["owned"]


def test_reap_system_exit_in_one_step_does_not_stop_the_next(fake, monkeypatch, capsys):
    called = _step_spies(
        monkeypatch, {"owned": SystemExit(75), "blank": SystemExit("❌ lease")}
    )
    rc = browser._reap_this_instance(fake.port, browser.ReapOpts())
    assert called == ["owned", "blank", "idle", "mcp"] and rc == browser.BUSY_RC
    assert "skipped" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("rcs", "want"),
    [
        ({}, 0),
        ({"idle": 75}, 75),
        ({"idle": 75, "mcp": 1}, 1),
        ({"blank": RuntimeError("boom")}, 1),
    ],
)
def test_reap_exit_aggregation(fake, monkeypatch, rcs, want):
    called = _step_spies(monkeypatch, rcs)
    assert browser._reap_this_instance(fake.port, browser.ReapOpts()) == want
    assert len(called) == 4


def test_reap_overall_deadline_skips_the_rest(fake, monkeypatch):
    called = _step_spies(monkeypatch, {})
    monkeypatch.setattr(browser, "REAP_TOTAL_S", 0.0)
    assert browser._reap_this_instance(fake.port, browser.ReapOpts()) == 75
    assert not called


def test_reap_browser_down_is_nothing_to_do(monkeypatch):
    called = _step_spies(monkeypatch, {})
    monkeypatch.setattr(browser, "_is_up", lambda port: False)
    assert browser._reap_this_instance(1, browser.ReapOpts()) == 0 and not called


def test_reap_after_up_spawns_at_most_once_per_interval(cache, monkeypatch):
    spawned: list[list[str]] = []

    class Popen:  # pylint: disable=too-few-public-methods
        def __init__(self, argv, **kw):
            assert kw["start_new_session"] and kw["stdin"] is subprocess.DEVNULL
            spawned.append(list(argv))

    monkeypatch.setattr(browser.subprocess, "Popen", Popen)
    assert browser._reap_after_up(9222)
    assert not browser._reap_after_up(9222)
    assert spawned and spawned[0][-3:] == ["reap", "-o", "-q"]
    assert "9222" in spawned[0]
    stamp = cache / browser.REAP_AFTER_UP_STAMP
    old = time.time() - browser.REAP_AFTER_UP_INTERVAL_S - 5
    os.utime(stamp, (old, old))
    assert browser._reap_after_up(9222) and len(spawned) == 2


def test_reap_help_lists_every_flag():
    r = subprocess.run(
        [sys.executable, str(_BROWSER_PY), "reap", "-h"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.returncode == 0
    for flag in ("-n", "-A", "-q", "-I", "-o"):
        assert f"{flag}, --" in r.stdout


# --- tp#3020 B3: a dry run writes nothing in the cache dir ---------------------


@pytest.fixture
def quiet_cache(tmp_path, tmp_path_factory, monkeypatch):
    """`cache`, but the journal in a SIBLING dir: any journal write is visible."""
    journal_dir = tmp_path_factory.mktemp("journal")
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    journal = journal_dir / "journal.jsonl"
    monkeypatch.setenv("CLAUDE_BROWSER_CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("CLAUDE_BROWSER_JOURNAL_FILE", str(journal))
    monkeypatch.delenv("CLAUDE_BROWSER_LEASE_HELD", raising=False)
    monkeypatch.delenv(browser.MAINTENANCE_ENV, raising=False)
    for name, value in {
        "CACHE_DIR": cache_dir,
        "LIFECYCLE_FILE": cache_dir / ".browser-lifecycle.json",
        "CLIENTS_DIR": cache_dir / "clients",
        "REGISTRY_GATE": cache_dir / "clients" / ".registry.lock",
        "INTERACTION_LOCK": cache_dir / "interaction.lock",
        "MAINTENANCE_FILE": cache_dir / "maintenance.json",
        "MAINTENANCE_LOCK": cache_dir / ".maintenance.lock",
    }.items():
        monkeypatch.setattr(browser, name, value)
    monkeypatch.setattr(browser, "CLOSE_OWNED_CONFIRM_S", 0.3)
    browser._ACTIVE_DEADLINE.clear()
    browser._SELF_LSTART.clear()
    yield cache_dir, journal
    browser._ACTIVE_DEADLINE.clear()
    browser._SELF_LSTART.clear()


def _snapshot(root: Path) -> dict[str, bytes | None]:
    return {
        str(p.relative_to(root)): (p.read_bytes() if p.is_file() else None)
        for p in sorted(root.rglob("*"))
    }


def _dead_json_ledger(cache: Path, fake: FakeCdp) -> tuple[str, int]:
    """A dead owner's ledger with ONLY its .json: a tab and its popup are open."""
    pid = _dead_pid()
    stem = f"{pid}-deadbeef"
    entry = {"marker": None, "tid": "ROOT0001", "parent": None, "created": "x"}
    _write_ledger(
        cache,
        f"{stem}.json",
        {"pid": pid, "pid_start_time": "x", "entries": [entry]},
    )
    fake.add("ROOT0001", "https://x.example/")
    fake.add("POPUP001", "https://pop.example/", opener="ROOT0001")
    return stem, pid


def test_b3_reap_owned_preview_writes_nothing(fake, quiet_cache):
    cache, journal = quiet_cache
    _dead_json_ledger(cache, fake)
    before = _snapshot(cache)
    report = browser._reap_owned(fake.port, dry_run=True, coordinated=True)
    assert _snapshot(cache) == before
    assert not (cache / browser.OWNED_REAPER_LOCK_NAME).exists()
    assert not journal.exists() and not fake.closed
    assert report.would_close == ["POPUP001", "ROOT0001"]


def test_b3_full_reap_dry_run_writes_nothing(fake, quiet_cache, monkeypatch):
    cache, journal = quiet_cache
    _dead_json_ledger(cache, fake)
    clients = cache / "clients"
    clients.mkdir()
    stale = clients / f"{_dead_pid()}.json"
    stale.write_text(json.dumps({"pid": 1, "port": fake.port}), encoding="utf-8")
    monkeypatch.setattr(browser, "_established_cdp_clients", lambda port: [])
    monkeypatch.setattr(browser, "_ps_rows", lambda: [])
    before = _snapshot(cache)
    rc = browser.cmd_reap(
        fake.port, browser.ReapOpts(dry_run=True), all_instances=False
    )
    assert rc == 0
    assert _snapshot(cache) == before
    assert not fake.closed and not journal.exists()
    assert browser._registry_live_clients() == []  # a normal scan still prunes
    assert not stale.exists()


def test_b3_reap_owned_dry_run_registers_nothing(fake, quiet_cache, capsys):
    cache, journal = quiet_cache
    _dead_json_ledger(cache, fake)
    before = _snapshot(cache)
    assert browser.cmd_reap_owned(fake.port, dry_run=True) == 0
    assert _snapshot(cache) == before
    assert not (cache / "clients").exists()
    assert not (cache / "interaction.lock").exists() and not journal.exists()
    assert "would close" in capsys.readouterr().out


def test_b3_reap_owned_dry_run_foreign_maintenance_returns_busy(
    fake, quiet_cache, capsys
):
    cache, journal = quiet_cache
    _dead_json_ledger(cache, fake)
    rec = {
        "owner_nonce": "f" * 32,
        "pid": os.getpid(),
        "pid_start_time": browser._proc_lstart(os.getpid()),
        "site": "slack",
        "mode": "B",
        "state": "active",
        "owned_targets": [],
        "paused": [],
        "started": "2026-10-09T10:00:00+0200",
        "heartbeat": time.time(),
        "until": time.time() + 600,
    }
    (cache / "maintenance.json").write_text(json.dumps(rec), encoding="utf-8")
    before = _snapshot(cache)
    rc = browser.cmd_reap_owned(fake.port, dry_run=True)
    assert rc == browser.BUSY_RC
    assert _snapshot(cache) == before and not journal.exists() and not fake.closed
    assert capsys.readouterr().err


def test_b3_dry_run_reports_flocked_ledger_live(fake, quiet_cache):
    cache, _journal = quiet_cache
    stem, _pid = _dead_json_ledger(cache, fake)
    lock = cache / "owned" / f"{stem}.lock"
    lock.touch()
    fd = os.open(str(lock), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        report = browser._reap_owned(fake.port, dry_run=True, coordinated=True)
        assert report.skipped == {stem: "live"} and not report.would_close
        other = os.open(str(lock), os.O_RDWR)
        try:  # the holder's flock survived the probe
            with pytest.raises(OSError):
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
        finally:
            os.close(other)
    finally:
        os.close(fd)


def test_b3_dry_run_busy_when_reaper_holds_gate(fake, quiet_cache):
    cache, _journal = quiet_cache
    _dead_json_ledger(cache, fake)
    gate = cache / browser.OWNED_REAPER_LOCK_NAME
    gate.touch()
    fd = os.open(str(gate), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = _snapshot(cache)
        report = browser._reap_owned(fake.port, dry_run=True, coordinated=True)
        assert report.busy and not report.would_close
        assert _snapshot(cache) == before
    finally:
        os.close(fd)


def test_b3_overlapping_read_only_probes_do_not_collide(fake, quiet_cache):
    cache, _journal = quiet_cache
    _dead_json_ledger(cache, fake)
    gate = cache / browser.OWNED_REAPER_LOCK_NAME
    gate.touch()
    fd = os.open(str(gate), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)  # another dry run, mid-probe
        report = browser._reap_owned(fake.port, dry_run=True, coordinated=True)
        assert not report.busy and report.would_close == ["POPUP001", "ROOT0001"]
    finally:
        os.close(fd)


def test_b3_dry_run_unreadable_snapshot_reports_left(
    fake, quiet_cache, monkeypatch, capsys
):
    cache, _journal = quiet_cache
    stem, _pid = _dead_json_ledger(cache, fake)
    monkeypatch.setattr(browser, "_target_snapshot", lambda *a, **_kw: None)
    monkeypatch.setattr(browser, "_port_refuses", lambda *a, **_kw: False)
    report = browser._reap_owned(fake.port, dry_run=True, coordinated=True)
    assert report.left == [f"{stem}:ROOT0001"] and not report.would_close
    rc = browser._reap_step_owned(fake.port, browser.ReapOpts(dry_run=True))
    assert rc == 1 and "still open" in capsys.readouterr().err


def test_b3_real_reap_of_lockless_dead_ledger_still_closes(fake, quiet_cache):
    cache, _journal = quiet_cache
    stem, _pid = _dead_json_ledger(cache, fake)
    report = browser._reap_owned(fake.port, coordinated=True)
    assert sorted(fake.closed) == ["POPUP001", "ROOT0001"]
    assert report.owners == [stem]
    assert not (cache / "owned" / f"{stem}.json").exists()


@pytest.mark.parametrize("sub", ["reap", "reap-owned"])
def test_b3_cli_dry_run_writes_nothing(fake, quiet_cache, sub):
    cache, journal = quiet_cache
    _dead_json_ledger(cache, fake)
    before = _snapshot(cache)
    env = {k: v for k, v in os.environ.items() if k != browser.MAINTENANCE_ENV}
    env["CLAUDE_BROWSER_CACHE_DIR"] = str(cache)
    env["CLAUDE_BROWSER_JOURNAL_FILE"] = str(journal)
    proc = subprocess.run(
        [sys.executable, str(_BROWSER_PY), "--cdp-port", str(fake.port), sub, "-n"],
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert proc.returncode in (0, 1), proc.stderr
    assert _snapshot(cache) == before
    assert not journal.exists() and not fake.closed
