"""The every-minute Access sweep: its short clean pass against the full sweep.

`bin/access_sweep_fast.py` may only ever say "clean", and only when
browser_impl.py would say so too. Every case runs the full sweep alone and the
LaunchAgent's call on equal fake browsers (a real loopback HTTP + websocket
server, no Chromium) and compares what is left behind: the cookies, the CDP
writes, the state files, the outcome report, the output and the exit code.

The last tests cover the line stamps of `access_sweep.py` itself, on a copy
of the script beside fake modules.

Run: uv run --no-sync pytest tests/test_access_sweep_fast.py
"""

from __future__ import annotations

# pylint: disable=import-error,redefined-outer-name,protected-access
import calendar
import contextlib
import fcntl
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import websockets.sync.server as ws_server
from websockets.datastructures import Headers
from websockets.http11 import Request, Response
from ws3_fixtures import load_script

from broker import access_team

APP = {"name": "CF_Authorization", "value": "v", "domain": "app.example", "path": "/"}
TEAM = {**APP, "domain": "x.cloudflareaccess.com"}
CALL = ["-A", "-q", "-S"]
PINS = (
    "CLAUDE_BROWSER_INSTANCE",
    "CLAUDE_BROWSER_CDP_PORT",
    "CLAUDE_BROWSER_CACHE_DIR",
)


class Fake:  # pylint: disable=too-many-instance-attributes
    """A browser: `jar` over CDP; `on_read(n)` runs before the n-th jar read
    (1, 2, …) and may change it or answer something else."""

    def __init__(self, jar: list[Any]) -> None:
        self.jar = jar
        self.reads = 0
        self.methods: list[str] = []
        self.clients: list[dict[str, Any]] = []
        self.on_read: Callable[[int], dict[str, Any] | None] = lambda _n: None
        self.http_status = 200
        self.clients_dir = Path()
        self.server = ws_server.serve(
            self._handle, "127.0.0.1", 0, process_request=self._http, compression=None
        )
        self.port = int(self.server.socket.getsockname()[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _http(self, _conn: Any, request: Request) -> Response | None:
        if request.path != "/json/version":
            return None
        url = f"ws://127.0.0.1:{self.port}/devtools/browser/one"
        body = json.dumps({"webSocketDebuggerUrl": url}).encode()
        size = {"Content-Length": str(len(body))}
        return Response(self.http_status, "x", Headers(size), body)

    def _handle(self, conn: ws_server.ServerConnection) -> None:
        for raw in conn:
            msg = json.loads(raw)
            self.methods.append(msg["method"])
            answer: dict[str, Any] | None = None
            if msg["method"] == "Storage.setCookies":
                gone = {c["name"] for c in msg["params"]["cookies"]}
                self.jar = [c for c in self.jar if c not in _team(self.jar, gone)]
            else:
                self.reads += 1
                for path in self.clients_dir.glob("*.json"):
                    self.clients.append(json.loads(path.read_text(encoding="utf-8")))
                answer = self.on_read(self.reads)
            result = {"cookies": self.jar} if "get" in msg["method"] else {}
            conn.send(json.dumps({"id": msg["id"], **(answer or {"result": result})}))


def _team(jar: list[Any], names: set[str]) -> list[Any]:
    return [
        c
        for c in jar
        if isinstance(c, dict)
        and access_team.is_team_host(str(c.get("domain")), "")
        and c["name"] in names
    ]


#: browser_impl's files of a pass, below the cache directory.
FILES = {
    "ACCESS_SWEEP_STATE_FILE": "access-sweep.json",
    "ACCESS_SWEEP_TIMEOUTS_FILE": "access-sweep-timeouts.json",
    "CLIENTS_DIR": "clients",
    "REGISTRY_GATE": "clients/.registry.lock",
    "MAINTENANCE_FILE": "maintenance.json",
}


class Env(NamedTuple):
    """The two programs, both on one throwaway home directory."""

    impl: Any
    entry: Any
    cache: Path
    outcome: Path


@pytest.fixture(scope="module")
def programs(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Env]:
    """browser_impl.py and access_sweep.py, loaded with HOME on a temp dir."""
    home = tmp_path_factory.mktemp("home")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("HOME", str(home))
        for name in PINS:
            mp.delenv(name, raising=False)
        mp.setenv(access_team.EDGE_FILE_ENV, str(home / "missing.json"))
        impl = load_script("browser_access_fast_test", "bin/browser_impl.py")
        entry = load_script("access_sweep_fast_entry_test", "bin/access_sweep.py")
        mp.setitem(sys.modules, "browser_impl", impl)
        cache = home / ".cache" / "claude-browser"
        assert {n: getattr(impl, n) for n in FILES} == {
            n: cache / path for n, path in FILES.items()
        }
        assert entry.fast.cache_dir("") == str(cache)
        yield Env(impl, entry, cache, home / "outcome")


def _state(cache: Path) -> dict[str, Any]:
    """The state files with every pass time replaced by a word."""
    out: dict[str, Any] = {}
    for name in ("access-sweep.json", "access-sweep-timeouts.json"):
        text = (cache / name).read_text(encoding="utf-8")
        text = re.sub(r"20\d\d-\d\d-\d\dT[\d:]+[+-]\d{4}", "AT", text)
        out[name] = re.sub(
            r'"(ts|failure_journal_ts|journal_ts)": \d{10}\.\d+', r'"\1": 0', text
        )
    out["journal"] = [
        json.loads(line)["event"]
        for path in cache.glob("journal.jsonl")
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    return out


class Case(NamedTuple):
    """One situation: the jar, whether the short pass may answer, a setup."""

    jar: list[Any]
    short: bool
    setup: Callable[[Fake, Path], object] = lambda _fake, _cache: None


def _late_cookie(fake: Fake, _cache: Path) -> None:
    """A team cookie that lands between the two reads of the short pass and
    is therefore in the jar from the full sweep's first read on."""

    def _on_read(n: int) -> None:
        if n == 2:
            fake.jar = [APP, TEAM]

    fake.on_read = _on_read


def _refuse_reads(fake: Fake, _cache: Path) -> None:
    fake.on_read = lambda _n: {"error": {"code": -1, "message": "no"}}


def _maintenance(_fake: Fake, cache: Path) -> None:
    """A record whose owner is gone: not live, so the full sweep sweeps."""
    rec = {"owner_nonce": "n", "pid": 1, "pid_start_time": "x", "heartbeat": 1.0}
    (cache / "maintenance.json").write_text(json.dumps(rec), encoding="utf-8")


CASES = {
    "clean": Case([APP], True),
    "empty jar": Case([], True),
    "team": Case([APP, TEAM], False),
    "team domain cookie": Case([{**TEAM, "domain": ".x.cloudflareaccess.com"}], False),
    "team parent, upper case": Case(
        [{**TEAM, "domain": "CloudflareAccess.com"}], False
    ),
    "lookalike stays": Case([{**APP, "domain": "evilcloudflareaccess.com"}], False),
    "cookie without domain": Case([APP, {"name": "x"}], False),
    "team cookie between the reads": Case([APP], False, _late_cookie),
    "read refused": Case([TEAM], False, _refuse_reads),
    "http error": Case([TEAM], False, lambda f, _c: setattr(f, "http_status", 500)),
    "stale maintenance record": Case([TEAM], False, _maintenance),
    "damaged state": Case(
        [APP], False, lambda _f, c: (c / "access-sweep.json").write_text("{")
    ),
}


def _run(env: Env, case: Case, run: Callable[[], int]) -> tuple[Any, ...]:
    """`run` on a fresh home and a fresh fake; everything it left behind."""
    shutil.rmtree(env.cache, ignore_errors=True)
    (env.cache / "clients").mkdir(parents=True)
    (env.cache / "clients" / ".registry.lock").touch()
    drop = {"ts": 1700000000.5, "at": "x", "labels": ["a b"]}
    old = {"status": "failed", "last_drop": drop, "failure_journal_ts": time.time() - 9}
    (env.cache / "access-sweep.json").write_text(json.dumps(old), encoding="utf-8")
    seen = {"default": {"timed_out": True, "journal_ts": 1.0}, "alt": 1}
    text = json.dumps(seen)
    (env.cache / "access-sweep-timeouts.json").write_text(text, encoding="utf-8")
    env.outcome.unlink(missing_ok=True)
    env.impl._JOURNAL_NOTES.clear()
    fake = Fake(list(case.jar))
    fake.clients_dir = env.cache / "clients"
    case.setup(fake, env.cache)
    ports = {"": fake.port}
    try:
        with pytest.MonkeyPatch.context() as mp:
            for name in PINS:
                mp.delenv(name, raising=False)
            mp.setenv("HOME", str(env.cache.parent.parent))
            mp.setenv("JOB_OUTCOME_FILE", str(env.outcome))
            mp.setenv("CLAUDE_BROWSER_JOURNAL_FILE", str(env.cache / "journal.jsonl"))
            for const, path in FILES.items():  # conftest.py moved them
                mp.setattr(env.impl, const, env.cache / path)
            mp.setattr(env.impl, "INSTANCE_PORTS", ports)
            mp.setattr(env.impl, "DEFAULT_CDP_PORT", fake.port)
            mp.setattr(env.entry.fast, "INSTANCE_PORTS", ports)
            rc = run()
    finally:
        fake.server.shutdown()
    assert not list(fake.clients_dir.glob("*.json"))  # unregistered again
    state = json.loads(json.dumps(_state(env.cache)).replace(str(fake.port), "PORT"))
    outcome = env.outcome.read_text(encoding="utf-8")
    return rc, fake, state, outcome.replace(str(fake.port), "PORT")


@pytest.mark.parametrize("name", CASES)
def test_the_scheduled_call_leaves_what_the_full_sweep_leaves(
    programs: Env,
    name: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Regression: the short pass must never hide a team cookie, a failure or a
    busy browser, nor write anything the full sweep would not."""
    case = CASES[name]
    imported: list[list[str]] = []
    full = programs.impl.main

    def _full() -> int:
        imported.append(sys.argv[1:])
        return int(full())

    def _alone() -> int:
        monkeypatch.setattr(sys, "argv", ["browser.py", "sweep-access", *CALL])
        return int(full())

    monkeypatch.setattr(sys, "argv", ["access_sweep.py"])
    # The cookie of `_late_cookie` is there from the start for the full sweep.
    late = name == "team cookie between the reads"
    want = _run(programs, Case([APP, TEAM], False) if late else case, _alone)
    want_out = capsys.readouterr()
    monkeypatch.setattr(programs.impl, "main", _full)
    got = _run(programs, case, lambda: int(programs.entry.main(CALL)))
    got_out = capsys.readouterr()

    assert imported == ([] if case.short else [["sweep-access", *CALL]])
    assert (got[0], got[2], got[3]) == (want[0], want[2], want[3])
    assert (got_out.out, got_out.err) == (want_out.out, want_out.err)
    assert got[1].jar == want[1].jar
    writes = [m for m in got[1].methods if m != "Storage.getCookies"]
    assert writes == [m for m in want[1].methods if m != "Storage.getCookies"]
    if case.short:
        assert got[1].methods == want[1].methods == ["Storage.getCookies"] * 2
        mine, theirs = got[1].clients[0], want[1].clients[0]
        assert list(mine) == list(theirs)
        for key in ("pid", "pid_start_time", "tool", "purpose"):
            assert mine[key] == theirs[key]


def test_a_live_guided_login_or_a_held_gate_is_never_read(
    programs: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the short pass must not touch a browser that a guided login
    owns or that is being switched; the full sweep words the refusal."""
    monkeypatch.setattr(programs.impl, "ACCESS_SWEEP_REG_WAIT_S", 0.0)

    def _live(_fake: Fake, cache: Path) -> None:
        rec = {
            "owner_nonce": "n",
            "pid": os.getpid(),
            "pid_start_time": programs.entry.fast.own_lstart(),
            "heartbeat": time.time(),
            "site": "s",
        }
        (cache / "maintenance.json").write_text(json.dumps(rec), encoding="utf-8")

    with contextlib.ExitStack() as stack:

        def _held(_fake: Fake, cache: Path) -> None:
            fh = stack.enter_context(open(cache / "clients" / ".registry.lock", "rb"))
            fcntl.flock(fh, fcntl.LOCK_EX)

        for setup in (_live, _held):
            rc, fake, state, outcome = _run(
                programs,
                Case([TEAM], False, setup),
                lambda: int(programs.entry.main(CALL)),
            )
            assert rc == 0 and not fake.methods and fake.jar == [TEAM]
            assert '"status": "busy"' in state["access-sweep.json"]
            assert outcome.startswith("skipped busy: ")


def test_a_silent_browser_goes_to_the_full_sweep(
    programs: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a browser that never answers must not hold the short pass
    past its budget; then the full sweep reports it."""
    fast = programs.entry.fast
    monkeypatch.setattr(fast, "BUDGET_S", 0.2)
    release = threading.Event()

    def _setup(fake: Fake, _cache: Path) -> None:
        fake.on_read = lambda _n: {"x": release.wait(5)}

    try:
        got = _run(programs, Case([APP], False, _setup), lambda: _short(fast, release))
    except AssertionError:
        release.set()
        raise
    assert got[0] == 1


def _short(fast: Any, release: threading.Event) -> int:
    """1 when the short pass gave up in time (then lets the fake go on)."""
    env = os.environ
    env_ports = fast.INSTANCE_PORTS
    start = time.monotonic()
    done = fast.clean_pass(list(env_ports))
    late = time.monotonic() - start > 2.0
    release.set()
    Path(env["JOB_OUTCOME_FILE"]).touch()
    return int(not done and not late)


def test_the_port_table_is_the_programs(
    programs: Env, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression: a new browser instance the short pass does not know must
    send every run to the full sweep, never leave that browser unswept."""
    fast = programs.entry.fast
    assert fast.ports_current() and fast.running({}) is not None
    other = tmp_path / "identity.py"
    other.write_text('\nROLE_INSTANCE_PORTS = {"admin": 9224, "new": 9226}\n')
    line = fast._PORT_SOURCES[0][1]
    for path in (other, tmp_path / "missing.py"):
        monkeypatch.setattr(fast, "_PORT_SOURCES", ((str(path), line),))
        assert fast.running({}) is None


def test_every_team_domain_is_a_doubt(programs: Env, tmp_path: Path) -> None:
    """Regression: the short pass's test must cover every domain the full
    sweep deletes on, whatever team domain is configured."""
    for team in ("own.cloudflareaccess.com", "dom42.space", "com", ""):
        edge = tmp_path / "edge.json"
        edge.write_text(json.dumps({"team_domain": team}), encoding="utf-8")
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv(access_team.EDGE_FILE_ENV, str(edge))
            access_team._CACHE.clear()
            for domain in (
                "own.cloudflareaccess.com",
                ".Own.CloudflareAccess.com",
                " a.b.cloudflareaccess.com",
                "dom42.space",
                "x.com",
                "",
            ):
                if access_team.is_team_host(domain):
                    assert not programs.entry.fast.no_team_cookie([{"domain": domain}])
    access_team._CACHE.clear()


STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d ")
FAKE_FAST = """import os
def running(env):
    return ["x"]
def clean_pass(up):
    if os.environ["CASE"] == "clean pass crashes":
        raise ValueError("boom")
    return False
"""
FAKE_IMPL = """import sys
def main():
    print("out one")
    print("err two", file=sys.stderr)
    print()
    print("a\\rb")
    sys.stdout.write("no newline")
    raise ValueError("boom")
"""
#: What the fake sweep prints before its traceback.
PRINTED = ["out one", "err two", "", "a\rb"]


def _script_copy(tmp_path: Path) -> Path:
    """`access_sweep.py` beside fakes: never the real sweep, which would reach
    the running browsers."""
    repo = Path(__file__).resolve().parent.parent
    (tmp_path / "bin").mkdir()
    shutil.copy(repo / "job_outcome.py", tmp_path)
    shutil.copy(repo / "bin" / "access_sweep.py", tmp_path / "bin")
    (tmp_path / "bin" / "access_sweep_fast.py").write_text(FAKE_FAST)
    (tmp_path / "bin" / "browser_impl.py").write_text(FAKE_IMPL)
    return tmp_path / "bin" / "access_sweep.py"


def _logged(tmp_path: Path, argv: list[str], **extra: str) -> list[str]:
    """The lines a child leaves in one appended file that takes both streams,
    as under launchd."""
    drop = ("PYTHONUNBUFFERED", "PYTHONPATH", "JOB_OUTCOME_FILE")
    drop += ("AGENT_LOGIN_STAMP_LINES",)
    env = {k: v for k, v in os.environ.items() if k not in drop}
    log = tmp_path / "log"
    log.unlink(missing_ok=True)
    with log.open("ab") as fh:
        rc = subprocess.run(
            [sys.executable, *argv],
            stdout=fh,
            stderr=fh,
            env={**env, **extra},
            check=False,
            timeout=30,
        ).returncode
    text = log.read_bytes().decode()
    assert rc == (0 if argv[0] == "-c" else 1), text
    return text.split("\n")


@pytest.mark.parametrize("case", ["sweep crashes", "clean pass crashes"])
def test_the_script_stamps_every_line_it_prints(tmp_path: Path, case: str) -> None:
    """Regression: without log-ts.py in front, every line needs its own single
    stamp and its place between the two streams, a traceback included."""
    argv = [str(_script_copy(tmp_path)), *CALL]
    *lines, end = _logged(tmp_path, argv, CASE=case, AGENT_LOGIN_STAMP_LINES="1")
    assert end == "" and all(STAMP.match(line) for line in lines), lines
    bare = [STAMP.sub("", line) for line in lines]
    assert not any(STAMP.match(line) for line in bare), lines
    printed = PRINTED if case == "sweep crashes" else []
    tail = ["no newline"] if printed else []
    assert bare[: len(printed)] == printed
    assert bare[len(printed)] == "Traceback (most recent call last):"
    assert bare[len(bare) - len(tail) - 1 :] == ["ValueError: boom", *tail]


def test_stamps_follow_the_summer_time_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: the offset is read when a line is finished, not when the
    stream is made or the line begun."""
    entry = load_script("access_sweep_stamp_test", "bin/access_sweep.py")
    last_summer_second = calendar.timegm((2026, 10, 25, 0, 59, 59))
    clock = [float(last_summer_second)]
    real = io.StringIO()
    try:
        with monkeypatch.context() as mp:
            mp.setenv("TZ", "Europe/Zurich")
            time.tzset()
            mp.setattr(time, "time", lambda: clock[0])
            stream = entry.StampedLines(real)
            stream.write("before\nhalf")
            clock[0] += 1
            stream.write(" done\n")
    finally:
        time.tzset()
    assert real.getvalue() == (
        "2026-10-25T02:59:59+02:00 before\n2026-10-25T02:00:00+01:00 half done\n"
    )


def test_without_the_variable_or_on_import_the_streams_stay(tmp_path: Path) -> None:
    """Regression: a job that log-ts.py stamps, and a module that imports the
    script, must get no second stamp and keep their streams."""
    script = _script_copy(tmp_path)
    lines = _logged(tmp_path, [str(script), *CALL], CASE="sweep crashes")
    assert not any(STAMP.match(line) for line in lines), lines
    # Python's own buffering: stderr at once, stdout just before the traceback.
    head = ["err two", "out one", "", "a\rb"]
    head += ["no newlineTraceback (most recent call last):"]
    assert lines[:5] == head, lines
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); was = sys.stdout, sys.stderr\n"
        "import access_sweep\n"
        "print((sys.stdout, sys.stderr) == was)"
    )
    argv = ["-c", code, str(script.parent)]
    assert _logged(tmp_path, argv, AGENT_LOGIN_STAMP_LINES="1") == ["True", ""]
