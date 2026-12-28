"""Long-lived CDP clients attach through the filtering relay.

Seen live (Chrome 156, Playwright 1.62, @playwright/mcp 0.0.76): a zombie
``service_worker`` without a ``browserContextId`` killed every Playwright MCP
server that (re)attached directly to ``--cdp-endpoint http://127.0.0.1:9222``;
only `browser.py`'s own `_connect` went through `_CdpAttachRelay`. Now
`register-exec` points a ``--cdp-endpoint`` of its instance at a
`_CdpEndpointRelay` it runs for the child's lifetime. And `browser.py`'s own
throwaway context blocks service workers, so it cannot leave such a zombie.
"""

from __future__ import annotations

# pylint: disable=missing-function-docstring,redefined-outer-name
# `cache` is used for its side effect (coordination files in tmp_path); the
# playwright import is deferred like browser.py's own.
# pylint: disable=unused-argument,import-outside-toplevel
import importlib.util
import json
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fake_cdp import FakeCdp

_BROWSER_PY = Path(__file__).resolve().parent.parent / "bin" / "browser_impl.py"
ZOMBIE = "60499E3597E49AFE79DF08901423F10E"
SW_URL = "https://decide-lan.example.org/sw.js"


def _load_browser_module():
    spec = importlib.util.spec_from_file_location("browser_mcp_relay_test", _BROWSER_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["browser_mcp_relay_test"] = mod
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
    monkeypatch.setattr(browser, "MAINTENANCE_FILE", tmp_path / "maintenance.json")
    monkeypatch.setattr(browser, "_ATTACH_RELAYS", {})
    return tmp_path


@pytest.fixture
def relay(fake):
    r = browser._CdpEndpointRelay(fake.port)
    yield r
    r.close()


def _add_zombie(fake: FakeCdp) -> None:
    fake.add(ZOMBIE, SW_URL, "Service Worker", type="service_worker", context=None)


def _get(url: str) -> tuple[int, str, str]:
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return int(r.status), r.headers.get("Content-Type", ""), r.read().decode()
    except urllib.error.HTTPError as exc:
        return int(exc.code), "", exc.read().decode()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# --- the --cdp-endpoint rewrite ------------------------------------------------


MCP = ["npx", "-y", "@playwright/mcp@0.0.76"]


def test_rewrite_points_the_instance_endpoint_at_the_relay():
    cmd = [*MCP, "--cdp-endpoint", "http://127.0.0.1:9222"]
    out, found = browser._relay_cdp_endpoint(cmd, 9222, "http://127.0.0.1:5555")
    assert found and out == [*MCP, "--cdp-endpoint", "http://127.0.0.1:5555"]
    assert cmd[-1] == "http://127.0.0.1:9222"  # the input is not mutated


@pytest.mark.parametrize(
    "value",
    [
        "--cdp-endpoint=http://127.0.0.1:9222",
        "--cdp-endpoint=http://localhost:9222/",
        "--cdp-endpoint=ws://127.0.0.1:9222/devtools/browser/abc",
    ],
)
def test_rewrite_handles_the_equals_form_localhost_and_ws(value):
    out, found = browser._relay_cdp_endpoint([*MCP, value], 9222, "http://127.0.0.1:1")
    assert found and out[-1] == "--cdp-endpoint=http://127.0.0.1:1"


@pytest.mark.parametrize(
    "cmd",
    [
        [*MCP, "--cdp-endpoint", "http://127.0.0.1:9223"],  # another instance
        [*MCP, "--cdp-endpoint", "http://10.0.0.5:9222"],  # not this host
        ["python", "login_viewer.py", "-c", "http://127.0.0.1:9222"],
        [*MCP, "--isolated"],
    ],
)
def test_rewrite_leaves_other_commands_alone(cmd):
    assert browser._relay_cdp_endpoint(cmd, 9222, "http://127.0.0.1:1") == (cmd, False)


def test_exec_cdp_relay_starts_nothing_without_an_endpoint(fake):
    cmd = ["python", "login_viewer.py", "-c", f"http://127.0.0.1:{fake.port}"]
    assert browser._exec_cdp_relay(cmd, fake.port) == (cmd, None)


# --- the endpoint relay -----------------------------------------------------------


def test_relay_json_version_points_back_at_the_relay(fake, relay):
    status, ctype, body = _get(f"{relay.http_url}/json/version/")
    assert status == 200 and ctype.startswith("application/json")
    ver = json.loads(body)
    assert ver["webSocketDebuggerUrl"] == (
        f"ws://127.0.0.1:{relay.own_port}/devtools/browser/b"
    )
    assert ver["Browser"] == "HeadlessChrome/151.0.0.0"  # the rest passes through


def test_relay_answers_only_json_version(fake, relay):
    assert _get(f"{relay.http_url}/json/list")[0] == 404


def test_relay_says_502_while_the_browser_is_down(cache):
    r = browser._CdpEndpointRelay(_free_port())
    try:
        status, _ctype, body = _get(f"{r.http_url}/json/version")
    finally:
        r.close()
    assert status == 502 and "down" in body


def _attach(endpoint: str) -> tuple[bool, str]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        try:
            b = pw.chromium.connect_over_cdp(endpoint, timeout=20_000)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            return False, str(exc)
        b.close()
    return True, ""


def test_mcp_style_http_attach_through_the_relay_survives_the_zombie(fake, relay):
    """What `@playwright/mcp --cdp-endpoint <http>` does, twice (a reconnect):
    both attaches live, the zombie is hidden each time."""
    _add_zombie(fake)
    for _ in range(2):
        ok, why = _attach(relay.http_url)
        assert ok, why
    assert [f.skipped for f in relay.filters] == [[ZOMBIE], [ZOMBIE]]


def test_relay_reads_the_browser_websocket_per_connection(fake, relay, monkeypatch):
    """A browser restart changes the websocket path; the relay asks anew."""
    asked: list[int] = []
    real = browser._browser_ws_url

    def spy(port: int, timeout: float = 2.0) -> str | None:
        asked.append(port)
        url = real(port, timeout)
        return str(url) if url else None

    monkeypatch.setattr(browser, "_browser_ws_url", spy)
    ok, why = _attach(relay.http_url)
    assert ok, why
    assert asked == [fake.port]


# --- register-exec ------------------------------------------------------------------

CHILD = (
    "import json, sys, urllib.request\n"
    "url = sys.argv[sys.argv.index('--cdp-endpoint') + 1]\n"
    "with urllib.request.urlopen(url + '/json/version', timeout=5) as r:\n"
    "    ws = json.load(r)['webSocketDebuggerUrl']\n"
    "print(json.dumps({'endpoint': url, 'ws': ws}))\n"
)


def _run_exec(fake: FakeCdp, capfd, direct: bool) -> dict:
    endpoint = f"http://127.0.0.1:{fake.port}"
    cmd = ["--", sys.executable, "-I", "-c", CHILD, "--cdp-endpoint", endpoint]
    rc = browser.cmd_register_exec(fake.port, "mcp-test", cmd, direct=direct)
    out = capfd.readouterr().out.strip().splitlines()
    assert rc == 0, out
    return dict(json.loads(out[-1]))


def test_register_exec_hands_the_child_the_relay(fake, cache, capfd):
    got = _run_exec(fake, capfd, direct=False)
    assert got["endpoint"] != f"http://127.0.0.1:{fake.port}"
    assert got["endpoint"].startswith("http://127.0.0.1:")
    relay_port = got["endpoint"].rsplit(":", 1)[1]
    assert got["ws"] == f"ws://127.0.0.1:{relay_port}/devtools/browser/b"


def test_register_exec_direct_keeps_the_endpoint(fake, cache, capfd):
    got = _run_exec(fake, capfd, direct=True)
    assert got["endpoint"] == f"http://127.0.0.1:{fake.port}"


# --- the source: browser.py's own throwaway context ---------------------------------


def test_builtin_proof_context_blocks_service_workers(monkeypatch):
    seen: dict = {}

    class Ctx:
        def add_cookies(self, _cookies):
            pass

        def new_page(self):
            return "page"

        def close(self):
            seen["closed"] = True

    class Browser:
        def new_context(self, **kw):
            seen["kw"] = kw
            return Ctx()

        def close(self):
            pass

    class Pw:
        def stop(self):
            pass

    monkeypatch.setattr(browser, "_connect", lambda _port: (Pw(), Browser()))
    monkeypatch.setitem(browser.BUILTIN_PROVERS, "slack", lambda _page, _exp: "match")
    assert browser._builtin_prove_isolated(9222, "slack", [], {}) == "match"
    assert seen["kw"].get("service_workers") == "block" and seen["closed"]
