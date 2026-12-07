"""The macOS system PAC generator ``bin/system_pac.py`` (tp#3205 B4).

Pinned here:

* only the exact ``*.dom42.space`` entries of ``bin/pac_hosts.json`` on
  ``SOCKS5 127.0.0.1:1082`` reach the system PAC (EPFL hosts, suffix rules,
  other proxies and malformed entries never do);
* parity: that set == ``broker/pac.py`` ``HOMEPROXY_PAC_HOSTS`` and the PAC is
  the broker's bytes with the macOS route (``SOCKS5 …; SOCKS …; DIRECT``);
* the PAC run in JavaScriptCore (when ``osascript`` exists): an Anthropic API
  host, an EPFL host and lookalikes DIRECT, a dom42 host via homeproxy;
* the server renders fresh from the file per GET and 404s anything else;
* ``networksetup`` output parsing and the LaunchAgent's arguments.

Hermetic: no networksetup, no launchctl, a loopback server on a free port.

Run: uv run --no-sync pytest tests/test_system_pac.py -q
"""

from __future__ import annotations

# pylint: disable=missing-function-docstring,wrong-import-position,import-error
import importlib.util
import json
import shutil
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from broker import pac as broker_pac  # noqa: E402


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "system_pac", REPO / "bin" / "system_pac.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["system_pac"] = mod
    spec.loader.exec_module(mod)
    return mod


sp = _load()
LIVE = json.loads((REPO / "bin" / "pac_hosts.json").read_text(encoding="utf-8"))


def test_filter_keeps_only_exact_dom42_on_homeproxy() -> None:
    data = {
        "groups.epfl.ch": "SOCKS5 127.0.0.1:1081",
        "Jellyfin.DOM42.space": "SOCKS5 127.0.0.1:1082",
        "music.dom42.space": " SOCKS5 127.0.0.1:1082 ",
        ".dom42.space": "SOCKS5 127.0.0.1:1082",
        "dom42.space": "SOCKS5 127.0.0.1:1082",
        "evil.dom42.space": "SOCKS5 10.0.0.1:1082",
        "api.anthropic.com": "SOCKS5 127.0.0.1:1082",
        "dom42.space.evil.example": "SOCKS5 127.0.0.1:1082",
        "bad host.dom42.space": "SOCKS5 127.0.0.1:1082",
        "notes.dom42.space": 1082,
    }
    assert sp.dom42_hosts(data) == ["jellyfin.dom42.space", "music.dom42.space"]
    assert sp.dom42_hosts(["x"]) == []


def test_parity_with_broker_constant() -> None:
    assert sp.HOMEPROXY_PROXY == broker_pac.HOMEPROXY_PROXY
    hosts = sp.dom42_hosts(LIVE)
    assert set(hosts) == set(broker_pac.HOMEPROXY_PAC_HOSTS)
    chromium_route = f"{broker_pac.HOMEPROXY_PROXY}; DIRECT"
    assert (
        sp.render_pac(hosts).replace(sp.SYSTEM_ROUTE, chromium_route)
        == broker_pac.render_pac()
    )


def test_render_routes_and_epfl_stays_out() -> None:
    pac = sp.render_pac(sp.dom42_hosts(LIVE))
    assert "epfl" not in pac
    assert pac.count(sp.SYSTEM_ROUTE) == len(broker_pac.HOMEPROXY_PAC_HOSTS)
    assert pac.rstrip().endswith('return "DIRECT";\n}')
    assert sp.SYSTEM_ROUTE.split("; ") == [
        "SOCKS5 127.0.0.1:1082",
        "SOCKS 127.0.0.1:1082",
        "DIRECT",
    ]


def test_load_hosts_unreadable_is_empty(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert sp.load_hosts(bad) == ([], [])
    assert sp.load_hosts(tmp_path / "missing.json") == ([], [])
    assert sp.render_pac([]).count("return") == 1


@pytest.mark.skipif(shutil.which("osascript") is None, reason="needs JavaScriptCore")
def test_pac_in_javascriptcore(tmp_path: Path) -> None:
    got = sp.evaluate_pac(
        sp.render_pac(sp.dom42_hosts(LIVE)),
        [
            "api.anthropic.com",
            "jellyfin.dom42.space",
            "JELLYFIN.dom42.space",
            "groups.epfl.ch",
            "homeassistant.dom42.space",
            "jellyfin.dom42.space.evil.example",
        ],
    )
    assert got == {
        "api.anthropic.com": "DIRECT",
        "jellyfin.dom42.space": sp.SYSTEM_ROUTE,
        "JELLYFIN.dom42.space": sp.SYSTEM_ROUTE,
        "groups.epfl.ch": "DIRECT",
        "homeassistant.dom42.space": "DIRECT",
        "jellyfin.dom42.space.evil.example": "DIRECT",
    }
    hosts_file = tmp_path / "pac_hosts.json"
    hosts_file.write_text(json.dumps(LIVE), encoding="utf-8")
    assert sp.check(hosts_file)
    hosts_file.write_text("{}", encoding="utf-8")
    assert not sp.check(hosts_file)


@pytest.fixture(name="server")
def _server(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    hosts_file = tmp_path / "pac_hosts.json"
    hosts_file.write_text(
        json.dumps({"music.dom42.space": "SOCKS5 127.0.0.1:1082"}), encoding="utf-8"
    )
    httpd = sp.http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), sp.make_handler(hosts_file)
    )
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}", hosts_file
    finally:
        httpd.shutdown()
        httpd.server_close()


def _get(url: str) -> tuple[int, str, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as resp:
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, ctype, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, "", ""


def test_server_renders_fresh_per_request(server: tuple[str, Path]) -> None:
    base, hosts_file = server
    status, ctype, body = _get(base + "/dom42.pac?v=2")
    assert status == 200
    assert ctype == "application/x-ns-proxy-autoconfig"
    assert body == sp.render_pac(["music.dom42.space"])
    hosts_file.write_text(json.dumps(LIVE), encoding="utf-8")
    assert _get(base + "/dom42.pac")[2] == sp.render_pac(sp.dom42_hosts(LIVE))
    assert _get(base + "/")[0] == 404
    assert _get(base + "/pac_hosts.json")[0] == 404


SERVICE_ORDER = """An asterisk (*) denotes that a network service is disabled.
(1) AX88179A
(Hardware Port: AX88179A, Device: en6)

(2) USB 10/100/1G/2.5G LAN
(Hardware Port: USB 10/100/1G/2.5G LAN, Device: en5)

(*) Old LAN
(Hardware Port: Old LAN, Device: en9)

(4) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(5) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(6) Tailscale
(Hardware Port: io.tailscale.ipn.macsys, Device: )

(7) mullvad-ch
(Hardware Port: com.wireguard.macos, Device: )
"""


def test_parse_service_order() -> None:
    assert sp.parse_service_order(SERVICE_ORDER) == [
        "AX88179A",
        "USB 10/100/1G/2.5G LAN",
        "Wi-Fi",
    ]


def test_parse_autoproxy() -> None:
    assert sp.parse_autoproxy("URL: (null)\nEnabled: No\n") == {
        "url": None,
        "enabled": False,
    }
    assert sp.parse_autoproxy("URL: http://127.0.0.1:1088/dom42.pac\nEnabled: Yes") == {
        "url": "http://127.0.0.1:1088/dom42.pac",
        "enabled": True,
    }


def test_agent_plist(tmp_path: Path) -> None:
    plist = sp.agent_plist(1088, sp.PAC_HOSTS_FILE)
    args = plist["ProgramArguments"]
    assert plist["Label"] == "com.albert.system-pac"
    assert args[1:] == [
        str(REPO / "bin" / "system_pac.py"),
        "--serve",
        "--port",
        "1088",
    ]
    other = sp.agent_plist(1099, tmp_path / "h.json")["ProgramArguments"]
    assert other[-2:] == ["--hosts", str(tmp_path / "h.json")]
    assert sp.pac_url() == "http://127.0.0.1:1088/dom42.pac"


def test_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        sp.parse_args(["-h"])
    assert exc.value.code == 0
    assert "--undo" in capsys.readouterr().out
