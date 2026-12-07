#!/usr/bin/env python3
"""system_pac.py — macOS system proxy auto-config (PAC) for the dom42 hosts.

Albert's Safari (and every other app that honours the macOS system proxy)
reaches the Cloudflare-Access-gated ``*.dom42.space`` hosts through
``vpn homeproxy`` (SOCKS5 on 127.0.0.1:1082) and so skips the Access 2FA
page, exactly like the shared Chromium does through ``bin/pac_hosts.json``.

Single source of truth: the PAC is rendered from ``bin/pac_hosts.json`` on
every request — ONLY its exact ``*.dom42.space`` entries on
``SOCKS5 127.0.0.1:1082`` (the EPFL hosts and every other entry stay
Chromium-only); every other host answers ``DIRECT``.

Measured on macOS 27 (2026-12-07, CFNetwork):

* ``file://`` and ``data:`` PAC URLs fail (CFNetwork errors -1002 / 308 and
  goes DIRECT), so the PAC is served over http from ``127.0.0.1:1088`` by a
  LaunchAgent (``com.albert.system-pac``, this script's ``-s``);
* CFNetwork drops a ``SOCKS5`` entry (unknown keyword) and reads ``SOCKS`` as
  SOCKS v5 with the host name (remote DNS). Chromium-based browsers read
  ``SOCKS`` as v4, so each route is ``SOCKS5 …; SOCKS …; DIRECT``: every
  engine gets v5, then DIRECT;
* homeproxy down → the SOCKS connect is refused and Safari goes DIRECT (the
  Access page, as before); the PAC server down → the PAC fetch fails and
  CFNetwork goes DIRECT for everything.

Modes: -r render, -c check (runs the PAC in JavaScriptCore), -s serve,
-a apply, -u undo, -t status. Stdlib only.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path

BIN = Path(__file__).resolve().parent
PAC_HOSTS_FILE = BIN / "pac_hosts.json"
#: The one proxy value of pac_hosts.json this PAC carries (= broker/pac.py
#: HOMEPROXY_PROXY; tests pin the two equal).
HOMEPROXY_PROXY = "SOCKS5 127.0.0.1:1082"
DOM42_SUFFIX = ".dom42.space"
#: What the system PAC answers for a dom42 host (see the module docstring).
SYSTEM_ROUTE = "SOCKS5 127.0.0.1:1082; SOCKS 127.0.0.1:1082; DIRECT"
DEFAULT_PORT = 1088
PAC_PATH = "/dom42.pac"
LABEL = "com.albert.system-pac"
STATE_DIR = Path.home() / ".local" / "state" / "system-pac"
STATE_FILE = STATE_DIR / "previous.json"
LOG_FILE = STATE_DIR / "serve.log"
PLIST = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"
_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+")
#: Hosts --check must see DIRECT on top of every non-dom42 pac_hosts.json key.
DIRECT_PROBES = (
    "api.anthropic.com",
    "claude.ai",
    "github.com",
    "dom42.space",
    "decide.dom42.space",
    "homeassistant.dom42.space",
    "jellyfin.dom42.space.evil.example",
    "localhost",
    "127.0.0.1",
)
PYTHONS = ("/opt/homebrew/bin/python3", "/usr/bin/python3")


def osc8(url: str, text: str | None = None) -> str:
    """A terminal hyperlink (OSC 8)."""
    return f"\x1b]8;;{url}\x1b\\{text or url}\x1b]8;;\x1b\\"


def file_link(path: Path) -> str:
    """A printed path as an OSC 8 file link."""
    return osc8(f"file://{path}", str(path))


def pac_url(port: int = DEFAULT_PORT) -> str:
    """The http URL macOS fetches the PAC from."""
    return f"http://127.0.0.1:{port}{PAC_PATH}"


# ---------------------------------------------------------------- render ---


def dom42_hosts(data: object) -> list[str]:
    """The sorted exact dom42 hosts of a decoded pac_hosts.json map.

    Only ``<name>.dom42.space`` keys whose value is exactly HOMEPROXY_PROXY
    count; suffix rules (``.x``), other proxies and malformed entries are
    skipped, so an agent edit of the file can never route a non-dom42 host
    system-wide."""
    if not isinstance(data, dict):
        return []
    hosts = set()
    for raw_host, raw_proxy in data.items():
        host = str(raw_host).strip().lower()
        proxy = raw_proxy.strip() if isinstance(raw_proxy, str) else ""
        if (
            proxy == HOMEPROXY_PROXY
            and host.endswith(DOM42_SUFFIX)
            and host != DOM42_SUFFIX[1:]
            and _HOST_RE.fullmatch(host)
        ):
            hosts.add(host)
    return sorted(hosts)


def load_hosts(path: Path) -> tuple[list[str], list[str]]:
    """(dom42 hosts, every host key of the file); ([], []) when unreadable."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], []
    keys = [str(k).strip().lower() for k in data] if isinstance(data, dict) else []
    return dom42_hosts(data), keys


def render_pac(hosts: Sequence[str]) -> str:
    """The PAC script: each host via SYSTEM_ROUTE, everything else DIRECT."""
    lines = [
        "function FindProxyForURL(url, host) {",
        "  host = host.toLowerCase();",
    ]
    route = json.dumps(SYSTEM_ROUTE)
    for host in sorted(hosts):
        lines.append(f"  if (host === {json.dumps(host)}) return {route};")
    lines += ['  return "DIRECT";', "}", ""]
    return "\n".join(lines)


def expected_routes(hosts: Sequence[str], others: Sequence[str]) -> dict[str, str]:
    """Probe host → the answer the PAC must give."""
    want = {h: "DIRECT" for h in (*DIRECT_PROBES, *others)}
    want.update({h: SYSTEM_ROUTE for h in hosts})
    want.update({h.upper(): SYSTEM_ROUTE for h in hosts[:1]})
    return want


def evaluate_pac(pac: str, probes: Sequence[str]) -> dict[str, str]:
    """Run the PAC in JavaScriptCore (`osascript -l JavaScript`)."""
    script = (
        pac
        + "\nJSON.stringify("
        + json.dumps(list(probes))
        + '.map(function (h) { return [h, FindProxyForURL("https://" + h + "/", h)]; }))\n'
    )
    proc = subprocess.run(
        ["/usr/bin/osascript", "-l", "JavaScript", "-"],
        input=script,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"osascript failed: {proc.stderr.strip()[:300]}")
    return dict(json.loads(proc.stdout))


def check(hosts_file: Path) -> bool:
    """Evaluate the rendered PAC for every probe; print ✅/❌ per mismatch."""
    hosts, keys = load_hosts(hosts_file)
    others = [k for k in keys if k not in hosts and not k.startswith(".")]
    want = expected_routes(hosts, others)
    got = evaluate_pac(render_pac(hosts), list(want))
    bad = {h: got.get(h) for h, w in want.items() if got.get(h) != w}
    for host, answer in sorted(bad.items()):
        print(f"❌ {host}: PAC says {answer!r}, want {want[host]!r}")
    if not hosts:
        print(f"❌ no dom42 host in {file_link(hosts_file)}")
        return False
    if not bad:
        print(
            f"✅ PAC check: {len(hosts)} dom42 host(s) via homeproxy, "
            f"{len(want) - len(hosts) - 1} other host(s) DIRECT"
        )
    return not bad


# ----------------------------------------------------------------- serve ---


def make_handler(hosts_file: Path) -> type[http.server.BaseHTTPRequestHandler]:
    """A handler that renders the PAC fresh from `hosts_file` per GET."""

    class Handler(http.server.BaseHTTPRequestHandler):
        """GET /dom42.pac only; everything else 404."""

        timeout = 5
        server_version = "system-pac"
        sys_version = ""

        def do_GET(self) -> None:  # noqa: N802 (http.server API)
            """Serve the PAC (query strings ignored)."""
            if self.path.split("?", 1)[0] != PAC_PATH:
                self.send_error(404)
                return
            body = render_pac(load_hosts(hosts_file)[0]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002 # pylint: disable=redefined-builtin
            """Quiet: requests are not logged (errors still go to stderr)."""

        def log_error(self, format: str, *args: object) -> None:  # noqa: A002 # pylint: disable=redefined-builtin
            """Non-HTTP clients (stray TLS hellos) are not worth a log line."""

    return Handler


def serve(hosts_file: Path, port: int) -> int:
    """Run the PAC server on 127.0.0.1:port until killed."""
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", port), make_handler(hosts_file)
    )
    server.daemon_threads = True
    print(f"serving {pac_url(port)} from {hosts_file}", flush=True)
    server.serve_forever()
    return 0


def fetch_pac(port: int, timeout_s: float = 3.0) -> str | None:
    """The PAC the local server answers now, or None."""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            pac_url(port), timeout=timeout_s
        ) as resp:
            return str(resp.read().decode("utf-8"))
    except OSError:
        return None


# --------------------------------------------------------------- services ---


def run(cmd: Sequence[str], dry_run: bool = False) -> subprocess.CompletedProcess[str]:
    """Run a command (or only print it with --dry-run)."""
    if dry_run:
        print("+ " + " ".join(f"'{c}'" if " " in c else c for c in cmd))
        return subprocess.CompletedProcess(list(cmd), 0, "", "")
    return subprocess.run(
        list(cmd), capture_output=True, text=True, timeout=60, check=False
    )


def parse_service_order(text: str) -> list[str]:
    """Enabled services on an `enN` device from `-listnetworkserviceorder`."""
    services: list[str] = []
    name: str | None = None
    for line in text.splitlines():
        m = re.match(r"^\((\d+|\*)\)\s+(.+)$", line.strip())
        if m:
            name = None if m.group(1) == "*" else m.group(2).strip()
            continue
        d = re.search(r"Device:\s*([^)]*)\)", line)
        if d and name and re.fullmatch(r"en\d+", d.group(1).strip()):
            services.append(name)
            name = None
    return services


def default_services() -> list[str]:
    """Wi-Fi and the wired (USB/Thunderbolt Ethernet) services that are enabled."""
    out = run(["/usr/sbin/networksetup", "-listnetworkserviceorder"]).stdout
    return parse_service_order(out)


def parse_autoproxy(text: str) -> dict[str, object]:
    """`networksetup -getautoproxyurl` → {"url": str|None, "enabled": bool}."""
    url: str | None = None
    enabled = False
    for line in text.splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        if key.strip() == "URL":
            url = None if value in ("", "(null)") else value
        elif key.strip() == "Enabled":
            enabled = value.lower() == "yes"
    return {"url": url, "enabled": enabled}


def get_autoproxy(service: str) -> dict[str, object]:
    """The current autoproxy URL/state of one service."""
    proc = run(["/usr/sbin/networksetup", "-getautoproxyurl", service])
    return parse_autoproxy(proc.stdout)


def networksetup(args: Sequence[str], dry_run: bool) -> bool:
    """`sudo -n networksetup ARGS`; False (and the command to run) on failure."""
    cmd = ["/usr/bin/sudo", "-n", "/usr/sbin/networksetup", *args]
    proc = run(cmd, dry_run)
    if proc.returncode != 0:
        print(f"❌ {' '.join(cmd)}: {(proc.stderr or proc.stdout).strip()[:200]}")
        return False
    return True


# ------------------------------------------------------------- LaunchAgent ---


def agent_plist(port: int, hosts_file: Path) -> dict[str, object]:
    """The LaunchAgent that keeps the PAC server up."""
    python = next((p for p in PYTHONS if os.access(p, os.X_OK)), sys.executable)
    args = [python, str(Path(__file__).resolve()), "--serve", "--port", str(port)]
    if hosts_file != PAC_HOSTS_FILE:
        args += ["--hosts", str(hosts_file)]
    return {
        "Label": LABEL,
        "ProgramArguments": args,
        "RunAtLoad": True,
        "KeepAlive": True,
        "ProcessType": "Background",
        "ThrottleInterval": 10,
        "StandardOutPath": str(LOG_FILE),
        "StandardErrorPath": str(LOG_FILE),
    }


def install_agent(port: int, hosts_file: Path, dry_run: bool) -> bool:
    """Write the plist atomically, (re)load it, wait for the PAC to answer."""
    data = plistlib.dumps(agent_plist(port, hosts_file))
    domain = f"gui/{os.getuid()}"
    if dry_run:
        print(f"+ write {PLIST}")
        run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"], True)
        run(["/bin/launchctl", "bootstrap", domain, str(PLIST)], True)
        return True
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    changed = not PLIST.exists() or PLIST.read_bytes() != data
    if changed:
        tmp = PLIST.with_name(f".{PLIST.name}.{os.getpid()}.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, PLIST)
    loaded = run(["/bin/launchctl", "print", f"{domain}/{LABEL}"]).returncode == 0
    if loaded and changed:
        run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"])
        time.sleep(1)
        loaded = False
    if not loaded:
        proc = run(["/bin/launchctl", "bootstrap", domain, str(PLIST)])
        if proc.returncode != 0:
            print(f"❌ launchctl bootstrap {PLIST}: {proc.stderr.strip()[:200]}")
            return False
    want = render_pac(load_hosts(hosts_file)[0])
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if fetch_pac(port) == want:
            print(f"✅ PAC server up: {osc8(pac_url(port))}")
            return True
        time.sleep(0.5)
    print(f"❌ {pac_url(port)} does not serve the PAC (log: {file_link(LOG_FILE)})")
    return False


def remove_agent(dry_run: bool) -> None:
    """Stop the LaunchAgent and delete its plist."""
    domain = f"gui/{os.getuid()}"
    run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"], dry_run)
    if dry_run:
        print(f"+ rm {PLIST}")
    elif PLIST.exists():
        PLIST.unlink()


# ------------------------------------------------------------ apply/undo ---


def apply(services: Sequence[str], port: int, hosts_file: Path, dry_run: bool) -> int:
    """Check, start the server, record the previous state once, set the PAC."""
    if ".worktrees" in str(Path(__file__).resolve()):
        print("❌ run --apply from the live checkout, not a worktree")
        return 2
    if not check(hosts_file):
        print("❌ PAC check failed: nothing applied")
        return 1
    if not install_agent(port, hosts_file, dry_run):
        return 1
    previous = read_state()
    url = pac_url(port)
    for service in services:
        if service not in previous:
            previous[service] = get_autoproxy(service)
    if not dry_run:
        write_state(previous)
        print(f"✅ previous state recorded in {file_link(STATE_FILE)}")
    ok = True
    for service in services:
        if networksetup(["-setautoproxyurl", service, url], dry_run):
            print(f"✅ {service}: autoproxy {osc8(url)}")
        else:
            ok = False
    if ok:
        print(f"undo: {Path(__file__).name} --undo")
    return 0 if ok else 1


def undo(port: int, dry_run: bool) -> int:
    """Restore every recorded service, stop the server."""
    previous = read_state()
    url = pac_url(port)
    if not previous:
        # No record: switch off only the services that still point at us.
        services = default_services()
        previous = {
            s: {"url": None, "enabled": False}
            for s in services
            if get_autoproxy(s).get("url") == url
        }
    ok = True
    for service, state in previous.items():
        old_url = state.get("url")
        if isinstance(old_url, str) and old_url:
            done = networksetup(["-setautoproxyurl", service, old_url], dry_run)
            if done and not state.get("enabled"):
                done = networksetup(["-setautoproxystate", service, "off"], dry_run)
        else:
            done = networksetup(["-setautoproxystate", service, "off"], dry_run)
        print(f"{'✅' if done else '❌'} {service}: restored {state}")
        ok = ok and done
    remove_agent(dry_run)
    if ok and not dry_run and STATE_FILE.exists():
        STATE_FILE.unlink()
    return 0 if ok else 1


def read_state() -> dict[str, dict[str, object]]:
    """The recorded pre-apply state per service ({} when none)."""
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_state(state: Mapping[str, object]) -> None:
    """Write the state file atomically (0600)."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_name(f".{STATE_FILE.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, STATE_FILE)


def status(services: Sequence[str], port: int, hosts_file: Path) -> int:
    """Per-service autoproxy, the server's answer, the effective proxy."""
    url = pac_url(port)
    served = fetch_pac(port)
    want = render_pac(load_hosts(hosts_file)[0])
    all_ok = True
    for service in services:
        state = get_autoproxy(service)
        ok = state["url"] == url and state["enabled"]
        all_ok = all_ok and bool(ok)
        print(f"{'✅' if ok else '❌'} {service}: {state}")
    if served == want:
        print(f"✅ server: {osc8(url)} serves the current PAC")
    else:
        all_ok = False
        print(
            f"❌ server: {url} {'is down' if served is None else 'serves a stale PAC'}"
        )
    scutil = shutil.which("scutil") or "/usr/sbin/scutil"
    proxy = run([scutil, "--proxy"]).stdout
    effective = url in proxy and "ProxyAutoConfigEnable : 1" in proxy
    print(
        f"{'✅' if effective else '❌'} scutil --proxy: PAC {'' if effective else 'not '}in force"
    )
    print(
        f"ℹ️ previous state: {file_link(STATE_FILE) if STATE_FILE.exists() else 'none recorded'}"
    )
    return 0 if all_ok and effective else 1


# ------------------------------------------------------------------- main ---


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """CLI."""
    p = argparse.ArgumentParser(
        description="macOS system PAC: the *.dom42.space hosts of "
        "bin/pac_hosts.json via vpn homeproxy (127.0.0.1:1082, then DIRECT), "
        "everything else DIRECT. Exit 0 ok, 1 a failure, 2 bad usage.",
        epilog="Examples: system_pac.py -c (check)  |  system_pac.py -a (apply)  |  "
        "system_pac.py -t (status)  |  system_pac.py -u (undo)",
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("-r", "--render", action="store_true", help="print the PAC")
    mode.add_argument(
        "-c", "--check", action="store_true", help="run the PAC in JavaScriptCore"
    )
    mode.add_argument(
        "-s", "--serve", action="store_true", help="serve the PAC (the LaunchAgent)"
    )
    mode.add_argument(
        "-a",
        "--apply",
        action="store_true",
        help="check, start the server, record the old state, set the PAC",
    )
    mode.add_argument(
        "-u", "--undo", action="store_true", help="restore the old state, stop server"
    )
    mode.add_argument("-t", "--status", action="store_true", help="show the state")
    p.add_argument(
        "-S",
        "--service",
        action="append",
        help="network service (repeatable; default: enabled Wi-Fi/Ethernet)",
    )
    p.add_argument(
        "-p", "--port", type=int, default=DEFAULT_PORT, help="PAC server port"
    )
    p.add_argument(
        "-H", "--hosts", type=Path, default=PAC_HOSTS_FILE, help="pac_hosts.json path"
    )
    p.add_argument(
        "-n", "--dry-run", action="store_true", help="-a/-u: print, change nothing"
    )
    return p.parse_args(list(argv))


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point."""
    args = parse_args(sys.argv[1:] if argv is None else argv)
    hosts_file = args.hosts.expanduser()
    if args.render:
        sys.stdout.write(render_pac(load_hosts(hosts_file)[0]))
        return 0
    if args.check:
        return 0 if check(hosts_file) else 1
    if args.serve:
        return serve(hosts_file, args.port)
    if args.undo:
        return undo(args.port, args.dry_run)
    services = args.service or default_services()
    if args.apply:
        return apply(services, args.port, hosts_file, args.dry_run)
    return status(services, args.port, hosts_file)


if __name__ == "__main__":
    sys.exit(main())
