#!/usr/bin/env python3
"""`browser.py sweep-access`, cheap enough for every minute (tp#1963).

The LaunchAgent com.albert.browser-access-sweep runs this as ``-A -q -S``. That
call first takes the short way of access_sweep_fast.py: exit 0 at once when no
instance's CDP port listens (its outcome report: ``noop``), and when every
running browser provably holds no Access team cookie, record that clean pass and
exit 0. In every other case, and for every other call, it imports
browser_impl.py as a module (its cached bytecode, instead of compiling the whole
file as a script every run) and runs ``browser.py sweep-access ARGS`` in this
process: same sweep, same state file, same exit codes. Only that sweep deletes
cookies.

With ``AGENT_LOGIN_STAMP_LINES=1`` the script puts the local time in front of
every line it prints (:class:`StampedLines`); without it nothing changes.
"""

from __future__ import annotations

import atexit
import io
import os
import sys
import time

BIN = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [BIN, os.path.dirname(BIN)]


# Every minute pays for what is imported here: `typing` is for the checkers only.
TYPE_CHECKING = False
if TYPE_CHECKING:
    import argparse
    from typing import TextIO


class StampedLines(io.TextIOBase):
    """A text stream that writes each finished line to *real*, behind the local
    time (``2026-01-31T17:52:22+01:00 <line>``), and flushes it. Only ``\\n``
    ends a line; an unfinished last one is written at exit."""

    def __init__(self, real: TextIO) -> None:
        import threading  # pylint: disable=import-outside-toplevel

        super().__init__()
        self.real = real
        self.tail = ""
        self.lock = threading.RLock()
        atexit.register(self.finish)

    def writable(self) -> bool:
        return True

    def write(self, s: str) -> int:
        with self.lock:
            *lines, self.tail = (self.tail + s).split("\n")
            for line in lines:
                now = time.localtime(time.time())
                at = time.strftime("%Y-%m-%dT%H:%M:%S%z", now)
                self.real.write(f"{at[:-2]}:{at[-2:]} {line}\n")
            if lines:
                self.real.flush()
        return len(s)

    def finish(self) -> None:
        """Write an unfinished last line."""
        if self.tail:
            self.write("\n")


# In front of the imports below, so that their failures are stamped too. Only
# for the script itself: importing it must leave the caller's streams alone.
if __name__ == "__main__" and os.environ.get("AGENT_LOGIN_STAMP_LINES") == "1":
    sys.stdout = StampedLines(sys.stdout)  # type: ignore[assignment]
    sys.stderr = StampedLines(sys.stderr)  # type: ignore[assignment]

# pylint: disable=wrong-import-position
import access_sweep_fast as fast  # noqa: E402

import job_outcome  # noqa: E402

# pylint: enable=wrong-import-position

#: The LaunchAgent's call (agent_login_jobs.access_sweep_plist).
SCHEDULED_ARGV = ["-A", "-q", "-S"]


def parse_args(argv: list[str]) -> argparse.Namespace:
    """The `sweep-access` options, passed on unchanged."""
    import argparse  # pylint: disable=import-outside-toplevel,redefined-outer-name

    p = argparse.ArgumentParser(
        description="Run `browser.py sweep-access` (the Cloudflare Access "
        "team-cookie sweep) in-process; with -A exit 0 at once when no "
        "shared-browser instance listens. Exit 0 ok/down, 1 a failure, "
        "75 busy (0 with -S).",
        epilog="Example: access_sweep.py -A -q -S  (the LaunchAgent's call)",
    )
    p.add_argument("-A", "--all-instances", action="store_true", help="every instance")
    p.add_argument(
        "-q", "--quiet", action="store_true", help="print only drops and failures"
    )
    p.add_argument(
        "-n", "--dry-run", action="store_true", help="only list the team cookies"
    )
    p.add_argument("-S", "--scheduled", action="store_true", help="busy (75) exits 0")
    return p.parse_args(argv)


def forward_argv(args: argparse.Namespace) -> list[str]:
    """The ``browser.py`` argv of the same sweep."""
    flags = [
        ("-A", args.all_instances),
        ("-q", args.quiet),
        ("-n", args.dry_run),
        ("-S", args.scheduled),
    ]
    return ["sweep-access", *(flag for flag, on in flags if on)]


def scheduled_pass() -> bool:
    """The LaunchAgent's run without browser_impl.py; False = not done."""
    up = fast.running(os.environ)
    if up is None or (up and not fast.clean_pass(up)):
        return False
    # The texts of browser_impl's `_sweep_outcome` (tp#3431 B8).
    what = f"in {len(up)} browser(s)" if up else "(no shared browser up)"
    job_outcome.report("noop", f"no Access cookie {what}")
    return True


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == SCHEDULED_ARGV and scheduled_pass():
        return 0
    args = parse_args(argv)
    if args.all_instances and fast.running(os.environ) == []:
        if not args.dry_run:  # tp#3431 B8 (a real pass reports in browser.py)
            job_outcome.report("noop", "no Access cookie (no shared browser up)")
        return 0
    sys.argv = [os.path.join(BIN, "browser.py"), *forward_argv(args)]
    import browser_impl  # pylint: disable=import-outside-toplevel

    return int(browser_impl.main())


if __name__ == "__main__":
    sys.exit(main())
