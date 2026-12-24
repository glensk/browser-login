"""Per-run outcome report for the job wrapper ``log-ts.py`` (tp#3431 B8).

Under mac-regular-running-tasks' ``log-ts.py`` a launchd job's environment carries
``JOB_OUTCOME_FILE=<private 0600 file>``; the wrapper reads ONE line
``<outcome> <summary>`` from it after the job exits and keeps it in the job's
run record (``ldjobs`` shows it). The contract (log-ts.py, tp#3430 B2):

- ``outcome`` is one of :data:`OUTCOMES`; ``summary`` is free text, cut at
  :data:`SUMMARY_MAX` characters; the file is OVERWRITTEN, the last non-empty
  line counts;
- exit 0 with a report records that outcome, exit 0 without one ``unknown``,
  a non-zero exit always ``error`` (its ``error <text>`` summary is used when
  reported); a job may report ``error`` with exit 0;
- without the variable (an operator run, a test) nothing is written.

:func:`report` never raises for an unset variable or a failed write: the
outcome is a diagnostic, it must never change what the job does or its exit.
A job that fans out to children of its own (``browser.py reap -A``) is the
only writer: its children run without the variable (:func:`child_env`).

PURE, STDLIB-ONLY (the pattern of sdsc-automations ``sdsclib/job_outcome.py``);
``agent-login.py``, ``console-balance.py``, ``bin/browser.py`` and
``bin/access_sweep.py`` import it from the repo root.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping, Sequence

OUTCOME_ENV = "JOB_OUTCOME_FILE"
#: The outcomes a job may report (``interrupted``/``unknown`` are the wrapper's).
OUTCOMES = ("acted", "noop", "skipped", "error")
SUMMARY_MAX = 120


def clean_summary(summary: str) -> str:
    """``summary`` on one line (every whitespace run → one space), at most
    :data:`SUMMARY_MAX` characters (``…`` marks a cut)."""
    text = " ".join(str(summary).split())
    if len(text) <= SUMMARY_MAX:
        return text
    return text[: SUMMARY_MAX - 1].rstrip() + "…"


def names_text(names: Sequence[str], *, limit: int = 3) -> str:
    """``a, b, c +2`` for the first ``limit`` names, ``""`` for none."""
    shown = [str(n) for n in names[:limit]]
    if len(names) > limit:
        shown.append(f"+{len(names) - limit}")
    return ", ".join(shown)


def child_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """A copy of ``env`` (default ``os.environ``) without :data:`OUTCOME_ENV`:
    the environment of a child that must never write this run's report."""
    out = dict(os.environ if env is None else env)
    out.pop(OUTCOME_ENV, None)
    return out


def report(outcome: str, summary: str, *, env: Mapping[str, str] | None = None) -> bool:
    """Write ``<outcome> <summary>`` to ``$JOB_OUTCOME_FILE``; ``True`` when
    written. Unset or empty variable: nothing, ``False``. A failed write
    prints one stderr line and returns ``False``. An outcome outside
    :data:`OUTCOMES` is a programming error (:class:`ValueError`)."""
    if outcome not in OUTCOMES:
        raise ValueError(f"job outcome {outcome!r} is not one of {OUTCOMES}")
    path = (os.environ if env is None else env).get(OUTCOME_ENV, "")
    if not path:
        return False
    line = f"{outcome} {clean_summary(summary)}".rstrip() + "\n"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"job outcome not written ({OUTCOME_ENV}): {exc}", file=sys.stderr)
        return False
    return True
