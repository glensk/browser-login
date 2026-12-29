# AGENTS reference

Long-form rules moved verbatim out of `AGENTS.md` so it stays small. `AGENTS.md` keeps the
one-line hard rules and a "Read before you..." index pointing at the sections below; every
section keeps its original heading and every Conventions bullet keeps its bold lead-in.

## Rule ledger

Every bullet of the old `## Conventions` section maps to a one-line core rule in `AGENTS.md`
("Hard rules") plus its full text below; none dropped. Classes: core (one-liner kept always
loaded) or reference-only detail (rationale, ticket history, field-level contracts). The
bullets whose only home is this file are the long walkthroughs: owned-tab ledger, idle-tab
reaper, guided-login pause protocol, WS1a/WS2/WS3 login-safety details, authentik API
recipe, onboarding guard, rotation/`agent_script` gate, Safari renewal, instance/identity
details, Access-team sweep.

Conventions for AI coding agents (and humans) working in this repo.

## What this is

A single shared, logged-in Chromium (`bin/browser.py`) that CLI tools and AI agents
drive over the Chrome DevTools Protocol (CDP), plus a generic multi-site auto-login
framework. It is a **provider**: other repos depend on it, not the reverse. See
`README.md` for the full story.

## Environment

- Python via **`uv`** (preferred over Homebrew/system installs): `uv sync` for a
  project-local venv. But note `bin/browser.py` **self-bootstraps** its own isolated
  venv at `~/.cache/claude-browser/venv` on first run, so usually you just run it.
- `.python-version` pins `uv` and a new `bin/browser.py` venv to Python 3.14: the locked
  greenlet, which Playwright needs, crashes the interpreter on 3.15. Raise it once a
  greenlet that runs there is locked.
- One-time browser binary: `uv run playwright install chromium`.
- Secrets live in the macOS keychain / 1Password and are read at runtime — **never**
  in `.env` or the source. `.env` is gitignored; `.env.example` documents env vars.

## Build / test / lint

- Python: `ruff format bin/ && ruff check bin/ && mypy bin/browser_impl.py && uv run pylint bin/browser_impl.py`
  (`uv sync` first — pylint has to run inside the project venv so the deferred
  playwright/pyotp/requests imports resolve).
- Shell: `shellcheck` (no shell scripts currently)
- Pre-commit: `pre-commit run --all-files` (gitleaks secret scan)
- Smoke test: `bin/browser.py -h` must exit 0; `browser.py up && browser.py status`.
- Full health check: `browser.py doctor` (bounded probe on a disposable tab;
  asserts the desktop is left untouched; certifies mode=headless, the desired
  mode and the headed lease). Run it after changes to launch, lifecycle, or
  coordination code — against a DISPOSABLE instance
  (`CLAUDE_BROWSER_CACHE_DIR=<tmp> browser.py --cdp-port <free port> up`, then
  `down`), never the live 9222/9223 browser.

## Conventions

- Every subcommand supports `-h/--help`; every CLI flag has a short and long form.
- **Consumers own tabs by target id** (tp#786): `open -N URL` → `eval -T <id>` →
  `close -i <id>` (in a `finally`). Never navigate "the oldest tab on this URL"
  or pick a tab by URL substring in new code — a redirect or a user's own tab on
  the same URL defeats URL matching; the target id cannot be impersonated. The
  in-repo checks and logins obey it too (tp#845): they run in
  `_owned_background_page` / `_background_page_run`; `_match_target_raw` and its
  Playwright fallback `_match_page` (evaluate only, never navigate) are reserved
  for `eval --url`.
- **Owned-tab ledger** (tp#845): three ownership kinds — maintenance-owned
  (`tx.owned`), in-process ephemeral (`_owned_background_page`: recorded in
  `<cache>/owned/<pid>-<rand>.json`, its flock on the sidecar `.lock` held for
  the ledger's life) and `open -N` handoffs (the caller's; NEVER ledgered).
  Two-phase marker: the entry (random marker) is written before
  `Target.createTarget {url: about:blank#owned-<marker>, background}` — no
  `browserContextId`, no `new_context()` (ONE exception, outside the ledger:
  the WS1b import proof's throwaway context, see "Agents renew Albert's own
  sessions" below); the target id is bound right after the reply; the tab is
  navigated only after that. Liveness is tri-state
  (`_owner_state`: live = flock held or pid+start time match; dead = flock free
  and pid gone/reused; unknown = unreadable → never reaped). Reaping only via
  `reap-owned`, `reap` (its first step; `up` spawns a detached `reap -o -q`),
  the guided-login transaction (start, `_guided_a`'s finally) and
  the maintenance watchdog — never `_preflight`, never `status`. Markers are v2
  `p<pid>-<h12>-<hex16>` (tp#1759; `h12` = sha256 of the RAW `_proc_lstart`
  string the ledger stores as `pid_start_time`, never an epoch), legacy 32-hex
  when the own start time is unreadable; both stay recognised. The ledger FILE
  format is unchanged — `_caller_ledger_tids`, `_owned_ledger_tids` and
  `_reap_owned` read it alike (tp#1765), and any format change updates all
  three with a shared test. A dry run (`reap -n`, `reap-owned -n`) never creates, keeps or deletes a lock, ledger or registry file (tp#3020). **Orphan-marker rule** (`_orphan_markers`, inside
  `_reap_owned`): a page exactly on a marker URL that no ledger (any state, tmp
  files included) names is closed only when its v2 owner is dead (pid gone or
  hash differs; `ps` failure = spared) or its legacy marker was first seen
  ≥ `ORPHAN_MARKER_GRACE_S` ago; fresh re-check, never the last page;
  unreadable ledger dir/file = stop (fail closed).
- **Idle-tab reaper and keep pins** (tp#1109, README "Tabs: who opened
  what"): `<cache>/tabs.json` records openers (`open`), last use (`open`,
  `eval`), pins and observations — never a raw URL (a fragment-less sha256),
  always under `tabs.lock`, the innermost lock (gate → lease → tabs.lock).
  `reap-idle` is the only heuristic tab closer. Guarantee (tp#3013):
  owned-ledger tabs (and popups) and pins are never closed, never a non-http(s)
  tab, never the last page; every other http(s) tab is on an idle clock. Two
  modes: EXCLUSIVE (gate `LOCK_EX` within `REAP_IDLE_GATE_WAIT_S` AND
  `_unknown_cdp_clients == []`; threshold `-I`/`CLAUDE_BROWSER_TAB_IDLE_H`,
  default 2 h; a fresh `attached: false` right before each close) and SHARED
  (otherwise; gate `LOCK_SH` bounded else 75, or the held gate kept; `attached`
  is no veto because an MCP attaches to every target; threshold
  `CLAUDE_BROWSER_TAB_IDLE_SHARED_H`, default 6 h, = max(shared, exclusive); a
  tab whose live opener pid (`CLAUDE_PID`, else the stored ppid, lstart not
  after `created`) is kept to `TAB_LIVE_OPENER_MAX_H` = 24 h). The timer's env
  values are set in the `agent_login_jobs` plist `EnvironmentVariables`. Both
  modes: no maintenance record (75), `None` inventory (75, "lsof missing or
  failed"), the interaction lease, a recheck of URL hash, pin, presence and
  recomputed idle right before each close. Activity = open, `eval`, URL change
  (`url_h`), fragment change (`full_h`), title change (`title_h`); the last two
  are additive. A 75 still runs an observation pass (no close). Each real pass
  (rc 0/1) writes `reap-idle.stamp`; full `reap` fails ❌ (even `-q`) and
  `doctor` warns past 24 h since max(stamp, browser start), journal
  `reap_idle_starved`; `reap -o` never. `tab_reaped` journals `mode` and
  `attached`. Positional tab indexes shift on any close: re-list after a
  tab-closed error. Its pass stays a few seconds (clients wait on the gate). A
  malformed state file stops it. Pins are durable writes (`keep`, `open -k`
  fail loud); activity/observations are best effort. Never make `attached`
  count as activity or add a URL-substring `keep`. `reap` (tp#1759) only
  orchestrates `reap-idle`; its own heuristic is the **blank trim**
  (`_blank_extras`): raw URL exactly `about:blank`/`chrome://newtab/` and not a
  marker, never a ledger tid (roots and children; unreadable = trim nothing),
  pinned tab or the last page; one survivor, the rest closed after
  `BLANK_GRACE_S` idle; full trim only when `_unknown_cdp_clients(port) == []`,
  else only the NTP and the `via: "startup"` blank (`attached` is no veto: an
  MCP attaches to every target). Observation passes (`setdefault` of
  `first_seen`) never prune or rewrite `opener`/`created`/`via` (they prove
  ownership for `close -i`, tp#1765). **MCP orphans** (`_mcp_orphans`): the
  only criterion is ppid 1 of the group's top npm/node process with
  `--cdp-endpoint` on this port — no parent-name allow-list; pid + raw lstart
  re-checked before every signal; never from `reap -o`.
- This repo declares **no** `EXTERNAL_DEPS` registry (extdeps package) — it is a
  provider, not a consumer. Its own external tools (`op`, `himalaya`, `security`, Playwright) are
  **optional** and degrade gracefully (assisted fallback); they are documented in
  `README.md` (Requirements), not enforced with fail-loud checks.
- The CDP endpoint is always `http://127.0.0.1:<port>` — never `localhost` (Chrome's
  debug port is IPv4-only; `localhost`→`::1` stalls on macOS).
- A site's `logged_in` check must read a DOM sentinel on a stable post-login surface,
  not "the URL isn't `/login`".
- Tab URLs and titles in any captured output (`status`, error lines) go through
  `_tab_hint`/`_tab_title` — origins only, fail closed; raw URLs are opt-in
  (`status --full-urls`) and never the default.
- **Headless by default — the invariant** (tp#836): the shared browser is
  headless unless a live guided-login MAINTENANCE RECORD of mode A exists
  (`<cache>/maintenance.json`; Phase 2's "headed lease" is that record with
  `mode: "A"`), written only by a guided login Albert starts
  (`agent-login.py -g SITE` → `browser.py assisted-login SITE`, or
  `agent_login_jobs.guided_window` for the claude.ai/SWITCH window flows). `up`
  always launches headless (`up -H` is a no-op; there is no `up --headed`, and
  `CLAUDE_BROWSER_HEADLESS` is ignored); `switch headed` exits 2 unless the
  caller carries the owner nonce (`$CLAUDE_BROWSER_MAINTENANCE`) of a live
  mode-A record; every connecting command reverts a headed browser without one
  first (`_preflight` in `main`, before any gate; output to stderr only; best
  effort — a failed revert warns and the command proceeds;
  `doctor`/`close`/`close-hung` never revert). Never add a way around it.
  The lease-less revert (preflight, `up`, a human `switch headless`) is a
  short maintenance transaction (`_revert_tx`: record with `purpose:
  "revert"`, mode B → pause registered exec clients → `cmd_switch` as the
  owner → record cleared → resume); a second revert waits for or stands down
  from the first (BUSY is a skip for the preflight, never its exit code).
  Only callers that already coordinate clients (`_ensure_headless` as the
  record's owner, the watchdog with `revert=True`) take `cmd_switch`'s plain
  path.
- **Guided login = one maintenance transaction** (`_maintenance`, Phase 3):
  ONE record file is the single source of truth (`owner_nonce`, pid + start
  time, `site`, `mode` B|A, `state`, `owned_targets`, `paused`,
  `watchdog_pid`, 10 s heartbeat; liveness = owner pid alive with its start
  time and heartbeat < 120 s). While it lives, a NEW registration without the
  owner token exits **75** (`BUSY_RC`, EX_TEMPFAIL: `busy: guided login for
  SITE in progress (until ~HH:MM)`), and so do `down`/`switch` unless
  `-F/--force-maintenance` — never add an exemption; the transaction's own
  children inherit the token. 75 is NOT "logged out": callers (agent-login
  `-c`/`ensure_logged_in`) skip and re-check later — never `login`, never a
  failure mail. Human entry only: `assisted-login` refuses without `/dev/tty`
  (exit 2) — never add a non-interactive way in. **Pause protocol**:
  `register-exec` installs every signal handler first, then registers with
  `kind: exec`, then spawns its child in its own process group and records
  `child_pid`/`child_pgid`/`child_start_time`; SIGUSR1 = pause (only while a
  record lives: SIGSTOP the group, drop the shared gate, `paused: true`),
  SIGUSR2 = resume (retake the gate, SIGCONT). A paused wrapper resumes itself
  only when the record FILE is gone or names another owner (a dead owner is
  the watchdog's to recover first — it needs the gate exclusively for its
  revert), or after 60 s of a not-live record. The transaction signals ONLY
  pids from a live registry entry whose pid AND start time it re-validated —
  never a bare number; a dead wrapper's validated child group is an orphan and
  is stopped (resume path, watchdog, `clients`). A registration without `kind`
  that is not browser.py's own (a pre-protocol wrapper) refuses the start,
  naming its pids. Cleanup order on every exit: owned targets → headless →
  lease → record → resume. The detached `maintenance-watchdog` does the same
  when the owner dies. Everything is journaled. Owned targets come from
  `open -N` and the relay's target supervisor (popups whose `openerId` is
  owned) — never a tab picked by URL, and `logged-in` checks always run in a
  fresh background tab (`_logged_in_page_check`), not only while a record
  lives (tp#845).
- **Tests never leave a real Chrome**: `tests/conftest.py` sets
  `CLAUDE_BROWSER_TEST_NO_LAUNCH=1`, so `_launch_browser` exits in the test
  process and every `browser.py` subprocess it starts; a test that must launch
  a disposable headless browser carries `@pytest.mark.launches_chrome` and
  stops it again. A fake CDP endpoint reports `HeadlessChrome` (a headed fake
  makes the preflight "revert" it by launching a real browser).
- **`bin/login_viewer.py` stays an allowlist relay**: only `ALLOWED_METHODS`
  leave it, `Target.*` only for owned ids, `Runtime.evaluate`/`addBinding`/
  `addScriptToEvaluateOnNewDocument` only with the relay's own hook strings;
  the viewer sends typed messages, never raw CDP. Event handlers that send CDP
  commands run as tasks, never inline in the CDP reader (they would wait for
  answers only the reader can deliver).
- **Never interfere with the user's desktop**: no app activation, no window
  raising. `_bring_to_front` is a journaled no-op outside the lease holder's
  headed browser; never call `page.bring_to_front()` directly. A login step
  that needs Albert goes through `_guided_login_allowed` and returns
  `NEEDS_ALBERT_RC` (4, "needs Albert: agent-login.py -g SITE") — no TTY or
  env heuristics, no window flow outside the lease, no `op`/Touch-ID fallback
  in unattended paths. Interactive flows hold the interaction lease;
  long-lived CDP clients register via `register-exec`; `switch` fails closed
  on unregistered clients. Full contract: README "Why you never see the
  window" and "Consumer contract".
- **Proxy = per-host PAC only**: the launch passes one inline
  `--proxy-pac-url=data:…` built from `bin/pac_hosts.json` (or
  `$CLAUDE_BROWSER_PAC_HOSTS`): listed hosts via their SOCKS proxy with a
  `; DIRECT` fallback, everything else DIRECT. Never a global `--proxy-server`,
  never `$ALL_PROXY`; no host → no proxy flag at all. A `file://` PAC URL is
  ignored by Chrome for Testing 153 — keep the `data:` URL. README "Campus-only
  hosts (proxy PAC)".
- **No `--remote-allow-origins`**: CDP WebSocket clients send NO `Origin`
  header (Chrome then answers 403); new `websockets` clients pass
  `origin=None` explicitly.
- **A Playwright attach is bounded and can be blocked by ONE tab** (tp#693):
  `connect_over_cdp` waits for every page target, so `_connect` passes
  `timeout=CONNECT_TIMEOUT_S` and turns a timeout into `BrowserAttachTimeout`
  naming the wedged tab. Anything that must work while a tab is wedged
  (`_cdp_browser_close`, `_probe_targets`, `close-hung`, doctor's probe-tab
  cleanup) uses the raw CDP helper `_cdp_ws_call` (one websocket, one command,
  one monotonic deadline) — never Playwright. The raw helpers are
  registration-free (shutdown calls them while holding the gate exclusively);
  the COMMANDS built on them register a client and, for `close-hung` and
  `close`, take the interaction lease. Nothing closes a real tab without
  `close-hung`'s three-probe + confirmation contract — with ONE exception
  (tp#786): `close -i TID…` closes target ids the caller was handed by
  `open -N`, which is proof of ownership, not a heuristic. Its URL mode
  (`close URL…`, exact match sans query/fragment, http(s) only) is manual
  cleanup of leftover tabs only; no tool uses it. Both modes re-read
  `/json/list` under the lease right before each `Target.closeTarget` (id
  mode on tabs the caller owns — `_caller_owns_all`, tp#1765 — without the
  lease), never
  close the last page (a blank keep-alive first, tp#317), and run over raw CDP
  under one deadline. `open -N`, `eval -T` and `eval --url` are raw CDP too (no
  Playwright attach). `eval --url` leaves the tab to Playwright only while
  nothing was sent: the lists are unreadable, several tabs match without an
  `open` record, or the tab's committed document (`Page.getFrameTree`) is not
  the listed URL — `Target.getTargets` names a URL still loading, or one that
  failed, while another document is in the tab. Both `eval` modes send
  `Emulation.setFocusEmulationEnabled` first on the same websocket (`EVAL_WAKE`),
  as a Playwright attach does: a frozen tab wakes, no tab or window is raised, a
  refusal is ignored. A page that is still loading can use up the whole 60 s
  default of `eval` (its main thread is busy). A target without a `browserContextId` (a zombie service worker of a
  disposed context) kills Playwright's driver on attach: `_connect` checks
  `Target.getTargets` first and then attaches through `_CdpAttachRelay`
  (127.0.0.1, hides only that browser-level `Target.attachedToTarget` and
  detaches its session), so no restart is needed for it. `register-exec`
  points a `--cdp-endpoint` naming its instance at a `_CdpEndpointRelay`
  (always on, `-d` opts out) that serves `/json/version` and reads the browser
  websocket per connection, so a Playwright MCP server's (re)attach survives a
  zombie too. A throwaway `new_context()` in this repo blocks service workers
  (`service_workers="block"`): a worker still running when its context is
  disposed is the suspected zombie source.
- **Every unattended `login`/`logged-in` runs under a `LoginDeadline`**
  (tp#843): armed at the top of `cmd_login`/`cmd_logged_in` unless the process
  owns a live maintenance record (`_maint_owner()` — guided logins are never
  bounded); one watcher thread, nested step deadlines (`_deadline_push`) and
  `step_to` breadcrumbs (journal `login_step`). Background pages create and
  close their owned target over raw CDP by id (never `page.close()`);
  `_close_owned_targets` has one budget and confirms by re-listing. A fired
  deadline exits 124 (tabs closed) / 125 (unconfirmed) via `_hard_exit`.
  Runner calls (`agent_login_jobs.run_browser`/`_browser`) always pass an
  explicit `timeout_s` — `None` only for the two guided calls; the AST test in
  `tests/test_agent_login.py` enforces it. A page gets `BG_GOTO_TIMEOUT_S`
  (30 s) to answer; that fills `BG_PAGE_STEP_S` exactly.
- **Second look (`agent-login.py -c`)**: at the end of the run every ❌ whose
  reason was only a slow page (`slow_failure`: page not loaded, or no login mark
  in time) is opened once more with the free check (`probe`), never a login,
  refresh or renewal. Logged in = ✅ "logged in at the second look"; refused,
  quarantined, captcha, wrong-account and phase-`unknown` rows get none. At most
  `SECOND_LOOK_BUDGET_S` (600 s); the daily run has no total limit of its own.
- **Login phases and limiter safety (WS1a, `plans-done/PLAN_ws1a-diagnostics_DONE.md`)**: every
  broker/client exit records a phase from `broker/phases.py` (never free page
  text into `agents.md`). The broker limiter is admitted only inside
  `get_secret`; recipes call `attempt.entered()` before typing the password and
  `attempt.mark_submitted()` right before the submitting click/Enter (inside the
  submit helpers) — a new recipe must do the same, or every failure counts as
  pre-submit. A proof is `recipes.check_proof` (valid / invalid /
  indeterminate: status + origin + sentinel); site-specific proofs plug into
  `recipes.PROOFS`. Never add an automatic retry after phase `submit`/`unknown`;
  `agent-login.py -c` stays scheduled (`browser.py login -s`).
- **A token's shape proves nothing; the server decides (WS2-cscs)**: a
  `recipes.PROOFS` entry is a SERVER proof — CSCS asks `/api/users/me/` from
  the portal page with the stored `waldur/auth/token` (the app's own scheme,
  no cookies, no redirects, bounded; the token never leaves the page) — and is
  strict without a DOM sentinel (`has_server_proof`, advertised as
  `strict_proof`). A site's required storage that cannot be exported validated
  is `bundle_export`, never a silent empty bundle; the client re-checks a CSCS
  token against the API before touching cookies and undoes (compare-and-swap,
  under the lease) an injection the site rejects. Order of the deadlines:
  broker run (`daemon.RUN_DEADLINE_S`, from request receipt, Chromium killed
  past it) < `BROKER_TIMEOUT_S` < `LOGIN_TIMEOUT_S` < the runner and consumers.
- **Sentinel proofs poll, blank is undecided (WS2-npm)**: a proof polls
  `page_state.await_sentinel` (every match, any visible) — never
  `wait_for_selector(state="visible")`, which sees the first match only; a
  blank, unrendered page is `indeterminate`, never "still on the login page".
  The client's proof does not trust a sentinel at first sight when the page
  holds none of the item's `storage_keys` (`_broker_sentinel_holds`): Kavita
  paints its side nav for 1-4 s before it sends a logged-out visitor to
  `/login`, which passed as "logged in" (2026-12).
  Every broker launch clears the profile's HTTP cache (`clear_http_cache`) and
  the client's proof/storage tabs bypass it (`_broker_bypass_cache`): a stale
  cached SPA `index.html` after an app upgrade imports chunks the server no
  longer has and renders blank (NPM 2026-10-10). Storage-token sites renew
  their token on a profile reuse via `recipes.SESSION_REFRESHERS` (vault field
  `agent_session_refresh`, defaults by site id); `login` with `refresh_only`
  re-exports without ever reaching the secret. The client keeps such a session
  fresh: a passing check reads the token's expiry (never the token), and with
  < 12 h left `browser.py login` asks for a `refresh_only` re-export
  (`login -F/--refresh-only` never logs in; `agent-login.py -c` runs it for
  every refreshable ✅, pending sites included). A refresh never quarantines.
- **A submit is never a guess (WS2-calibre)**: `_submit_password` /
  `_submit_identifier` read the form's submit buttons first
  (`login_form.read_submit_buttons`) and raise `SubmitUnidentified` (pre-submit,
  no marker) when they cannot — never fall back to Enter, which fires whatever
  the default button is (CWA's `forgot` reset a password, 2026-10-08). The OTP
  step submits through `_submit_password` too; Keycloak's generic fallback
  button (visible, non-secondary, guarded with `allowed`) and Smartsheet's
  sign-in are a known primary or nothing; destructive labels (delete, log out
  …) are secondary. Fill-origin checks compare parsed origins, never
  substrings (`_on_cscs_auth`).
  `generic_login` runs every submit under `recipes.SubmitTripwire` (a CONTEXT
  route on the fill origins; it screens form navigations until the login
  went out and every request carrying a shielded field, matches a secondary
  button by its (name, value) pair per step — never a name a login button
  shares — and aborts one naming a secondary action:
  `secondary_action_blocked`, client-quarantined; the
  attempt is `not_submitted` only when the context saw nothing else that could
  carry the password since it was armed, before typing — by request
  identity — and no service worker of a fill origin ran; the OTP step runs
  under it too, and a self-submitting OTP page is marked, never re-pressed)
  and ticks a SESSION "remember me" (never a trusted
  device / browser / choice) before typing. One exception, Albert's decision
  of 2026-11-09 (tp#1644 B13): the zoho-desk Safari route
  (`agent_login_safari.BROKER_SAFARI_LABELS["zoho-desk"]`) answers Zoho's
  post-login "Trust this browser?" with "Trust" in Albert's own Safari; every
  other Safari route answers such a prompt "Not now" or leaves it alone. The
  same route waits up to 90 s in its window for Albert's Touch ID / OneAuth
  approval after the e-mail step (`agent_login_safari.AlbertWait`; read-only
  polls, nothing typed), then trusts and lands; past the wait it exits 4
  (`needs_albert_*`) with the window left open. A new recipe that submits a form
  uses the same helpers. A Cloudflare Access page (`origins.access_gated`:
  `*.cloudflareaccess.com` or `/cdn-cgi/access/`) is `precheck` ·
  `access_gated` on both sides, before any reservation — agent-login shows it
  as "unreachable off-LAN", never ❌; a login page answering 401/403 is
  `precheck` · `login_blocked` (the broker loads it before reserving), a
  bot challenge there (`recipes.raise_if_blocked`) `needs_human`.
  `agent_max_session_days` (with `agent_fresh_login`): the client renews a
  session that old since its last proven fresh login
  (`SESSION_AGE_DIR/<site>.json` under a per-site flock, `fresh_auth_at`
  written only after a verified injection; none on record → counted from the
  first check, never "due"; one claimed attempt per 20 h), gated like any
  login; a failed renewal of a working session is exit 0 with
  `renewal: failed`.
  `agent_login_mode=username-only` (Mullvad's account number): the item's
  username is the credential and travels as `Secret.password` (`username`
  empty, `mode` set), so every masking path treats it as the secret;
  `generic_login` hands it to `_credential_login` (the form's ONLY text-like
  field, `OTHER_FIELDS_JS` = 0, else nothing typed) with the same tripwire /
  fail-closed submit / marker. The tripwire marks the attempt submitted
  before ANY request carrying the whole secret leaves (`secret_fields`, a
  page that submits by itself); a marker it cannot write stops the request.
  Diagnostics mask every string (longest secret first, URL without userinfo)
  and withhold a text the page side had to cut. Never screenshot such a login
  (`screenshot_withheld`), never expose such an item through the secret ops,
  never put the mode's name in the `sites` view (`username_only` flag).
- **API recipes log in without a form (authentik, `broker/authentik.py`)**: a
  site whose login form defeats the form recipe (authentik: shadow-root stages
  plus an off-screen password-manager helper form the generic recipe typed
  into) logs in through the site's own documented API, the one its UI uses.
  The rules:
  - **Where it runs:** every request in a FRESH CDP isolated world of the
    login page, which must be on the item's fill origin (checked in Python and
    in the page).
  - **What it may call:** ONE fixed path (authentik's flow executor,
    `/api/v3/flows/executor/<slug>/`), same-origin only (`mode:
    'same-origin'`, the final URL must be that path). A POST never follows a
    redirect: a 307/308 would re-send its body; on a redirect the step GETs
    the fixed path itself.
  - **The secret:** origins are checked, then `attempt.entered()` and
    `mark_submitted()` run, right before the ONE POST that carries the secret.
    That secret is never sent again: a stage asking for it again is a failure.
    Once it went out, a passed deadline or an unanswered request ends the
    recipe WITHOUT a verdict (the broker's logged-in check decides), never a
    "did not finish" failure.
  - **What comes back:** only a value-free summary (stage name, error field
    names and codes, device classes) — never page text, never a secret.

  `SubmitTripwire` and `read_submit_buttons` do not apply: there is no form, so
  no default button to guess, no secondary form action to screen, and every
  request is the recipe's own to a fixed path.
- **Onboarding guard (WS3, `plans-done/PLAN_ws3-onboarding_DONE.md`)**: a new or changed broker
  item is reviewed BEFORE the vault write (`agent-login.py -V -i MANIFEST`,
  `broker/onboarding.py`: the broker's own `site_item_from_json` +
  `identity_rules` over the whole collection, displacement of established items
  included; levels refused / unusable / risk / hint, fixed codes, sanitised
  ids). Never duplicate a broker refusal rule in the review — call the broker's
  function (the storage-key rule lives in the leaf `broker/storage_rules.py`
  for both). `-p SITE` is the ONE promotion transaction: one budgeted
  `browser.py login` at most (`als.claim_trial` under the site-state flock,
  refunded only on a proven pre-submit record, `-E` re-arms), never a retry;
  a promotion holds for ONE `onboarding.config_digest` of the VAULT-authored
  config (`config_canon`, versioned `CONFIG_V`: never hash a view-format
  detail or a code-derived flag, or a broker release flips every promotion;
  `changed` / `config_unknown` stop `login -s`; an older version re-adopts
  at the next `-S` when `onboarding.legacy_digests` shows the config
  unchanged, whatever the last check said, else only after a fresh strict
  ✅; Safari-fill-only fields (`SAFARI_ONLY_FIELDS`: `safari_fill`) are
  never hashed, tp#1127). `-t` of a not-usable broker site takes the
  same budget. Removal is `-D SITE` twice (listed: demote + logout incl.
  storage, skipped when a sibling account shares the scope in the same
  instance unless `-F`; gone: the daemon's `forget` op under its site lock
  after a fresh, non-shrunken vault read, then every client trace). `forget`
  never lifts a limiter block or an identity lockout (`left`, for
  `install.sh -r`). Client state is same-uid policy, not a security
  boundary — the broker limiter is.
- **Credential rotation safety (tp#965, `PLAN_cred-broker-rotation.md`)**: the
  broker has NO password oracle — never add an op, report field or CLI that
  answers a secret's length, a hash or any comparison of it (`fingerprint`
  answers `removed`; comparisons are credentials' `credctl.py check -T`). An
  item in BOTH the login and the secrets collection is refused on both sides
  by its OWN `collectionIds` (`vault.collection_membership`, unreadable =
  refused too), never by its fields or name; the onboarding review calls that
  function.
- **The `agent_script` gate (tp#991, `PLAN_cred-one-collection.md`)**: the
  bootstrap's `secret_gate` (`collections` default | `report` |
  `agent_script`, `install.sh -W`) decides what `secret-run` may read; under
  `agent_script` ONLY items with `agent_script=true` (fail closed: absent,
  false or malformed = refused), from the one login collection plus the
  legacy secrets collection until `install.sh -D`. Refusals carry the closed
  `gate_code` set (`vault.GATE_CODES`) — consumers (credctl) map codes, never
  reason texts; never add a code without updating the plan's compare
  interface. The gate never becomes an oracle: no op compares a value.
  Flipping the live gate is a main-session live step (tp#889 R7g), never a
  builder's. `held` (a `rotation_lease` or `agent_hold`) is a skip, never a
  failure: checked before any vault read, never counted by the limiter (a
  hold found on the fresh secret read withdraws the reservation), never a
  quarantine or a failure mail; clients map it to exit 75 / `⏸ held`.
- **Agents renew Albert's own sessions through his Safari (WS1b,
  `plans-done/PLAN_ws1b-durability_DONE.md`)**:
  - **Who runs it:** `agent-login.py -L SITE` is agent-invoked ONLY. Every
    LaunchAgent sets `AGENT_LOGIN_SCHEDULED=1` and `-L` refuses with it. Never
    call it from `-c`, `-S` or `-R`.
  - **The one exemption: the Safari keep-alive (`-k`, tp#1644 B19, Albert's
    decision of 2026-11-13).** The LaunchAgent
    `com.albert.agent-login-safari-keepalive` (every 30 min, under log-ts.py)
    runs `agent-login.py -k`; it may log Albert's Safari in by itself, within
    these limits, all enforced in code (`keepalive_site`,
    `agent_login_keepalive.py`) and tested (`tests/test_safari_keepalive.py`):
    - only the sites of the one config key `kal.KEEPALIVE_SITES` (today
      `cscs`; github only after Albert adds it);
    - only while Albert is active: `alsafari.attended_gate` = the interactive
      gate (unlocked, on the console, < 15 min idle) without its `scheduled`
      refusal; safari.py `--status` first, so Safari is never launched;
    - the logged-in case touches nothing: `safari.py --background` proves the
      sentinel in a tab at the end of the front window (never the current
      tab, no activation), which safari.py closes; a tab it reports as left is
      closed with `--close-tab WID:TAB --expect-host` only when it is provably
      the probe's (last tab, not current, a recipe host, other tabs remain);
    - the probe is never proof either way: whenever it did not see the
      session — not seen, or it could not tell (a logged-out portal sends the
      tab to its login host, which safari.py reports as `bg-lost`:
      `tab_lost_or_left_origin`; one `--tabs` listing at the tab's place
      refines it to `login_host` — a site host other than the sentinel's,
      CSCS's Keycloak — or `tab_gone`; the log names the tab by host and
      plain path words only, `kal.tab_hint`, and a stopped `-O` proof
      prints its stuck reason, host and page shape) — and Safari answered
      it: not when
      quarantined, not during a live guided login (exit 75 = skip), at most
      one attempt per site per 6 h (`safari-keepalive.json`, stamped BEFORE
      the attempt as `typed`, failures count, unreadable = no attempt; a
      `-O` proof that stopped with nothing typed — no broker fill, no
      submit, no code mail — re-marks it `untyped`: 1 h then; an attempt is
      allowed 2 min before its window ends, so the 30-min launchd cadence
      landing a few seconds early keeps its cycle; a stamp without a kind
      counts as `typed`) → the `-O` proof
      under the Safari lock → only on its `safari_logged_out` the
      `-L SITE -s` login (`keepalive=True`: no page opened); never on an
      unknown answer or an error of the `-O` proof;
    - exit 4 (push, passkey, CAPTCHA, SMS), ANY failed re-login, or
      `kal.UNPROVEN_NOTIFY_AFTER` (3) runs in a row that proved no session
      (`unproven_runs`; reset by any proven session; a busy skip counts
      neither way) → one notification per site per 6 h: a macOS banner
      (osascript, the text as argv), a gog mail to Albert only when the
      banner fails. A busy login (exit 75) is a skip, no notification.
  - **The interactive gate** (`alsafari.interactive_gate`, exit 3): it also
    refuses on a locked console, when Albert is not on the console, and when
    nobody touched the Mac for 15 min. Locked = `CGSSessionScreenIsLocked` or
    `IOConsoleLocked` true; either present but not a boolean, or anything
    unreadable = refused. It proves SOMEONE is at the Mac, not that Albert
    started the run (the explicit agent invocation is that part).
  - **When `-L` goes on:** only from a DEFINITE logged-out of the free check
    (code `logged_out`; Notion also `wrong_account`). Never from `internal`,
    `unknown`, `indeterminate` or a gated code.
  - **The Notion exception (tp#1633, `PLAN_notion-headless-login.md`; Albert's
    decision, notion ONLY):** `-L notion` may renew the session HEADLESSLY,
    also while Albert is away and the Mac is idle or locked — no Safari
    window, no focus loss. Order: free check → Safari import (when Safari
    holds a session; an unreadable jar counts as none, `safari_jar: <why>` in
    the detail) → `browser.py login notion -M` (the e-mail code in an owned
    background tab of the shared Chromium, NOT behind the interactive gate) →
    only then the attended Safari login, behind the gate (exit 3 only there).
    - `-M` sends at most one code mail per 15 min (own cooldown file
      `notion-mail-code.json` + flock `notion-mail-code.lock` in the state dir,
      stamp written BEFORE the click), reads the code with himalaya under
      `SDSC_EMAIL_NO_AUTO_AUTH=1` (a dead EPFL grant is `mailbox_unreadable`,
      never a browser pop-up), triggers and submits once per process and
      quarantines notion on any failure after the submit (also a deadline,
      via `phase_hint: mail-code-submitted`).
    - `safari_login_lock` is held only for the free check and the Safari
      import; it is released before `-M` and reacquired only for the Safari
      fallback. A stop after something was sent (`credential`, `needs_albert_*`,
      `cooldown`, `email_code`, `wrong_account`, `indeterminate`, busy,
      timeouts) never falls through to Safari; only a stop before the trigger
      (`mailbox_unreadable`, `identity_unconfigured`, `himalaya_missing`,
      `state_unwritable`, `recipe_stuck` without a trigger) may.
    - `LaunchAgent`s still never run it (`AGENT_LOGIN_SCHEDULED`), and a plain
      `browser.py login notion` (no `-M`) stays guided-only (exit 4).
    - Proof: `logged-in notion` writes `sentinel` and `proof:
      server+sentinel` (server `loadUserContent` + the sidebar); a notion row
      with such a check gets `sentinel: "built-in"`, so agents.md drops the
      "weak proof" note.
    - `browser.py logout notion` deletes only `token_v2` / `notion_user_id`
      in the shared jar (device cookies stay, Safari untouched).
  - **Safari is driven only through `safari.py`, by LONG option names**
    (`--new-window`, `--handle`, `--expect-host`, `--user-only`, `--close`,
    `--capabilities`; never the short letters). Every fill, click and eval names
    the window AND the RECIPE's host (`--expect-host`, never a host read off the
    tab; safari.py also pins the tab's full origin). A safari.py exit by a
    signal (≥ 128, or negative) counts as "may have been done", like a kill.
    A safari.py whose `--capabilities` lack
    `handle`, `new_window`, `close`, `expect_host` or `sigterm_clear` drives
    nothing (`safari_py_outdated`). agents.md promises `-L` only when every
    feature the site's recipe needs is there (`agent_route`).
  - **The runner:** SIGTERM, a grace period, then SIGKILL. After a killed
    credential step `-L` clears the clipboard.
  - **What leaves safari.py:** only the closed fields `agent_login_safari`
    parses. Its page text, candidates and error messages are never stored or
    printed.
  - **Albert's stops:** only `needs_albert_captcha|sms|push|hardware_key`.
    Every other stop is the agent's — `vault_locked` included (the agent runs
    `~/.local/libexec/vault-touchid unlock-safari -a main` or onboards the item with
    `broker-add.py -Y`/`-Z`; Albert only touches Touch ID). safari.py's broker
    refusals map to `broker_unavailable|broker_unattended|broker_rate_limited|held`
    (exit 3) and `broker_refused` (exit 2), read from its JSON `broker` field.
    An SMS code is his only when the run asks for it (next point).
  - **SMS codes from the Pixel (tp#2775; today only `visana`).** Not proven on
    the live page yet (2026-12-24): tests cover it, the first live login is B14.
    - **Allowlist:** `SMS_SITES` in `agent_login_sms.py` names a site's exact
      sender and code pattern; changed only by a reviewed commit. It picks the
      right code for the right site; it is not a privacy boundary.
    - **When:** `PhoneSms.arm()` notes the phone's own time right before the
      login step sends the password; `poll()` reads only messages from that
      sender received after it. A live session, `-O` and scheduled runs never
      touch the phone. If the Pixel does not answer, `pixel-connect-adb.py` runs
      once (60 s at most; it re-arms Shizuku on the phone, as always). No
      message on the phone is changed or marked read.
    - **Fill:** the phone is polled for up to 30 s after the login step without
      reading Safari in between, then once per round while the SMS page is
      open. `SMS_FILL_JS` types only on the recipe's host, on a page that shows
      the site's SMS text and into an empty field, then clicks the button of
      `SMS_SUBMIT`. A code is submitted at most once per run: a fill call
      without a clear answer counts as submitted. A fill that typed nothing
      (`page`, `field`) is tried three times in total.
    - **Grace period:** after a submit the run waits at least 30 s and two page
      reads for the site before it asks Albert.
    - **Fallback:** every failure ends in one line that says why (`SMS_ASK`)
      and asks Albert to type the code, press the button or finish the login.
      His wait is 240 s from that line (phone not armed: from the first read of
      the SMS page); then exit 4 `needs_albert_sms`, the window stays open, and
      the site is quarantined, because the password was sent. Never ask him
      before the run does.
    - **Where the code goes:** never into output, logs, errors, a command line
      or a lasting file. The only trace is two 0600 temp files (`private_js`
      here, `run_js` in safari.py) that exist while the fill call runs; each
      is deleted in a `finally`. A SIGKILL skips that `finally`.
    - **What ADB access allows anyway:** the phone trusts this Mac's ADB key, so
      every process running as Albert can read every SMS, take screenshots, tap,
      type and change settings, with or without this code. The allowlist binds
      agent-login only and stops no rogue agent. For a site whose second factor
      is an SMS, this Mac holds both factors. Albert accepted this.
  - **A slow Mac (tp#2775).** Limits per safari.py call: `ACTION_TIMEOUT_S`
    150 s, `CREDENTIAL_TIMEOUT_S` 300 s for `--login` / `--otp`. They lie above
    safari.py's own limits, so it ends by itself and says why. A keep-alive run
    has `kal.RUN_BUDGET_S` 1300 s: no call starts that could end later (a
    `--login` also needs room for the page reads after it); closing our own
    window or tab always runs.
    - `safari_timeout` = a time limit was hit. It says nothing about Safari or
      the login: the state is unknown, never "logged out", never a broken
      recipe. `--status` is read-only and is asked twice before the code is
      given. Exit 3 before the login window opens, exit 2 later.
    - With "quarantined" (or "the quarantine could NOT be written") the
      password may have been sent: nobody retries, neither an agent nor Albert,
      before the main session ran `-Q SITE`. Without either line no password
      was sent: retry later, at a lower load.
    - In the keep-alive a timeout before the password is a skip: no
      notification, and it does not count towards the 3 unproven runs.
  - **safari.py is pinned** to mac-services' `bin/safari.py`; `SAFARI_PY_BIN` and
    a PATH lookup are honoured only inside pytest (`in_test_mode`).
  - **Credentials:** a credential step runs once. A failure after one
    quarantines (`-Q` releases it).
  - **A built-in import** (`SAFARI_BUILTIN`: notion, slack, openai, m365) is one
    interaction-lease transaction:
    1. the site's own check must say a definite logged-out;
    2. Safari's cookies are proven in a THROWAWAY browser context, server-side
       (Slack `auth.test` team + user id, OpenAI account ids, Notion's user
       record; m365: Teams after Entra's SSO, then the MSAL cache's account
       key — key names only);
    3. only on `match` does the shared jar change.

    A failed post-copy check is undone, and a failed undo is recorded
    (`undo: failed`).
  - **The ONE `new_context()` / `new_page` exception to the owned-tab ledger:**
    `_builtin_prove_isolated` (allowlisted in `tests/test_owned_tabs_tp845.py`).
    - The context is Playwright's (`Target.createBrowserContext`; no
      `browserContextId` in this source). It is closed in a `finally` right
      after the prover answers, and disposed when the process detaches.
    - The proof window is as short as the prover: Notion one server fetch (≤ 10
      s, no sidebar wait), OpenAI two fetches (≤ 10 s) after a self-clearing Cloudflare challenge (≤ 15 s), Slack its boot poll (≤ 20
      s) + `auth.test` (≤ 10 s), each plus the page load.
    - Residual: for up to ~45 s, another Playwright client attached to the
      shared browser (an agent's MCP, `browser.py eval`) can LIST the proof
      tab. Its cookie jar, storage and service workers stay separate from the
      default context, so it holds no foreign session where agents work.
  - **Mail codes** count only from DKIM-signed mail (the topmost
    Authentication-Results) and only when two polls in a row agree.
  - **Expected accounts** live in the 0600 override file
    `~/.config/agent-login/safari-logins.json`, never in this repo.
  - **Tests** set `AGENT_LOGIN_SAFARI_OVERRIDES`, `AGENT_LOGIN_TOOLCHAIN=off` and
    `AGENT_LOGIN_SAFARI_FEATURES=none` (conftest), and fake safari.py, himalaya
    and ioreg.
- **`security` (keychain) calls go through `_security_run` only**: new session, no
  timeout, never `kill`/`terminate` — killing a client mid-dialog crashed
  `securityd` (tp#504). Writes are delete-then-add pinned to the default keychain,
  never `add-generic-password -U`. Reads wait for a locked keychain.
- The shared browser is LIVE infrastructure with the user's real sessions:
  never `down`/`switch`/`login` it casually, and never edit `bin/browser.py` / `bin/browser_impl.py`
  in place from a subagent while consumers may exec it — use a worktree.
- **Headless = plain Chrome UA**: `--headless=new` says `HeadlessChrome`, which
  Cloudflare challenges (claude.ai, chatgpt.com); headless launches pass
  `--user-agent` from `_headless_user_agent`, so `_browser_mode` also reads the
  root process's `--headless` flag. Keep both in sync.
- **Instances**: `CLAUDE_BROWSER_INSTANCE=private` runs a second shared browser
  (own profile `~/.cache/claude-browser-private`, CDP 9223, own coordination
  files) — for Albert's private claude.ai account, since one profile holds one
  claude.ai session. Known instances: `INSTANCE_PORTS` in `bin/browser_impl.py`.
  A launchd context may cold-start only the instances in
  `LAUNCHD_START_INSTANCES` (just `private`: public hosts only, so the missing
  Local Network grant costs nothing, tp#3307); `up` refuses it (exit 75,
  tp#1663) for every other instance, `switch` for all. A terminal `up` reuses
  a launchd-started private browser instead of relaunching it. Never add a
  LAN instance to that set.
  WS5 role instances `admin` (CDP 9224) and `alt` (9225) hold the accounts of a
  site that must not share a cookie jar with its default account (a broker
  item's `instance`; README "Accounts that share a site"). **Invariant**: one
  cookie scope in one instance holds at most one account (`identity_rules`
  refuses a second), and a multi-account item passes `logged-in` only with the
  server identity proof (below): `login`/`logged-in` of such an item re-run themselves in
  its instance when `CLAUDE_BROWSER_INSTANCE` is unset, and refuse
  (`wrong_instance`) when a run is pinned to another one (an explicit instance,
  ANY `--cdp-port`, or a port that is not the instance's); `logout` and
  `assisted-login` refuse the same way. A `logged-in` that finds a foreign
  account's session in an item's instance (`wrong_account`) clears it at once —
  the item's cookies (its cookie hosts and subdomains, its `cookie_names`; with
  path scopes — `agent_cookie_scopes`, `identity.CookieScope` — only inside
  the scope paths and on their ancestor paths, never a sibling realm's) and,
  when its recipe reads its token from localStorage (ABS, Navidrome), its
  declared storage keys on its check / fill origins plus the recipe's token
  key on the check origin only — and, for a recipe that names the page's own
  account claim (Run:ai `logged-in-user-email`), that key on the recipe's
  origin (`identity.foreign_storage_keys`; registered,
  then the lease; a fresh owned tab with the service-worker bypass applied,
  served a nonce-marked blank document by its own route, so the app never
  runs there — keys are removed only after the isolated world sees that nonce
  and no controlling worker, else nothing and "could NOT be cleared"; never
  `Storage.clearDataForOrigin`), never anything else and never the broker's
  profile; the next login then starts logged out. Another open tab of the
  same app may write its token back later: "cleared" holds at read-back time
  (fail-safe — such a session is still never proven as the item's account: the
  next proof mismatches, or the broker's guard gives no verdict). A multi-account item
  passes `logged-in` only with the server identity proof (the reviewed recipe in
  an isolated world of the probe tab + the broker's one-use challenge); only a
  digest ever crosses CDP or the socket. `agent-login.py -c` starts a role
  instance only when one of its rows needs it and stops it again unless a
  registered client (e.g. the opt-in `playwright-admin` MCP) uses it.
- **Keychain list = names only**: `agent_login_keychain.py` reads attributes and
  access lists (`dump-keychain -a`, never `-d`), and masks any service/account
  name that looks like a secret value (`safe_name`) — some items store the
  secret AS their name. Never print raw keychain attribute dumps. The
  readability scan (`-a`, ~15 s) is cached, but every listing re-reads which
  items EXIST (`dump-keychain` without `-a`, ~30 ms) and drops deleted ones,
  counting new ones (tp#1059); those raw names are compared, never printed.
- **What agents can use** = `agent-login.py -A` (the file
  `~/.local/state/agent-login/agents.md`, refreshed by `-S` every 30 min and by
  every `agent-login.py` run; a SessionStart hook in agent-harness' Claude
  settings prints it into each session).
- **No Cloudflare Access team session in the shared browser (tp#1466)**: a
  cookie on or under `cloudflareaccess.com` (`broker/access_team.py`; a
  configured team domain outside it is rejected) is never exported, injected
  or copied from Safari,
  and is swept from the shared jar after every injection, import, `login` and
  guided login — it would let Access open decide as Albert. A new path that
  writes cookies into the shared browser calls `_drop_access_team_cookies`
  (or `_access_team_sweep`) after it, in a `finally`, and passes the
  `AccessSweep` through `_access_team_verdict` (a failed sweep is never a
  success: `access_team_sweep_failed`). Delete team cookies only through
  `_sweep_team_cookies` (exact identity over CDP), never with Playwright's
  `clear_cookies(filter)` — it clears the whole jar and re-adds the rest.
  Never add an exemption; per-app Access cookies on the app's own host are
  fine. Agent navigation (Playwright MCP, `open`, `eval`, any CDP client)
  is covered by the periodic sweep (tp#1468): `browser.py sweep-access -A -q
  -S` every 60 s (LaunchAgent `com.albert.browser-access-sweep`, via
  `bin/access_sweep.py`: one process, Playwright never imported, tp#1963; a clean
  pass is proven and recorded by `bin/access_sweep_fast.py` without
  `browser_impl.py`, any doubt runs the full sweep. A change to the sweep's
  registration, state files, port table or team-domain rule goes into both;
  `tests/test_access_sweep_fast.py` compares them), raw CDP
  only, state in `<cache>/access-sweep.json`, read by `doctor`. Keep it
  attach-free (no Playwright, no `Target.*`/`Page.*`), journal-quiet on a
  clean pass and value-free on every sink; an injection never falls back
  to `browser.new_context()` (`_shared_jar`).
- **No secrets, ever** — this is a public repo. Configuration is env vars + keychain
  *labels* only. gitleaks must stay clean.

## Where things live

- The tool: `bin/browser.py`, a small launcher, and the program `bin/browser_impl.py`
  (single file, a module: no shebang, no x bit). Python compiles a script on every run but caches an imported module
  (`bin/__pycache__/browser_impl.cpython-*.pyc`), which saves most of a short
  command's CPU time. Run the launcher (jobs, self-spawns: `_launcher_path()`); load
  or read the module in code and tests — importing the launcher raises ImportError.
- `.test-gate.toml` + `scripts/check_launcher.py`: a commit that puts the whole
  program back into `bin/browser.py` (e.g. copied from a worktree made before the
  split) is refused. A rebase conflict resolved that way skips the commit hook; the
  next commit is refused instead. Move such a change to `bin/browser_impl.py`.
- The overview of who consumes it is kept in the owner's private notes, outside this repo.
- Private/local notes: `CLAUDE.local.md` (gitignored); `CLAUDE.md` is a gitignored
  shim that imports this file.
