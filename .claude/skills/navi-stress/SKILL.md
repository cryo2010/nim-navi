---
name: navi-stress
description: >-
  Start and monitor a navi Dockerized stress soak from a plain-English prompt.
  prompt (string): stress run details. Understood hints:
  workload = websockets|requests|sse|stream upload|stream download|mixed;
  protocol = h1|h2|h3|all; client = sync|asyncdispatch|chronos|js|all;
  duration = e.g. "8 hours", "30m", "90s"; plus optional clients/concurrency/servers/recycle,
  server = hypercorn|vortex, chaos = all|none|fault modes.
  Example: "/navi-stress Stress websockets for 8 hours for all protocols using the chronos client".
disable-model-invocation: true
arguments: prompt
allowed-tools: Bash, Read, Edit, Write, Agent, Monitor
---

# navi-stress

Orchestrate the following task: $ARGUMENTS. Turn the task into a matrix of pinned `nimble stress<Workload>` soaks. Fan out to opus 5.6 agents (up to 10 in parallel) to run the soak, monitor it and report any failures back to you. Each agent should handle one combination of client/protocol/workload (e.g. chronos/h2/sse). Once an agent reports a failure, let the other agents finish; fix the issues; launch an adversarial code review focused on correctness, edge cases, security, testability and simplification; fix the review issues; run the unit tests in a loop 10 times and then restart the fanned out stress run. Drive an autonomous **fail → fix → restart** loop until one complete round passes clean on every cell. Do not defer any part of the fixes, and fix any new issues that you discover during the stress run. Then open a PR, fix any CI failures and merge once CI is green. Be mindful that hangs are a common issue and look for opportunities to find them early to save time. Make hard decisions yourself since the user is afk, and provide a report afterwards.

`$prompt` is the whole invocation text (also `$ARGUMENTS`). If it is empty, ask the user what to
stress and stop.

## 1. Parse the prompt into a command

Read `$prompt` and pick exactly one workload task, then only the `NAVI_*` knobs the prompt
actually names. Rely on harness defaults for everything unnamed (do not invent values).

**Workload → nimble task** (first keyword match wins):

| Prompt says… | Task |
| --- | --- |
| mixed, all workloads at once, interaction, cross-workload | `stressMixed` |
| websocket, websockets, ws | `stressWs` |
| request(s), http, verbs, GET/POST/… | `stressRequests` |
| sse, server-sent, events | `stressSse` |
| upload, stream up | `stressStreamUpload` |
| download, stream down | `stressStreamDownload` |
| (unspecified) | `stress` |

Follow the described **workload**, not any task name the user happens to type. "Stress
websockets" → `stressWs` even if the user wrote `stressRequests`. (`nimble stress` runs a short
smoke of all six, `mixed` included, one after another; use it only if the prompt clearly asks for
an all-workloads smoke. `stressMixed` is different: it drives all five workloads at the same time,
against one server set and through the same `Navi` instances, for the full duration, which is the
soak that finds cross-workload interactions.)

**`mixed` specifics:**

- **Clients:** `asyncdispatch`, `chronos` and `js` only. There is no sync mixed client, so leave
  `sync` out of the matrix when expanding "all clients": a cell pinned to it runs nothing and
  exits with `NO CELLS RAN`. (`js` with `stressStreamUpload` is the same case.) The js cell mixes
  four of the five workloads, because js cannot stream a request body.
- **Worker split:** fixed at requests 40% / ws 20% / sse 20% / upload 10% / download 10% of
  `NAVI_CLIENT_COUNT` x `NAVI_CONCURRENCY`, and printed at cell start. There is no knob to reshape
  it or drop a workload; if the prompt asks for that, say so in the report.
- **Stream size:** leave `NAVI_STREAM_BYTES` unset unless the prompt names a size. `stressMixed`
  defaults it to 256 MiB, not the 1 GiB of the dedicated stream tasks.
- **h3:** under the default hypercorn origin the ws workload dials its own QUIC origin, so it does
  not share a connection with the other four. `NAVI_SERVER=vortex` puts all five on one.
- **Reading it:** each workload has its own counters and its own zero-work check, so one stalled
  workload fails the cell. Compare rates to other mixed runs, never to the single-workload cells.
  If one workload collapses, read `lag avg Xms max Yms` on the final line first: a large lag means
  the client event loop is starved, not that the origin is slow. A cell can overrun
  `NAVI_SECONDS` by about one transfer; while report lines keep printing, that is not a hang.

**Env knobs** (set only when named in the prompt):

- `NAVI_PROTO` = `all` | `h1` | `h2` | `h3` — from "all protocols"→`all`, "h2"/"http/2"→`h2`,
  "http/3"/"h3"→`h3`, "http/1"/"h1"→`h1`. Default (unset) is `h2`.
- `NAVI_CLIENT` = `sync` | `asyncdispatch` | `chronos` | `js` | `all` — from "chronos client"→
  `chronos`, "asyncdispatch"→`asyncdispatch`, "sync"→`sync`, "js"/"node"→`js`, "all clients"→
  `all`. Default (unset) is `all`. js runs once, as h1, because it cannot pin a protocol: when
  fanning out, give js a single `NAVI_PROTO=h1` cell (js pinned to h2 or h3 is `NO CELLS RAN`).
- `NAVI_SERVER` = `hypercorn` | `vortex`: the origin under test, from "vortex"/"against vortex"→
  `vortex`. Default (unset) is `hypercorn`, the interop evidence; keep it unless the prompt asks
  for vortex. `vortex` serves h1, h2 and h3 from one native Nim process per instance, which suits
  questions about navi's own throughput, h3 behaviour or fairness. Always say which server
  produced a number, and never compare rates across the two. `NAVI_RECYCLE` does much less under
  vortex (nothing at all on h3), so a recycle soak belongs on hypercorn.
- `NAVI_CHAOS` = `all` | `none` | CSV of `stall,slowbody,truncate,garbage,vanish,badframes`,
  `zerowindow,headerbomb,redirectloop,vanish-on-accept,stall-on-accept` (no spaces): a
  misbehaving-server sidecar that separate navi clients attack while the normal verified soak keeps
  running. **Default (unset) is `none`: chaos is opt-in here, unlike vortex's soak.** From "with
  chaos"/"hostile servers"/"misbehaving servers"→`all`; a prompt naming specific faults→the
  matching CSV. `badframes` is h2/h3 only, `zerowindow` is h2 only, sync skips the two `stall`
  modes, and js is excluded (its cell runs without chaos, so do not report it as chaos coverage).
- `NAVI_SECONDS` = duration in seconds. Parse natural language: "8 hours"→`28800`,
  "90 minutes"/"90m"→`5400`, "30m"→`1800`, "90s"/"90 seconds"→`90`. Default `60`.
- `NAVI_REPORT_SECONDS` = **derived, always set it**: `clamp(round(NAVI_SECONDS / 32), 60, 900)`.
  (28800/32 = 900; 3600 → ~113 → set 120-ish is fine, just clamp; short runs floor at 60.)
- Optional pass-throughs, only if the prompt names them: `NAVI_CLIENT_COUNT`, `NAVI_CONCURRENCY`,
  `NAVI_SERVER_COUNT`, `NAVI_REQ_COMPRESSION`, `NAVI_RESP_COMPRESSION`, `NAVI_CONTENT_TYPES`,
  `NAVI_STREAM_BYTES`, `NAVI_RECYCLE`, `NAVI_KEEPALIVE_MAX`, `NAVI_KEEPALIVE_TIMEOUT`,
  `NAVI_LOG_ERRORS`; for vortex, `NAVI_VORTEX_RUNTIME` (`sync`|`async`|`chronos`, default `sync`)
  and `NAVI_VORTEX_REF` (a full 40-character nim-vortex sha; the default is pinned); for chaos,
  `NAVI_CHAOS_CONC` (workers, default 8) and `NAVI_CHAOS_SEED` (default 1; the same seed replays
  the same schedule, so keep it when reproducing a chaos failure).

Reference (don't re-derive): tasks + the `runStress` env passthrough live in `navi.nimble`;
the full knob table with defaults and the pass/fail banner semantics are in
`tests/stress/README.md`.

**Echo the exact command before running it**, on its own line for observability, e.g.:

```
NAVI_PROTO=all NAVI_SECONDS=28800 NAVI_REPORT_SECONDS=900 NAVI_CLIENT=chronos nimble stressWs
```

Only include the env vars you actually set. Keep the invariant `<env> nimble stress<Workload>`.

## 2. Launch the soak

- Set `NAVI_RUN_ID=<workload>-<proto>-<client>` (e.g. `ws-h3-chronos`) on every cell you fan
  out: it isolates the cell's docker image tag and container name from the sibling cells, so
  concurrent builds cannot re-tag one another's image and every container has a name. If the
  matrix spans both servers, append the server to the id (e.g. `ws-h3-chronos-vortex`).
- Image: `NAVI_PROTO` of `h3` or `all`, or `NAVI_SERVER=vortex` on any protocol → repo
  `navi-stress-h3` (heavier build); otherwise repo `navi-stress`. The nimble task builds
  `<repo>:<NAVI_RUN_ID>` then does
  `docker run --rm --name <repo>-<workload>-<NAVI_RUN_ID> … <image>`.
- Run the built command with **Bash `run_in_background`**, redirecting to
  `<scratchpad>/<workload>.log` (2>&1). The first `docker build` can take a while (minutes for
  the h3 image) — that's expected.
- Once `docker run` has started, find the container id:
  `docker ps --filter name=<repo>-<workload>-<NAVI_RUN_ID> --format '{{.ID}}'` (retry
  until non-empty; the build must finish first).

## 3. Monitor via `docker logs`, not the piped file

nimble does not propagate exit codes and **reaps its driver process on long soaks** while the
container keeps running (see the `monitor-stress-soaks-via-docker-logs` memory). So watch the
container, not `<workload>.log`.

Start a **Bash `run_in_background`** until-loop over `docker logs -f <id>` that **exits on a
terminal state**, so the harness wakes this skill exactly at the decision point:

- **PASS**: line matching `== <workload>: all cells passed ==`
- **FAIL**: any of `== <workload>: FAILURES ==`, `== <workload>: NO CELLS RAN ==`, `mismatch`, `checksum`, `Traceback`,
  `err[1-9]`, `panic`, `assert`, `Killed`, `CHAOS-FAIL(`

With chaos on, each cell also prints `[<workload> <proto> <client> chaos]` lines tallying each mode
as `ok/expected/other`; those errors are intended, not failures. Violations print
`CHAOS-FAIL(hang|pin|mode|fd|mem)`. A clean cell ends with `chaos leak-check ok`. A cell still
running at `NAVI_SECONDS` + 180 s is killed and fails.

Have the loop print which terminal signature it hit and exit. Also set a `ScheduleWakeup`
(~1200s) as a fallback heartbeat in case the container hangs and emits nothing. On each wake,
if still running, sample the latest report lines (`200x… | RSS … | heap … | t=…s`) so you can
show progress and the memory-flatness trend.

## 4. On PASS → report and finish

Go to section 6.

## 5. On FAIL → stop, fix, restart (the core loop)

1. **Preserve evidence before teardown** (the container is `--rm`, so its logs vanish on stop):
   `docker cp <id>:/navi/stress-srv-logs <scratchpad>/srv-logs-<n>`. Snapshot the failing cell
   (workload × proto × client) and the tail of `docker logs <id>` into the scratchpad.
2. **Stop the run**: `docker kill <id>`, and kill the background nimble job.
3. **Ensure the session fix branch** (create once, lazily, on the first failure; reuse it for
   every later fix): `git checkout -b fix/stress-<workload>-<shortslug>` off `main`. If it
   already exists this session, stay on it.
4. **Dispatch an opus Agent** (`subagent_type: claude`, `model: opus`) per failure with the
   failing cell, the log tail, and the preserved server logs. Tell the agent to:
   - Root-cause and fix the issue in the navi source. If the cell ran under `NAVI_SERVER=vortex`,
     rerun it with `NAVI_SERVER=hypercorn` first: if it passes there, suspect vortex. Confirm with
     a non-navi client before changing navi, and if it is a vortex bug, report it as such.
   - **Validate with a short, focused run** before committing: same workload, pinned to the
     failing `NAVI_PROTO` and `NAVI_CLIENT`, with the same `NAVI_SERVER`, `NAVI_CHAOS` and
     `NAVI_CHAOS_SEED`, `NAVI_SECONDS=120`. Do **not** edit `.nim` while a
     stress build is copying the worktree (`stress-builds-from-worktree` memory) — only build
     when no run is active.
   - Commit on the session branch: **one commit per fix**, semantic message, **no AI
     attribution** of any kind (`no-claude-attribution` memory). Do **not** push.
   - Return the root cause (one line) and the commit sha.
5. **Restart the full run** with the original parameters (full duration and matrix) from
   section 2, and resume monitoring at section 3.
6. **Repeat** until a complete run reaches the PASS banner with no `err`/mismatch.

## 6. Final report

Print a markdown summary:

- The exact command(s) run and total wall-clock.
- Iterations: how many failures were fixed; per failure: the cell, a one-line root cause, and
  the commit sha.
- Branch name + `git log --oneline main..<branch>`.
- Final RSS/heap trend from the last report lines (confirm memory stayed flat).
- A clear **PASS** statement, and the link to the merged PR.

If no failures occurred, say so: one clean run, no branch created.
