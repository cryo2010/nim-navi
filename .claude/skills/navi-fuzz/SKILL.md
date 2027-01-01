---
name: navi-fuzz
description: >-
  Start and monitor a navi fuzzing run from a plain-English prompt, and fix what it finds.
  prompt (string): fuzzing details. Understood hints:
  targets = http/1|http/2|http/3|websocket|sse|fields|decompression|client|a target of tests/fuzz/targets.txt|all;
  duration = e.g. "8 hours", "30m", "90s", per target; intensity = light|normal|deep;
  plus optional workers, seed.
  Example: "/navi-fuzz Fuzz http/2 for 2 hours, deep".
disable-model-invocation: true
arguments: prompt
allowed-tools: Bash, Read, Edit, Write, Agent, Monitor, ScheduleWakeup
---

# navi-fuzz

Orchestrate the following task: $ARGUMENTS. Turn the task into a set of pinned fuzzing runs, one
per target. Fan out to opus 5.6 agents (within the CPU budget of section 2) to run a target each,
monitor it and report any finding back to you. Once an agent reports a finding, let the other
agents finish; fix the findings; launch an adversarial code review focused on correctness, edge
cases, security, testability and simplification; fix the review issues; run the unit tests in a
loop 10 times and then restart the fanned out run. Drive an autonomous **finding → fix → restart**
loop until one complete round passes clean on every target. Do not defer any part of the fixes, and
fix any new issues that you discover on the way. Then open a PR, fix any CI failures and merge once
CI is green. Make hard decisions yourself since the user is afk, and provide a report afterwards.

`$prompt` is the whole invocation text (also `$ARGUMENTS`). If it is empty, ask the user what to
fuzz and stop.

## 1. Parse the prompt into a command

**Targets.** `tests/fuzz/targets.txt` is the list: each line has a target, its group and its image.
Print it with `bash tests/fuzz/run.sh --list [selection]`. A prompt that names no target means
`all`. Otherwise take the first match:

| Prompt says… | `NAVI_FUZZ_TARGET` |
| --- | --- |
| the name of a target (`h1`, `hpack`, `h2raw`, …) | that target |
| http/1, http/1.1, response parser | `http1` |
| http/2, h2, frames, flow control | `http2` |
| websocket, ws | `ws` |
| sse, event stream, streaming events | `sse` |
| url, redirect, cookies, headers, fields, injection | `fields` |
| decompression, gzip, brotli, zstd, body | `decode` |
| proxy, socks | `proxy` |
| cache | `cache` |
| multiplexing, the mux, concurrent requests, GOAWAY | `h2mux` |
| chronos | `client-chronos` |
| asyncdispatch | `client` |
| the client, the whole client, connection pool, retries | `clients` |
| http/3, h3, quic, qpack | `http3` |
| everything, all, the client, navi | `all` |

**Settings** (only those that the prompt names; the defaults are right otherwise):

- `NAVI_FUZZ_SECONDS`: **per target**. "8 hours"→`28800`, "30m"→`1800`. Default `60`, which only
  shows that everything works. If the prompt gives a total ("spend the night on it"), divide it:
  total / (targets / targets that run at once).
- `NAVI_FUZZ_INTENSITY`: `light` ("quick look", "smoke"), `normal` (default), `deep` ("thorough",
  "deep", "before the release"). What they do is in `tests/fuzz/README.md`.
- `NAVI_FUZZ_JOBS`: workers per target, from "4 workers". Unset: see the CPU budget below.
- `NAVI_FUZZ_SEED`: from "seed 42". It repeats a run only with one worker and the same corpus.

**Echo the exact command before running it**, on its own line, e.g.:

```
NAVI_FUZZ_TARGET=h2raw NAVI_FUZZ_SECONDS=7200 NAVI_FUZZ_JOBS=4 NAVI_FUZZ_INTENSITY=deep nimble fuzz
```

## 2. Launch

- **CPU budget.** `docker info --format '{{.NCPU}} {{.MemTotal}}'`, less two CPUs for everything
  else. Targets at once x `NAVI_FUZZ_JOBS` must stay within it, and within 1 GB of memory per
  worker. Leave room for other sessions' containers (`docker ps`). With more targets than fit, run
  them in waves. At most 10 agents.
- **Work from a frozen tree.** Use a worktree in the scratchpad, and do not edit it while an image
  is building: the build copies the tree.
- `h3` runs in an image of its own, which builds OpenSSL, ngtcp2 and nghttp3 the first time. That
  takes long, and all CPUs: build only one such image at a time.
- Set `NAVI_RUN_ID=<target>` on every run: it names the image tag and the container
  (`navi-fuzz-<NAVI_RUN_ID>`), so runs at once do not disturb each other.
- Run with **Bash `run_in_background`**, redirecting to `<scratchpad>/fuzz-<target>.log` (2>&1).
  nimble may be reaped on a long run while the container goes on, and then the file stops.
- The corpus (`tests/fuzz/corpus/`) stays on the host and is gitignored. Keep it between rounds: a
  restart then goes on where the last run stopped.

## 3. Monitor

Start a background until-loop that exits on a verdict. Read the log file first. Only when nimble is
gone without one, read `docker logs navi-fuzz-<id>`: the container removes itself at its end, and
does not exist yet while the image is built, so that its absence alone means nothing. Once nimble
has been reaped, save that output as it comes (`docker logs -f ... > <file>`).

- **PASS**: `== fuzz <target>: ok ==`
- **FINDING**: `== fuzz <target>: FINDING <file> ==`. The stack trace and the sanitizer report are
  above it in the log.
- **BROKEN RUN**: `NO RUNS` or `ERROR`, or nimble and the container are gone without a verdict. This is a fault
  of the harness or the machine (a target that does not compile, out of memory), not of navi's
  parsers. Fix it and run that target again; never report it as a pass.

Also set a `ScheduleWakeup` (~1200s) as a fallback. On each wake show one line per target from the
last progress line, `#<inputs>: cov: <edges> ft: <features> corp: <corpus> exec/s: <rate>` (with
one worker the line has no colon after the number). How to read it:

- `cov` still grows: the time is well spent.
- `cov` has not grown for a quarter of the run: **saturated**. That is a result, not a failure. Say
  so, and suggest `deep`, or work on the target, rather than more hours.
- `exec/s` under 100: the target is slow or an input is close to a hang. Look at
  `stat::slowest_unit_time_sec`. `h2mux` and the `clients` run an event loop with real timeouts
  and do 100 to 300 per worker.

## 4. On PASS → report and finish

Once every target has passed in the same round, run `NAVI_FUZZ_MODE=merge` and then
`NAVI_FUZZ_MODE=coverage` on them, and go to section 6.

## 5. On FINDING → reproduce, fix, restart (the core loop)

1. **Keep the input**: copy it from `tests/fuzz/findings/<target>/` to the scratchpad, with the tail
   of the log.
2. **Reproduce and minimize** (paths are relative to the repository and must be below
   `tests/fuzz/findings/`):
   ```
   NAVI_FUZZ_TARGET=<target> NAVI_FUZZ_MODE=replay NAVI_FUZZ_INPUT=tests/fuzz/findings/<target>/<file> nimble fuzz
   NAVI_FUZZ_TARGET=<target> NAVI_FUZZ_MODE=minimize NAVI_FUZZ_INPUT=tests/fuzz/findings/<target>/<file> nimble fuzz
   ```
   The result is `tests/fuzz/findings/<target>/minimized`. Check that it still fails for the same
   reason: minimizing may slide into another bug, which then is a finding of its own. A hang
   (`timeout-*`) may also be a slow machine: replay it alone first.
3. **Decide whose bug it is.** The target claims a property; navi may never have promised it. Read
   the code, its comments and the RFC. If the claim is wrong, correct the target, and say so in the
   report. Never weaken a claim only to make a run pass.
4. **Ensure the session fix branch** (once, on the first finding): `fix/fuzz-<shortslug>` off
   `origin/main`.
5. **Dispatch an opus Agent** (`subagent_type: claude`, `model: opus`) per root cause, with the
   minimized input, the stack trace and the verdict of step 3. Several findings often have one
   cause: compare the traces first. The agent has to:
   - open an issue with what a server can do with it, without attribution of any kind (and have
     the fix close `Nightly fuzz: <target>` too, if that is the same finding)
   - fix the cause in navi, not the symptom at the place of the crash, and look for the same
     mistake in the sibling code (the other protocols, the other backends)
   - add a unit test that fails without the fix
   - commit the minimized input as `tests/fuzz/seeds/<target>/<what_it_shows>`
   - replay all seeds and fuzz the target for 300 s
   - commit: one commit per fix, semantic message, **no AI attribution** (`no-claude-attribution`
     memory). Do **not** push.
6. **Review, then unit tests 10 times** (`checkmate --loop=10 --loop-in-process`).
7. **Restart the full run** with the original parameters, and repeat until a complete round is
   clean.

## 6. Final report

- The exact command(s), the targets, and the total wall-clock.
- Per target: inputs run, coverage at the start and at the end, and whether it is saturated.
- Findings: for each the target, what a server could do with it, a one-line root cause, the issue
  and the commit; and separately the faults of the targets themselves.
- What no input reaches in the code under test, from the coverage report, if it matters.
- Branch name + `git log --oneline main..<branch>`, and the link to the merged PR.
- A clear **PASS** statement. If there were no findings, say so: no branch was created.
