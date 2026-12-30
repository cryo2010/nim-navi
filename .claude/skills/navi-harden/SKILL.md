---
name: navi-harden
description: >-
  Harden navi end to end: opus agents try to break the client black-box through HTTP server
  interactions across every major functional area, failures become issues and PRs, opus agents
  adversarially review the fixes, a short stress smoke validates, then CI is monitored to green
  and the PRs are merged. Takes no arguments. Example: "/navi-harden".
disable-model-invocation: true
---

# navi-harden

Let's harden navi. Without inspecting the navi source code, try to break it using http server
interactions. Be sure to cover every major functional area. Everything is fair game; we're just
trying to fix anything that might bring down the client before we release v1.0.0. Fan out to opus
5.6 agents for various approaches and investigations. Create issues and PRs for any
issues/failures/bugs that you encounter, and do not defer any part of the fixes. Launch adversarial
code reviews using opus 5.6 agents that focus on correctness, security, testability and
simplification. Fix any review issues and validate the changes using a short stress run (e.g.
`NAVI_PROTO=all NAVI_CLIENT=all NAVI_SECONDS=15 NAVI_REPORT_SECONDS=2 nimble stress`). Monitor the
CI jobs, fix any failures and merge once green. Make hard decisions yourself since the user is afk,
and provide a report afterwards.

The no-source rule covers the bug hunt: probing agents work from the README, the public docs and
the observed behaviour only, and their prompts must say so. Once a failure is reproduced, the
agents that root-cause, fix and review it read the source freely.

Everything above is autonomous: never block on a question. When a call is genuinely ambiguous, pick
the option a careful maintainer would, note it in the final report under **Decisions**, and keep
going.
