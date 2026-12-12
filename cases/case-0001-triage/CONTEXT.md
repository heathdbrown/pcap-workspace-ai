---
title: Case 0001 - capture triage
description: triage an as-yet-unnamed capture; questions derived from the traffic itself
status: closed
opened: 2026-12-11
---
# Case 0001 - capture triage - investigation record

One case: the capture dropped into `input/` (pending delivery) and the question of what it
contains, before any hypothesis is imposed on it.

## Case input

- Working (this case): `input/` — put the capture (`.pcap` / `.pcapng`) here (not yet delivered)
- Reference (every case): [rubric](../../_shared/rubric.md)

## Stages

| Stage | Job |
|---|---|
| [01_triage](01_triage/CONTEXT.md) | triage the capture |
| [02_flows](02_flows/CONTEXT.md) | inventory the flows |
| [03_investigate](03_investigate/CONTEXT.md) | investigate the hypotheses |
| [04_write](04_write/CONTEXT.md) | write report and evidence |
| [05_close](05_close/CONTEXT.md) | close and archive |

## Status

Frontmatter `status:` runs `open -> triaged -> flows-mapped -> investigated -> written -> closed`.
Derive it from the stage checks: run `python -I _tools/status.py` from the workspace root.

## Check

Run `python -I _tools/links.py` from the workspace root. Then a person confirms the status matches the last passing stage, and no stage has output without a `check.md` that starts with `pass`.
