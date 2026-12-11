# PCAP Case Workspace - the case lifecycle

One line: a capture becomes a case, a case becomes a report, a report carries an evidence table.

Every case is a copy of `_templates/case/`, so every case has the same five stages:

| Stage | Job |
|---|---|
| `01_triage` | triage the capture |
| `02_flows` | inventory the flows |
| `03_investigate` | investigate the hypotheses |
| `04_write` | write report and evidence |
| `05_close` | close and archive |

Each stage's own `CONTEXT.md` holds its inputs, outputs and check. A stage's `output/` is the next stage's input.

## Status

A case states its status in one line of its own `CONTEXT.md` frontmatter:

`open -> triaged -> flows-mapped -> investigated -> written -> closed`

Run `python -I _tools/status.py` to derive that line from the stage `check.md` files, then `python -I _tools/index.py cases` to rebuild `cases/_index.md` from it.

## Factory vs product

- Factory (stable every case): [evidence schema](_shared/evidence-schema.md), [rubric](_shared/rubric.md), [_templates/case/](_templates/case/CONTEXT.md), [report template](_templates/report.md)
- Product (new every case): each case's `input/` and each stage's `output/`

Status is whatever exists: a stage is complete when its output is there and `output/check.md` starts with `pass`.
