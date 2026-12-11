# PCAP Case Workspace

A shelf of network-investigation cases. Each case takes one packet capture from triage to a written report with an evidence table.

## Where things live

| Folder | What it holds |
|---|---|
| `cases/` | live cases, one folder each; `_index.md` is generated |
| `_templates/` | the case stamp (`case/`) and the report skeleton (`report.md`) |
| `_shared/` | factory: evidence schema and severity/confidence rubric |
| `_tools/` | `status.py` derives case status, `index.py` rebuilds `cases/_index.md`, `links.py` checks links and inputs |

## Route by what just happened

| If | Go to | Then stop at |
|---|---|---|
| starting a new case | copy `_templates/case/` to `cases/case-NNNN-short-slug/`, rename the folder, fill its `CONTEXT.md` | its `01_triage` check |
| working a case | that case's `CONTEXT.md` | the current stage's `check.md` |
| asked for status | run `python -I _tools/status.py`, then read `cases/_index.md` | report what exists |
| changing the method | `_shared/` (schema, rubric) or `_templates/` (stamp, report) | new cases only; do not edit live ones |
| checking the tree | run `python -I _tools/links.py` | zero broken links |

## Running commands

Run every `python` command from the workspace root. On this machine the bare `python` is a Microsoft Store stub, so use `uv run --no-project python` with the same arguments.

## The one rule

Nothing moves to the next stage until the last stage's `output/check.md` starts with `pass`.
