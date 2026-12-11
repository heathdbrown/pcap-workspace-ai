# 03_investigate - investigate the hypotheses

One job: turn flows and questions into findings with stated confidence.

## Inputs

- Working (this case): `../01_triage/output/triage-notes.md`
- Working (this case): `../02_flows/output/flows.csv`
- Reference (every case): [rubric](../../../_shared/rubric.md)

Do NOT load: other cases, `04_write` output, the whole `_shared/` folder.

## Process

1. Stop if `flows.csv` is missing or its `output/check.md` does not start with `pass`.
2. Answer the triage questions one by one. For each, write a finding or rule it out.
3. For every finding record: statement, supporting flow rows, confidence from the rubric, the strongest alternative explanation, and the test that would confirm or refute it.
4. A finding with no supporting row is allowed only if it says so explicitly and stays `low` confidence.

## Outputs

- `findings.md` -> `output/`, one section per `F-NNN`

## Check

A person reads `findings.md` and confirms every finding cites a flow row (or says it has none), every confidence uses the rubric, and the alternative explanation is real. Write `output/check.md`, then run `python -I _tools/status.py` from the workspace root.
