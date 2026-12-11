# 05_close - close and archive

One job: confirm the case is deliverable and record what to improve.

## Inputs

- Working (this case): `../04_write/output/report.md`
- Working (this case): `../04_write/output/evidence.csv`
- Reference (this case): `../CONTEXT.md` (the record and its status)

Do NOT load: other cases, the whole `_shared/` folder.

## Process

1. Stop if the report or evidence table is missing, or `04_write/output/check.md` does not start with `pass`.
2. Confirm the report answers the triage questions and the evidence table backs every finding.
3. Write `close.md`: outcome in one paragraph, open questions, and any change to make to `_shared/` or `_templates/`.

## Outputs

- `close.md` -> `output/`

## Check

A person confirms the report can be handed over. Write `output/check.md` with first line `pass`, then run `python -I _tools/status.py` from the workspace root; a passing `05_close` sets the case to `closed`.
