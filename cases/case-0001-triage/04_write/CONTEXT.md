# 04_write - write report and evidence

One job: turn findings into a report and a machine-readable evidence table.

## Inputs

- Working (this case): `../03_investigate/output/findings.md`
- Working (this case): `../02_flows/output/flows.csv`
- Reference (every case): [report template](../../../_templates/report.md)
- Reference (every case): [evidence schema](../../../_shared/evidence-schema.md)
- Reference (every case): [rubric](../../../_shared/rubric.md)

Do NOT load: other cases, other stages' references, the whole `_shared/` folder.

## Process

1. Stop if `findings.md` is missing or its `output/check.md` does not start with `pass`.
2. Copy `_templates/report.md` to `output/report.md` and fill every `{...}`; no placeholder survives.
3. Build `output/evidence.csv` to the schema: one row per fact, and every `finding_id` must exist in `findings.md`.
4. Keep finding IDs and evidence IDs consistent between the two files.

## Outputs

- `report.md` -> `output/`
- `evidence.csv` -> `output/`

## Check

A script or person confirms: every finding in the report has at least one evidence row, every `finding_id` in `evidence.csv` exists, and no `{placeholder}` remains. Write `output/check.md`, then run `python -I _tools/status.py` from the workspace root.
