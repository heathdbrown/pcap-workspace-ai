# 02_flows - inventory the flows

One job: turn the capture into a flat, complete flow inventory.

## Inputs

- Working (this case): `../input/` (the capture)
- Working (this case): `../01_triage/output/triage-notes.md`
- Reference (every case): [rubric](../../../_shared/rubric.md)

Do NOT load: earlier cases, `03_investigate`'s output, the whole `_shared/` folder.

## Process

1. Stop if `triage-notes.md` is missing or its `output/check.md` does not start with `pass`.
2. Extract one row per flow: the 5-tuple plus packet and byte counts, first and last seen. Name the command you ran (e.g. `tshark -r ../input/<file> -T fields ...`).
3. Classify each flow `expected`, `suspicious` or `unknown`, with one short reason in `note`.
4. Keep every flow; do not pre-filter. Odd rows are evidence.

## Outputs

- `flows.csv` -> `output/` with columns: `src_ip,dst_ip,proto,src_port,dst_port,packets,bytes,first_seen,last_seen,class,note`

## Check

A person or script confirms the header matches the columns above, no required cell is empty, and total packets roughly match the capture count. Write `output/check.md` (`pass` or `fail: <why>`), then run `python -I _tools/status.py` from the workspace root.
