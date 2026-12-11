# 01_triage - triage the capture

One job: establish what the capture contains before analyzing it.

## Inputs

- Working (this case): `../input/` (the capture file(s) for this case)
- Reference (every case): [rubric](../../../_shared/rubric.md)

Do NOT load: other cases, other stages' output, the whole `_shared/` folder.

## Process

1. If `../input/` holds no `.pcap` or `.pcapng`, stop and say which is missing.
2. Record the capture facts: file(s) and sizes, start and end (UTC), packet count, protocol mix, top talkers.
3. List 1–5 questions this capture should answer, most important first.
4. Do not attribute intent yet; `03_investigate` does that.

## Outputs

- `triage-notes.md` -> `output/`

## Check

A person reads `triage-notes.md` and confirms the time range, host list and questions fit the capture. Then write `output/check.md` with first line `pass` or `fail: <why>`, and run `python -I _tools/status.py` from the workspace root.
