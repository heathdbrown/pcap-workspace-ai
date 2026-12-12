pass

Confirmed 2026-12-11 by the analyst for handover.

Deliverability:
- `04_write/output/check.md` starts with `pass`; `report.md` and `evidence.csv` are present.
- The report answers all four triage questions from `01_triage`; the mapping is recorded in
  `close.md`.
- Every finding in the report has at least one evidence row, and every `finding_id` in
  `evidence.csv` exists in `findings.md` (9 of 9, 35 rows).
- No `{placeholder}` remains in the report.
- `_tools/links.py`: 0 broken links across the case.

Accepted at handover:
- The capture is a lab corpus, not an incident (F-001), and the report says so in its first
  paragraph.
- The headline exposure is cleartext FTP credential reuse (F-002, `high`), with Telnet (F-003,
  `high`) and SNMP (F-004, `medium`) as the other real findings.
- The rule-outs (F-005 to F-009) are stated as `info`/`low` and are not presented as compromise.
- Open questions, including account ownership, device criticality, live SNMP access, the DNS
  entropy test and capture provenance, are recorded in `close.md`.
- Template and schema improvements are recorded in `close.md`; none changes this case.

Handling:
- The capture still contains cleartext credentials and must be scrubbed before redistribution.
- The report's `Status:` line stays `draft` by template design; case status is derived by
  `_tools/status.py` from the stage checks.
