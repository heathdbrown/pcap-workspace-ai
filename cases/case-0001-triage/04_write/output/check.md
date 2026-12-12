pass

Confirmed 2026-12-11 by the analyst after reading `report.md` and `evidence.csv`.

Stage check (from `_templates/case/04_write/CONTEXT.md`):
- Every finding in the report has at least one evidence row: 9 of 9 (`F-001`–`F-009`).
- Every `finding_id` in `evidence.csv` exists in `findings.md`: 9 of 9, no extras.
- No `{placeholder}` remains in `report.md`: 0 matches.
- `evidence.csv` has the exact 12-column header from `_shared/evidence-schema.md` and 35 rows.
- `evidence_id` values are unique (`EV-001`–`EV-035`); every row cites one finding.
- Blank cells are only `src_port`/`dst_port` on portless protocols (ARP/RARP, LDP, RIPv2,
  ICMP/ICMPv6, IPv4 fragment), which the schema permits.
- Every frame reference was reopened with tshark 4.6.10 before being written; timestamps in the
  CSV are derived from `frame.time_epoch`, not typed by hand.

What the analyst accepted:
- The headline remains the cleartext FTP credential reuse (F-002, `high`), with Telnet (F-003) and
  SNMP (F-004) as the other real exposures.
- The report's run inventory, timeline and recommendations match `findings.md`.
- The severity/confidence pairs are unchanged from the confirmed `03_investigate` check.

Post-check correction recorded:
- The DNS maximum-length probe is a 253-character query name built from four alphabet-cycle labels
  (62, 62, 62, 52), not a single 253-character label. Wording was corrected in `findings.md` and in
  `EV-022`; severity and confidence were not changed.

Basis on record:
- Capture `input/OLSNS_Ultimate_Pcap_v3.pcapng`, tshark 4.6.10, flow inventory from
  `02_flows/output/flows.csv` (2,860 rows).
- `_tools/links.py`: 0 broken links across the case.
