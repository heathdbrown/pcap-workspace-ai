# Close — case-0001-triage

Closing 2026-12-11. Deliverables: `04_write/output/report.md` and
`04_write/output/evidence.csv`, backed by `03_investigate/output/findings.md` and
`02_flows/output/flows.csv`.

## Outcome

The capture is a 13.6-year composite of 63 lab runs, not one incident, and no compromise
indicator survived inspection: the scan, beacon, spoofing and exfiltration-shaped patterns all
resolve to lab tests or media. The finding worth handing to an owner is cleartext credential
exposure: an FTP account and password sent in the clear twice (IPv4, then IPv6) with a file
retrieved both times, a Telnet admin login to Cisco `R4` followed by route and OSPF reads, and
three SNMP communities including `password1234` and `public`. Severity is `high` for the FTP and
Telnet findings and `medium` for SNMP; the report's rule-outs carry `info` or `low` and are not
headlines. The case is deliverable as a triage record whose value is mostly what it rules out,
with a short, concrete remediation list.

## Deliverability check

- `04_write/output/check.md` starts with `pass`; report and evidence table both present.
- Report has 9 findings and no placeholders; evidence has 35 rows, `EV-001`–`EV-035`, and every
  `finding_id` exists in `findings.md`.
- `_tools/links.py`: 0 broken links across the case.
- `_tools/status.py` sets the case to `closed` when this stage's check is written.

### Triage questions mapped to the report

| Question (from `01_triage`) | Where the report answers it |
|---|---|
| 1. Which scenarios are bundled, and where does each begin and end? | F-001 and the run table in `findings.md`; Timeline day boundaries |
| 2. Which scenarios show hostile or compromised activity? | Executive summary; F-005 (DNS), F-006 (scan/beacon rule-out), F-007 (echo), F-008 (media) |
| 3. What cleartext credentials and identities are exposed? | F-002 (FTP v4+v6), F-003 (Telnet), F-004 (SNMP) |
| 4. Are the heavy pairs remote-access or tunnel tests, or third-party traffic? | F-007 (ICMP/ICMPv6 pairs), F-008 (SIP/RTP and 1303 stream); IPsec noted separately |

## Open questions

1. **Is `ftp1119456-nureintest` a public test account?** Reverse DNS, the server banner/`FEAT`
   output, or provider documentation would settle it. If it is published, F-002 drops to `low`;
   if it is personal, the password is compromised and F-002 stays `high`.
2. **Is `192.168.47.1` (`R4`) production or lab-only?** Determines whether F-003 stays `high` or
   drops to `medium`. The same question applies to `telnetuser` reuse on other devices.
3. **Are `password1234` and `public` live communities?** Only an authorised `GetRequest`
   (and a `SetRequest` refusal test) can distinguish read-only exposure from write access.
4. **DNS entropy and TXT-size test not run.** The 2019-10-30 run is a test by naming scheme, but
   the quantitative test named in F-005 would close it completely.
5. **Provenance and licence of the bundle.** The `webernetz.net` / `weberdns.de` / `webertest.net`
   naming points to a German networking course. Confirm the source and permission before the
   capture or report is shared outside the workspace.
6. **Credential content is still in the capture.** Do not redistribute `input/` without scrubbing
   the FTP, Telnet and SNMP strings.

## Changes to make to `_shared/` or `_templates/`

1. **`_templates/report.md`** — add a "Triage questions answered" section. `05_close` asks the
   analyst to confirm the report answers the triage questions, but the template has no slot for
   that mapping, so it had to live in `close.md` instead of the deliverable.
2. **`_templates/case/03_investigate/CONTEXT.md`** — require a "corrections to earlier stages"
   block. This case corrected four upstream claims (the 1,809-echo figure, merged ICMPv6 rows,
   the AirPlay label on RTP ports, and `RSH` on 514); there is no standard place to record that,
   so the corrections are only in `findings.md` prose.
3. **`_shared/evidence-schema.md`** — the `proto` examples are `TCP`, `UDP`, `ICMP`, but this case
   also needed `SNMP`, `RTP`, `RARP`, `LDP`, `RIPv2` and `IPv4` (fragment). Say that `proto` is the
   highest useful layer and may be a protocol name, and state that `packet_ref` may be a frame
   number or a stream index.

No change needed to the rubric: all findings fit the existing five severity and three confidence
levels without stretching them.

## Handover note

The report's `**Status:**` line stays `draft` by template design; the case status is derived by
`_tools/status.py` from the stage checks, not from that line. The capture is a lab corpus, so the
report should be read as "this is what the file contains", not as an assessment of a live network.
