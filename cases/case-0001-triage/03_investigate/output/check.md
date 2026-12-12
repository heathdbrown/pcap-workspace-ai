pass

Confirmed 2026-12-11 by the analyst after reading `findings.md`.

Scope of the check:
- Nine findings (`F-001`–`F-009`); every one has a statement, severity and confidence from
  `_shared/rubric.md`, supporting flow rows, the strongest alternative explanation, and a test.
- 27 TCP/UDP 5-tuples and 4 ICMP/ICMPv6 pairs cited in the tables were matched against `flows.csv`
  by script: 0 unmatched.
- No finding relies on a row that does not exist. No finding needed the "no supporting row" escape.

What the analyst accepted:
- The corpus is 63 disjoint lab runs, not one incident (F-001), and the top-14 run table is a fair
  partition.
- The exposure is cleartext credentials (FTP F-002, Telnet F-003, SNMP F-004), not a compromise.
- The DNS run on 2019-10-30 is a feature test with an exfiltration-shaped signature (F-005), held at
  `medium` confidence rather than escalated.
- The scan/beacon rule-out stands for this capture (F-006), with the stated `medium` confidence.
- Echo runs (F-007) and SIP/RTP media (F-008) are tests/media, with the merged-day caveat recorded.
- Port 514 is syslog and the 158-packet portless row is the initial SNMP fragment set (F-009).

Corrections carried forward to `04_write` (recorded in `findings.md`):
- "AirPlay media session" note on the 7078/5690 rows -> SIP/RTP voice.
- `RSH` protocol label on 514 -> syslog.
- 158-packet `udp - -` row -> initial fragments of the SNMP run.
- "1,809 ICMP echoes" is two runs (299+299 on 2020-11-25, 608+603 on 2020-12-02); the 941/909
  ICMPv6 rows are merged across two days.
- Passive FTP data channels are only partly labelled, so the FTP packet count is a floor.

Basis on record:
- Tests were run against `input/OLSNS_Ultimate_Pcap_v3.pcapng` with tshark 4.6.10 and the field dump
  documented in `02_flows/output/method.md`.
- No threat-intelligence enrichment was available; every public peer is unenriched.
