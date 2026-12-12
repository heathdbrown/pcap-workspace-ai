pass

Confirmed 2026-12-11 by the analyst: time range (2009-05-04 → 2022-11-24, 63 distinct days),
host list and the four questions in `triage-notes.md` fit the capture, and the bundle reading
(91 interface blocks, 3 link types, 97 backwards timestamp steps, 55% of packets on five days)
was accepted.

Revised 2026-12-11 after tshark 4.6.10 was installed: the first pass used scapy 2.8.0, which left
9,298 mPacket frames undissected and undercounted IP by 724 packets. `triage-notes.md` now carries
the tshark figures (IP 33,989; IPv4 23,401; IPv6 10,588; non-IP 3,988; ARP 167; 451 hosts) and
corrected talker pairings (FTP to 10.82.185.11 and an IPv6 peer, not 192.168.42.12). Scope and
questions are unchanged; the analyst re-confirmed the corrected figures on 2026-12-11 together with
the `02_flows` check.

Basis on record:
- `triage-stats.json` / `triage-probe.json` are the scapy first pass, kept for traceability.
- `02_flows/output/flows-facts.json` reproduces the tshark totals and reconciles to 38,144 packets.
- Known gap accepted: no threat-intel enrichment available offline.
