# Case 0001 — A 13.6-year lab bundle with cleartext credentials

**Case:** case-0001-triage
**Capture:** `OLSNS_Ultimate_Pcap_v3.pcapng` · 2009-05-04 07:34:16 – 2022-11-24 15:25:11 UTC
**Analyst:** Heath Brown
**Status:** draft

## Executive summary

The file is not one incident: it is 63 disjoint lab runs spanning 13.6 years, with 91 pcapng interface
blocks, three link types and address plans that never overlap. Nothing in it shows a compromise,
scan, brute force or command-and-control channel. The one finding that would matter in production is
that a working FTP credential was typed in cleartext and reused over IPv4 and then IPv6, with a file
transferred in both sessions; Telnet and SNMP credentials were likewise exposed in the clear. Treat
the credentials as compromised, stop cleartext management, and read the hostile-shaped DNS and echo
runs as the lab tests they are.

## Scope and data

- Captures: `OLSNS_Ultimate_Pcap_v3.pcapng`, 12,148,796 bytes on disk, 38,144 packets, 10,853,453 on-wire bytes. SHA-256 `4994e1713154b29af9106afab0f8600a58f1039e795974290aacc4faaf403e01`.
- Time range: 2009-05-04 07:34:16 – 2022-11-24 15:25:11 UTC, in 63 discrete capture days. 97 backwards timestamp steps and 91 interface blocks mean the dates are scenario boundaries, not a continuous clock.
- Hosts in scope: every host in `02_flows/output/flows.csv` (2,860 unidirectional 5-tuples). Representative address plans: `10.0.0.0/24`, `10.200.200.0/24`, `172.16.23.0/24`, `192.168.3.0/24`, `192.168.7.0/24`, `192.168.10.0/24`, `192.168.11.0/24`, `192.168.42.0/24`, `192.168.47.0/24`, `192.168.121.0/24`, `2003:51:6012::/48`, `2003:de:2016::/48`, `2a01:488:42::/48`, `2001:470::/32`; public peers include `5.35.226.136`, `84.146.135.221`, `217.0.5.215`, `9.9.9.9`, `2620:fe::fe` and `194.247.5.0/24`.
- Not captured / out of scope: decrypted TLS 1.2/1.3, SSH and ESP payloads; traffic on unmirrored switch ports; any host or day not present in the file; threat-intelligence reputation of the public peers.

## Timeline

| Time (UTC) | Event | Evidence |
|---|---|---|
| 2009-05-04 07:34:16 | First frame: a RARP request | EV-001 |
| 2012-12-11 19:26:02 | Earliest IP packet: LDP hello, 3.5 years after frame 1 | EV-002 |
| 2017-03-03 19:57:11 | Campus switching run: RIPv2 on VLAN 10, 13 VLANs, STP | EV-003 |
| 2017-11-05 19:36:19 | One-way RTP stream to `192.168.7.12:1303` begins | EV-031 |
| 2019-10-30 10:59:53 | DNS feature test: 60 test names under `weberdns.de` | EV-020, EV-021, EV-022 |
| 2019-11-15 15:00:09 | SIP-negotiated voice call, G.711/G.722 RTP | EV-029, EV-030 |
| 2020-01-22 13:58:33 | Telnet admin login to router `R4`, route and OSPF reads | EV-012 – EV-016 |
| 2020-08-19 10:07:21 | SNMP poll with community `public` | EV-019 |
| 2020-10-13 16:06:20 | FTP login `ftp1119456-nureintest`, file retrieved | EV-005 – EV-008 |
| 2020-10-13 16:19:11 | Same FTP login and file repeated over IPv6 | EV-009 – EV-011 |
| 2020-11-25 16:43:26 | Paired ICMP echo run to `5.35.226.136` | EV-025, EV-026 |
| 2021-05-19 07:47:13 | SNMP poll with community `password1234` | EV-017 |
| 2021-05-20 13:30:53 | FortiGate `fg2` and Raspberry Pi syslog to port 514 | EV-032, EV-033 |
| 2022-11-24 15:25:11 | Last packet: ICMP echo reply | EV-004 |

## Findings

### F-001 — The file is 63 disjoint scenario runs, not one incident

- **Severity:** `info`
- **Confidence:** `high`
- **Statement:** Every capture day is a self-contained lab run with its own address plan and protocol set; there is no continuous timeline, single victim or cross-day session.
- **Evidence:** EV-001, EV-002, EV-003, EV-004; the run table in `03_investigate/output/findings.md`.
- **Alternative explanation:** One long capture from a lab that reuses addresses, with idle gaps. Refuted by 97 backwards timestamp steps and 91 interface blocks over three link types; one interface cannot produce either.
- **What would confirm or refute it:** Read the pcapng section headers and per-interface `if_tsresol`/`if_name` values; differing interfaces per date block confirm the composite reading.

### F-002 — The same FTP account and password were sent in cleartext twice, over IPv4 and then IPv6

- **Severity:** `high`
- **Confidence:** `high`
- **Statement:** On 2020-10-13 `10.82.185.11` logged in to `5.35.226.136` as `ftp1119456-nureintest` with password `98fDMjEHP6kV0D62WhK1`, downloaded `Lorem ipsum dolor sit amet.txt` (56,337 bytes), then repeated the login and download over IPv6 to `2a01:488:42:1000:50ed:8588:8a:c570` about 13 minutes later. `AUTH TLS` succeeds only after the credentials and file crossed the wire in the clear.
- **Evidence:** EV-005, EV-006, EV-007, EV-008 (IPv4); EV-009, EV-010, EV-011 (IPv6).
- **Alternative explanation:** A deliberately published test account on a public FTP test server, which would lower severity but not confidence — the wire still carries a reusable credential. The `nureintest` suffix suggests a test account.
- **What would confirm or refute it:** Resolve the server's reverse DNS and read its banner/`FEAT`; check whether the account is documented as a public demo. If it is, drop severity to `low`; if personal, keep `high` and treat the password as compromised.

### F-003 — Cleartext Telnet gave a full admin login to a Cisco router and a routing-table read

- **Severity:** `high`
- **Confidence:** `high`
- **Statement:** On 2020-01-22 `172.16.23.2` opened Telnet to `192.168.47.1`, logged in as `telnetuser` with password `L35jFNz0Z4Ao8X6x4Uic`, and ran `show ip route` and `show ip ospf nei` against a router that identifies itself as `R4`.
- **Evidence:** EV-012 (login prompt), EV-013 (username and password in cleartext), EV-014 (`show ip route` output), EV-015 and EV-016 (`show ip ospf neighbor` echo and table).
- **Alternative explanation:** An authorised lab exercise on a lab router (`R4`, RFC1918 addressing, `Tunnel0`, OSPF cost 110). Likely, but it does not change the finding: credential and topology were exposed in the clear and the password is reusable if the router is reachable elsewhere.
- **What would confirm or refute it:** Check whether `192.168.47.1` is production gear and whether `telnetuser` exists on other devices. Lab-only and local would lower severity to `medium`; reuse elsewhere keeps it `high`.

### F-004 — SNMP community strings are exposed in cleartext, including a weak one

- **Severity:** `medium`
- **Confidence:** `high` for the strings, `medium` for impact
- **Statement:** Three SNMP communities appear in the clear: `password1234` (158 polls, `192.168.3.2 → 192.168.3.85:162`), `n5rAD1ig314IqfioYBWw` (72 polls over IPv6 in 2017 and 2018), and `public` (4 packets, `10.82.185.11 ↔ 192.168.11.10`).
- **Evidence:** EV-017, EV-018, EV-019.
- **Alternative explanation:** A monitoring lab where communities are intentionally simple and the network is isolated. The weak string is still worth fixing because such values get reused on real gear.
- **What would confirm or refute it:** Replay a `GetRequest` with `password1234` from an authorised host and check for a response; a `GetBulk`/`SetRequest` distinguishes read-only exposure from write access.

### F-005 — The 2019-10-30 DNS run looks like tunnelling but is a DNS feature test

- **Severity:** `medium`
- **Confidence:** `medium`
- **Statement:** One day carries 633 DNS packets from four hosts, dominated by 60 distinct names under `weberdns.de` — `many-rrs`, `32aaaa-long`, `64dual`, nested `sub1..sub8`, and a 253-character name made of alphabet-cycle labels — across 20+ record types, with rcodes 297 NOERROR, 5 SERVFAIL and 2 NXDOMAIN. This is exfiltration-shaped but structured as a test matrix.
- **Evidence:** EV-020, EV-021, EV-022.
- **Alternative explanation:** Actual DNS tunnelling. The label set is a systematic matrix of RR types and label lengths, and the 253-character name repeats `abcdefghijklmnopqrstuvwxyz` rather than carrying encoded data; a tunnel would show consistent high entropy and a stable client.
- **What would confirm or refute it:** Compute Shannon entropy per label and inspect TXT answer sizes. Word-like labels with empty/NOERROR answers mean a test; uniform entropy with large TXT responses means escalate to a tunnel finding.

### F-006 — No scanning, brute force or beaconing survives inspection

- **Severity:** `info`
- **Confidence:** `medium`
- **Statement:** Across 7,805 TCP packets there are 68 SYN-only sources; the widest reaches six destination hosts, the most ports on one host is nine, and no source contacts 20+ ports on one host. There are 68 RSTs (0.9%), no repeated failed logins beyond two FTP/IPv6 attempts and one Telnet login, and no fixed-interval small-packet pair indicating beaconing.
- **Evidence:** EV-023 (one SYN, one FTP session), EV-024 (an established BGP session, not a probe).
- **Alternative explanation:** A scan too small for the 20-port threshold, or one on an unmirrored port. The capture is a bundle of lab runs, so hostile traffic outside the lab is out of scope by construction.
- **What would confirm or refute it:** Lower the threshold to 8 ports per host and 5 SYN retries per destination and re-run the fan-out; if still empty, the rule-out stands for this capture.

### F-007 — The sustained ICMP/ICMPv6 traffic is paired echo testing, not a flood

- **Severity:** `low`
- **Confidence:** `medium`
- **Statement:** Two address pairs exchange large, symmetric echo runs: `192.168.42.11`/`.12` with `5.35.226.136` (299/299 on 2020-11-25; 608/603 on 2020-12-02) and `2001:470:7feb:0:…:ba42` with `2a01:488:…:c570` (941/909 ICMPv6, merged across both days). Request and reply counts match within 1%, which is reachability testing, not a flood.
- **Evidence:** EV-025, EV-026 (IPv4 pair); EV-027, EV-028 (ICMPv6 pair).
- **Alternative explanation:** A ping flood aimed at the FTP host. The 1:1 request/reply ratio and constant small payload argue against it; a flood would be one-directional and rate-ramping.
- **What would confirm or refute it:** Plot inter-packet interval and payload size per row after splitting the merged rows by day; even spacing confirms a test, a burst ramp confirms a flood.

### F-008 — The large "unknown" UDP flows are voice and video media, not command-and-control

- **Severity:** `info`
- **Confidence:** `high` for the voice call, `medium` for the 1303 stream
- **Statement:** Two media patterns account for most leftover unknown packets: a SIP-negotiated call between `84.146.135.221` and `217.0.5.215` on 2019-11-15 and 2019-11-18 (6,486 packets in 10 flows, 6,462 labelled RTP, payload types 8 and 9, distinct SSRC per direction), and a one-way RTP stream `192.168.7.26 → 192.168.7.12:1303` on 2017-11-05 (3,368 packets in 27 seconds, payload type 96, SSRC 0).
- **Evidence:** EV-029, EV-030 (voice); EV-031 (video/audio test stream).
- **Alternative explanation:** Someone else's VoIP call captured in passing. The call is the entire traffic of those two days, which fits a lab call setup rather than third-party traffic.
- **What would confirm or refute it:** Extract the SIP `INVITE`/SDP media lines and match them to 7078/5690; decode the 1303 payload for a codec signature (H.264 NAL, Opus TOC). A static synthetic payload would confirm a generated test stream.

### F-009 — Port 514 is syslog, not rsh — and the "unknown" 158-packet row is fragmented SNMP

- **Severity:** `info`
- **Confidence:** `high`
- **Statement:** The `RSH` label on port 514 is a dissector heuristic: the payloads are RFC 5424 syslog lines from FortiGate `fg2` and from host `pi05-random`. The 158-packet portless `udp - -` row from `192.168.3.2 → 192.168.3.85` is the initial fragment set of the SNMP run; the UDP header is not surfaced on the offset-0 fragments, and the 504-byte continuations at offset 185 are dissected as SNMP.
- **Evidence:** EV-032 (FortiGate syslog), EV-033 (Pi syslog), EV-034 and EV-035 (the two fragment halves of one datagram).
- **Alternative explanation:** A real rsh session carrying syslog-looking text. Refuted by the port role and the `<189>`/`<30>` priority framing, and by the absence of `rsh.data`/`rsh.error` fields.
- **What would confirm or refute it:** Filter for rsh PDU fields (none present); confirm that `ip.id` pairs the 1,514-byte initial fragment (offset 0, MF=1) with its 504-byte continuation (offset 185, MF=0) for each exchange.

## Recommendations

1. **Rotate the FTP credential now, and remove it from any script or profile (high priority).** If `ftp1119456-nureintest` is a published test account, label it as such and block its reuse; if it is personal, treat `98fDMjEHP6kV0D62WhK1` as compromised on both address families.
2. **Disable Telnet on `R4` and any like device; move management to SSH and rotate `telnetuser` (high priority).** Review what the exposed `show ip route` / `show ip ospf nei` output revealed about live topology.
3. **Replace SNMPv1/v2c with SNMPv3 `authPriv`; rotate `password1234` and `public` (medium priority).** Prefer read-only views and per-device credentials.
4. **Keep the DNS long-label/exotic-RR rule, but complete the entropy and TXT-size test before closing the 2019-10-30 day (medium priority).** Re-use the rule if the same resolver appears in another case.
5. **Carry the scan/beacon baseline forward, with lower thresholds (low priority).** Re-run at 8 ports per host and 5 SYN retries per destination so a slow scan is not missed next time.
6. **Scrub credentials before sharing this capture (low priority, hygiene).** The file contains reusable plaintext credentials and a live-looking account name.

## Limitations

- No payload decryption: TLS 1.2/1.3, SSH and ESP contents are inferred from metadata only.
- No threat-intelligence enrichment; every public peer is unenriched here.
- RTP media is identified by header, not decoded; codec claims are payload-type based.
- The SYN fan-out test is threshold-based; a very slow scan under 8 ports per host would not appear.
- The dates come from a composite container; per-day timing is reliable, cross-day ordering is not a single clock.
- Findings describe this capture. A clean capture does not prove a host is clean.

## Appendix

- Evidence table: [evidence.csv](evidence.csv)
- Flow inventory: [flows.csv](../../02_flows/output/flows.csv)
- Findings detail: [findings.md](../../03_investigate/output/findings.md)
- Triage facts: [triage-notes.md](../../01_triage/output/triage-notes.md)
- Method and reconciliation: [method.md](../../02_flows/output/method.md)
