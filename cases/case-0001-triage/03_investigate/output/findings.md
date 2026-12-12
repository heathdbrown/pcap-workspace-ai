# Findings — OLSNS_Ultimate_Pcap_v3.pcapng

Stage: `03_investigate` · Written 2026-12-11 · Inputs: `01_triage/output/triage-notes.md`,
`02_flows/output/flows.csv`, `_shared/rubric.md`.

Every finding below cites rows that exist in `flows.csv` by 5-tuple. "Packets" and "bytes" are the
row values, not re-counts. Confidence uses the rubric: `high` = flows directly show it and no
competing explanation survives; `medium` = consistent, another explanation possible; `low` = lead
only. Severity uses the rubric: `critical`, `high`, `medium`, `low`, `info`.

Headline up front: **the capture contains no compromise.** It is a 13.6-year teaching corpus. The
real exposure is **cleartext credentials** (FTP, Telnet, SNMP) that were sent over the wire in lab
runs, plus one DNS run whose query shape looks like exfiltration but is a DNS feature test. The
"unknown" rows left by `02_flows` are media, echo tests and syslog, not command-and-control.

---

## F-001 — The file is 63 disjoint scenario runs, not one incident

**Statement.** Every capture day is a self-contained lab run with its own address plan and protocol
set. There is no continuous timeline, no single victim, and no cross-day session except 29 reused
5-tuples that the flow builder merged. Treating the file as one incident produces false correlations.

**Severity:** `info` · **Confidence:** `high` — timestamps, interface blocks and address plans agree,
and no flow contradicts the partition.

**Evidence (top runs by packet count; each date is one run):**

| Day (UTC) | Packets | Dominant protocols | Run |
|---|---|---|---|
| 2017-11-05 | 4,616 | UDP 3,570 (RTP/1303), mDNS 339, SSDP 68, HTTP 32 | Apple/home LAN + video stream |
| 2019-11-18 | 4,412 | RTP 4,395, SIP 10 | VoIP call, day 2 |
| 2020-12-02 | 4,124 | ICMPv6 1,420, ICMP 1,211, VRRP 818, HSRPv2 446 | first-hop redundancy + echo tests |
| 2020-11-25 | 3,969 | GLBP 777, ICMPv6 761, NTP 599, ICMP 598, IS-IS 559, STP 239 | GLBP/IS-IS lab |
| 2017-03-03 | 3,893 | STP 2,373, HSRPv2 322, SSH 229, RIPng 124, 13 VLANs | campus switching lab |
| 2019-11-15 | 2,074 | RTP 2,067, SIP 5 | VoIP call, day 1 |
| 2017-06-27 | 1,560 | ESP 1,000, ICMP 286, ISAKMP 274 | IPsec VPN |
| 2012-12-11 | 1,508 | L2TPv3 706, LDP 306, OSPF 166, loop 124 | MPLS / L2VPN |
| 2020-08-19 | 1,295 | TCP 1,202 (IPP 38, LPD 19), mDNS 18 | printing |
| 2019-10-30 | 925 | DNS 633, TCP 292 | DNS feature test |
| 2020-10-13 | 632 | FTP 136, ftp-data 89, TLS 104 | FTP credential test |
| 2020-10-22 | 600 | BFD echo 472, OSPF 35, ARP 15 | BFD/OSPF |
| 2022-11-18 | 596 | chargen 233, TCP 214, DNS 74, daytime 32, echo 18, time 14 | legacy inetd services |
| 2020-01-22 | 590 | cflow 196, Telnet 127, SSH 88, GRE 44 | Telnet + NetFlow |
| other 49 days | 7,350 | 1–472 packets each, usually one protocol | single-protocol probes |

The five busiest days hold 21,014 packets (55%). Supporting rows for two of the runs:
`192.168.7.26 → 192.168.7.12 udp 61863→1303` (3,368 pkts, 2017-11-05) and
`172.16.23.2 → 192.168.47.1 tcp 18716→23` (88 pkts, 2020-01-22) — the two runs never share an
address, a VLAN or a timestamp, so no causal link exists between them.

**Strongest alternative explanation.** One long-running capture from a lab that reuses addresses,
with idle gaps. Refuted by 97 backwards timestamp steps and 91 pcapng interface blocks across three
link types (see `01_triage/triage-notes.md`); a single interface cannot produce either.

**Test that would confirm/refute.** Read the pcapng section headers and per-interface `if_tsresol`
and `if_name` values. If interfaces differ per date block, the composite reading is confirmed. This
is the one finding that needs no packet-level test; the container metadata is decisive.

---

## F-002 — The same FTP account and password were sent in cleartext twice, over IPv4 and then IPv6

**Statement.** On 2020-10-13 a client logged in to an FTP server with
`USER ftp1119456-nureintest` / `PASS 98fDMjEHP6kV0D62WhK1`, downloaded
`/Correct Files/Lorem ipsum dolor sit amet.txt` (56,337 bytes), then repeated the same login and
download over IPv6 about 13 minutes later. The password is identical in both families. A later
`AUTH TLS` succeeds on IPv4, but only after the credentials and the file had already crossed the
wire in the clear.

**Severity:** `high` — a working credential plus a full file transfer is visible; anyone on the path
can replay both. **Confidence:** `high` — the server's own `331`/`230` responses confirm the login.

**Evidence (IPv4, 5.35.226.136 = server):**

| Row (5-tuple) | Packets | First seen | What it shows |
|---|---|---|---|
| `10.82.185.11 → 5.35.226.136 tcp 51104→21` | 31 | 2020-10-13 16:06:56 | control channel, `USER`/`PASS` in payload |
| `5.35.226.136 → 10.82.185.11 tcp 21→51104` | 39 | 2020-10-13 16:06:56 | `220`, `331`, `230 User … logged in` |
| `5.35.226.136 → 10.82.185.11 tcp 50274→51079` | 41 | 2020-10-13 16:06:28 | passive data channel, 58,678 B on wire |
| `10.82.185.11 → 5.35.226.136 tcp 51072→21` | 23 | 2020-10-13 16:06:19 | first login, `MLSD` of `/` |
| `10.82.185.11 → 5.35.226.136 tcp 51109→21` | 23 | 2020-10-13 16:07:03 | third login, `AUTH TLS` |

**Evidence (IPv6, 2a01:488:42:1000:50ed:8588:8a:c570 = server):**

| Row (5-tuple) | Packets | First seen | What it shows |
|---|---|---|---|
| `2001:470:765b:0:1965:111f:4398:d558 → 2a01:488:… tcp 57613→21` | 59 | 2020-10-13 16:19:11 | same `USER`/`PASS`, `RETR` |
| `2a01:488:… → 2001:470:765b:0:… tcp 21→57613` | 35 | 2020-10-13 16:19:11 | `331`, `230`, `213 56337`, `150`, `226` |
| `2a01:488:… → 2001:470:765b:0:… tcp 51648→57616` | 42 | 2020-10-13 16:19:21 | data channel, 59,457 B on wire |
| `2001:470:765b:0:… → 2a01:488:… tcp 57612→21` | 18 | 2020-10-13 16:19:10 | failed `anonymous` / `530 Login incorrect` |

Detail from the FTP dissector: the IPv4 banner is `220 ::ffff:5.35.226.136 FTP server ready`; the
IPv6 banner repeats the IPv6 address. The first IPv6 attempt used `anonymous` / `User@` and was
refused (`530`), then the same named account succeeded — so the client deliberately retried with a
known credential. `AUTH TLS` appears only at 16:06:56 and 16:07:04 on IPv4, after the 16:06:28
`RETR`; no TLS upgrade is attempted on the IPv6 session.

**Note on the flow file.** The passive data channels are not ports 20/21, so one of them
(`5.35.226.136 → 10.82.185.11 tcp 53702→51111`, 46 pkts) is classified `unknown` in `flows.csv`.
The control rows carry the `suspicious` class; the data rows are `suspicious` only when tshark
labelled them `ftp-data`. Class counts therefore understate the FTP footprint.

**Strongest alternative explanation.** A deliberately published test account on a public FTP test
server, where the password is meant to be seen. This is plausible and would lower severity, not
confidence — the wire still carries a reusable credential. The account name ends in `nureintest`
("Nuremberg test"), which supports the test-account reading.

**Test that would confirm/refute.** Resolve the server's reverse DNS and read its FTP banner/`FEAT`
output; check whether `ftp1119456-nureintest` is documented as a public test login. If the account
is a published demo, reclassify severity to `low`; if it is a personal account, keep `high` and
treat the password as compromised.

---

## F-003 — Cleartext Telnet gave a full admin login to a Cisco router and a routing-table read

**Statement.** On 2020-01-22, `172.16.23.2` opened Telnet to `192.168.47.1`, logged in as
`telnetuser` with password `L35jFNz0Z4Ao8X6x4Uic`, ran `show ip route` and `show ip ospf nei`, and
exited. The router identifies itself as `R4` and returns its full route table, including a Tunnel0
interface and OSPF routes via `192.168.47.2`.

**Severity:** `high` — interactive admin access and network topology disclosure in cleartext.
**Confidence:** `high` — the reconstructed session contains the credential and the command output.

**Evidence:**

| Row (5-tuple) | Packets | First seen | What it shows |
|---|---|---|---|
| `172.16.23.2 → 192.168.47.1 tcp 18716→23` | 88 | 2020-01-22 13:58:33 | `telnetuser`, password, `show ip route`, `show ip ospf nei` |
| `192.168.47.1 → 172.16.23.2 tcp 23→18716` | 74 | 2020-01-22 13:58:33 | `User Access Verification`, `R4#`, route table |

The server side prints `Username: telnetuser`, then `R4#show ip route`, then
`C 10.10.10.0/30 is directly connected, Tunnel0`, `O 10.254.253.0/25 [110/6586] via 192.168.47.2`,
`O 172.16.23.0 [110/110] via 192.168.47.2`. The same day also carries NetFlow (196 pkts), SSH (88)
and GRE (44), so this is a router telemetry run, not an attack.

**Strongest alternative explanation.** An authorised lab exercise on a lab router (`R4`, RFC1918
addressing, `Tunnel0`, OSPF costs in the 110/6586 range). Very likely. It does not change the
finding: the credential and the topology were exposed in the clear, and the password is reusable if
the router is reachable outside the lab.

**Test that would confirm/refute.** Check whether `192.168.47.1` is a production device and whether
`telnetuser` exists elsewhere. If the router is lab-only and the account is local, severity drops to
`medium`; if the same credential appears on other captures or hosts, keep `high`.

---

## F-004 — SNMP community strings are exposed in cleartext, including a weak one

**Statement.** Three SNMP communities appear in the clear: `password1234` (158 polls,
`192.168.3.2 → 192.168.3.85:162`, 2021-05-19), `n5rAD1ig314IqfioYBWw` (72 polls over IPv6,
2017-03-03 and 2018-04-26), and `public` (4 packets, `10.82.185.11 ↔ 192.168.11.10`, 2020-08-19).
`password1234` is a guessable string; the second looks randomly generated.

**Severity:** `medium` — SNMPv1/v2c communities are passwords sent in cleartext; a guessable one is a
misconfiguration worth fixing. **Confidence:** `high` for the strings, `medium` for impact (no
evidence any community was used to write, and no evidence of a device compromise).

**Evidence:**

| Row (5-tuple) | Packets | First seen | Community |
|---|---|---|---|
| `192.168.3.2 → 192.168.3.85 udp 37745→162` (and 157 sibling rows) | 1 each | 2021-05-19 | `password1234` |
| `192.168.3.2 → 192.168.3.85 udp - -` (initial fragments) | 158 | 2021-05-19 | same run, ports not surfaced on the first fragment |
| `2003:de:2016:1ff::11 → 2003:de:2016:125:fc36:8317:4e86:cb72 udp 161→65360` | 31 | 2018-04-26 | `n5rAD1ig314IqfioYBWw` |
| `2003:51:6012:121::2 → 2003:51:6012:120::13 udp 161→58684` | 5 | 2017-03-03 | `n5rAD1ig314IqfioYBWw` |
| `10.82.185.11 → 192.168.11.10 udp 49671→161` | 1 | 2020-08-19 | `public` request (plus `49670→161` and two replies) |

**Strongest alternative explanation.** A monitoring lab where communities are intentionally simple
and the network is isolated. The weak string is still a finding: it is the kind of value that gets
reused on real gear.

**Test that would confirm/refute.** Replay an SNMP `GetRequest` with `password1234` against
`192.168.3.85` from an authorised host and check whether it answers. A response confirms the
community is live; a `GetBulk`/`SetRequest` test distinguishes read-only exposure from write access.

---

## F-005 — The 2019-10-30 DNS run looks like tunnelling but is a DNS feature test

**Statement.** One day carries 633 DNS packets from four hosts, dominated by names under
`weberdns.de`: `many-rrs.weberdns.de` (53 queries), `32aaaa-long`, `32dual-long`, `64a`, `64aaaa`,
`64dual`, `16aaaa`, nested `sub5.sub4.sub3.sub2.sub1`, and one 253-character name built from
four alphabet-cycle labels (62, 62, 62 and 52 characters). Query types span
20+ record types (A, AAAA, MX, TXT, CAA, NSEC, RRSIG, DNSKEY, TLSA, LOC, RP, HINFO, SRV, SSHFP,
DS, NSEC3, …). Rcodes: 297 NOERROR, 5 SERVFAIL, 2 NXDOMAIN. This is the shape of DNS exfiltration —
long, high-entropy labels, many TXT/unknown-type lookups — but the names are structured test cases,
not encoded data.

**Severity:** `medium` — if this were production, the pattern would justify a tunnel investigation.
**Confidence:** `medium` — the observations are direct; the "test" reading is an inference from the
naming scheme and the record-type spread.

**Evidence:**

| Row (5-tuple) | Packets | First seen | What it shows |
|---|---|---|---|
| `2001:470:765b::b15:22 → 2620:fe::fe tcp 41446→53` | 7 | 2019-10-30 | Quad9 resolver, TCP DNS |
| `2001:470:765b::b15:22 → 2620:fe::fe tcp 45706→53` | 6 | 2019-10-30 | second query, same resolver |
| `… (five more tcp 53 rows, 6 pkts each)` | 30 | 2019-10-30 | repeated short TCP DNS sessions |
| day aggregate | 925 | 2019-10-30 | DNS 633, TCP 292, 4 hosts, 1 VLAN |

**Strongest alternative explanation.** Actual DNS tunnelling or data exfiltration. The label set
(`32aaaa-long`, `64dual`, `many-rrs`, nested `sub1..sub8`) is a systematic matrix of RR types and
label lengths, which is what a DNS test suite looks like; a tunnel would carry base32/hex payloads
with consistent entropy and a stable client. The 253-character name is a maximum-length probe, not
a payload — its labels are literal repeats of `abcdefghijklmnopqrstuvwxyz` plus digits, which is
generated test data rather than encoded content.

**Test that would confirm/refute.** Compute the Shannon entropy per label and check whether TXT
answers return payload-sized data. If labels are word-like test names and answers are empty/NOERROR,
it is a test. If entropy is uniform and responses carry hundreds of bytes per TXT, escalate to a
tunnel finding.

---

## F-006 — No scanning, brute force or beaconing survives inspection

**Statement.** The corpus has no port scan, no password spray, and no periodic callback. Across
7,805 TCP packets there are 68 SYN-only sources; the widest reaches six destination hosts, the
most ports reached on a single host is nine, and no source contacts 20+ ports on one host. There are 68 RSTs (0.9%), no repeated failed
logins beyond the two FTP/IPv6 attempts and one Telnet login, and no fixed-interval small-packet
pair that would indicate beaconing.

**Severity:** `info` — this is a rule-out that keeps the report honest. **Confidence:** `medium` —
absence of evidence in this capture, not proof of absence on the network.

**Evidence:** the TCP fan-out figures come from a per-packet SYN scan of all 7,805 TCP packets (the
2020-11-25/2020-12-02 runs were checked separately). Representative normal rows:
`10.82.185.11 → 5.35.226.136 tcp 51104→21` (login, not spray) and
`2001:470:765b::b15:22 → 2620:fe::fe tcp 41446→53` (repeat DNS, 7 pkts).

**Strongest alternative explanation.** A scan too small to trip the 20-port threshold, or one
performed on a day whose switch port was not mirrored. The capture is a bundle of lab runs, so
hostile traffic outside the lab is out of scope by construction.

**Test that would confirm/refute.** Lower the threshold to 8 distinct ports per host and to 5 SYN
retries per destination; re-run the fan-out. If still empty, the rule-out stands for this capture.

---

## F-007 — The sustained ICMP/ICMPv6 traffic is paired echo testing, not a flood

**Statement.** Two address pairs exchange large, symmetric echo runs: `5.35.226.136` with
`192.168.42.11` (299 requests / 299 replies, 2020-11-25) and with `192.168.42.12` (608 / 603,
2020-12-02); and `2001:470:7feb:…:ba42` with `2a01:488:…:c570` (941 / 909 ICMPv6, merged across
2020-11-25 and 2020-12-02). Request and reply counts match within 1%, and both ends send the same
packet size, which is what a reachability/latency test looks like — a flood or amplifier would be
one-directional and asymmetric.

**Severity:** `low` — bandwidth use and log noise, no integrity impact. **Confidence:** `medium` —
the flow shape is direct; the *purpose* is inferred.

**Evidence:**

| Row (5-tuple) | Packets | First seen | Note |
|---|---|---|---|
| `192.168.42.11 → 5.35.226.136 icmp` | 299 | 2020-11-25 16:43:26 | echo request |
| `5.35.226.136 → 192.168.42.11 icmp` | 299 | 2020-11-25 16:43:26 | echo reply, same size |
| `192.168.42.12 → 5.35.226.136 icmp` | 608 | 2020-12-02 16:06:51 | next day, same server |
| `5.35.226.136 → 192.168.42.12 icmp` | 603 | 2020-12-02 16:06:51 | 5 missing replies |
| `2001:470:7feb:0:29f2:2a20:e976:ba42 → 2a01:488:… icmpv6` | 941 | 2020-11-25 | merged across two days |
| `2a01:488:… → 2001:470:7feb:0:… icmpv6` | 909 | 2020-11-25 | 32 missing replies |

**Correction to `01_triage`.** "1,809 ICMP echoes" is the sum of two different runs (299+299 on
2020-11-25, 608+603 on 2020-12-02), not one 1,809-packet event. Likewise the 941/909 ICMPv6 row
spans two days because the same 5-tuple was reused; the builder merged it and flagged `spans 2 days`.
Neither row should be read as a single continuous flood.

**Strongest alternative explanation.** A ping flood or a DoS test aimed at the FTP host. The 1:1
request/reply ratio and the small, constant payload argue against it; a flood would show far more
requests than replies and a rising rate.

**Test that would confirm/refute.** Plot inter-packet interval and payload size for each row. Even
spacing with fixed 56/64-byte payloads confirms a test; a burst ramp confirms a flood. Split the
merged rows by day first.

---

## F-008 — The large "unknown" UDP flows are voice and video media, not command-and-control

**Statement.** Two media patterns account for most of the leftover unknown packets. (a) A SIP-negotiated
voice call between `84.146.135.221` and `217.0.5.215` on 2019-11-15 and 2019-11-18: 6,486 packets
in 10 flows (6,462 of them labelled RTP), payload types 8 (PCMA/G.711 A-law) and 9 (G.722), with a
different SSRC in each direction. (b) A one-way RTP stream `192.168.7.26 → 192.168.7.12:1303` on 2017-11-05: 3,368
packets, 2,758,370 bytes in 27 seconds, payload type 96, SSRC 0 — a video/audio test stream.

**Severity:** `info` — media, no credential or control channel. **Confidence:** `high` for the voice
call (codec + SSRC + SIP evidence), `medium` for the 1303 stream (RTP header is clear, codec is not).

**Evidence:**

| Row (5-tuple) | Packets | First seen | What it shows |
|---|---|---|---|
| `84.146.135.221 → 217.0.5.215 udp 7078→15020` | 1,286 | 2019-11-18 21:35:52 | RTP, PT 8, SSRC 0x6c889b66 |
| `217.0.5.215 → 84.146.135.221 udp 15020→7078` | 1,276 | 2019-11-18 21:35:52 | RTP, PT 8, SSRC 0xca1857dd |
| `84.146.135.221 → 217.0.5.215 udp 7078→5690` | 1,039 | 2019-11-15 15:00:09 | RTP, PT 8, second call |
| `217.0.5.215 → 84.146.135.221 udp 5690→7078` | 1,028 | 2019-11-15 15:00:09 | return media |
| `84.146.135.221 → 217.0.5.215 udp 7078→35192` | 922 | 2019-11-18 16:08:09 | RTP, PT 9 |
| `192.168.7.26 → 192.168.7.12 udp 61863→1303` | 3,368 | 2017-11-05 19:36:19 | RTP, PT 96, SSRC 0, one-way |

**Correction to `02_flows`.** The `note` on the 7078/5690 rows says "AirPlay media session" because
the classifier maps those ports to AirPlay. That is a port heuristic, and it is wrong here: the
payload is G.711/G.722 RTP with two SSRCs per direction, and the same day carries SIP signalling.
The `expected` class stands; the note should read "SIP/RTP voice media" in `04_write`.

**Strongest alternative explanation.** A VoIP call that belongs to someone else, captured in
passing. The call is the entire traffic of those two days (no other host pair on 2019-11-15/18),
which fits a lab call setup rather than third-party traffic.

**Test that would confirm/refute.** Extract the SIP `INVITE`/`From`/`To` headers and the SDP media
lines. If the SDP ports match 7078/5690 and the users are lab identities, the media reading is
confirmed. For 1303, decode the RTP payload and check for a codec signature (H.264 NAL units,
Opus TOC); a static synthetic payload would indicate a generated test stream.

---

## F-009 — Port 514 is syslog, not rsh — and the "unknown" 158-packet row is fragmented SNMP

**Statement.** Two data-quality traps in `02_flows` resolve on inspection. (a) The `RSH` label on
port 514 is a dissector heuristic: the payloads are RFC 5424 syslog lines from a FortiGate
(`devname="fg2"`, `devid="FWF61ETK18000066"`, `logid=…`) at `194.247.5.1 → 194.247.5.6`, plus
`pi05-random` systemd/ntpd lines from an IPv6 host. There is no remote shell. (b) The portless
158-packet `udp - -` row from `192.168.3.2 → 192.168.3.85` is the **initial fragment set** of the
same SNMP exchanges (offset 0, more-fragments set, 1,480 payload bytes each). tshark does not surface
`udp.srcport` on those initial fragments; it labels the matching 504-byte continuation fragments
(offset 185) as SNMP. The two rows are the two halves of one 1,950-byte datagram each.

**Severity:** `info` — prevents two false positives. **Confidence:** `high` — payload text and
fragment pairs are direct.

**Evidence:**

| Row (5-tuple) | Packets | First seen | What it shows |
|---|---|---|---|
| `194.247.5.1 → 194.247.5.6 tcp 3295→514` | 44 | 2021-05-20 13:31:03 | FortiGate syslog, `devname="fg2"` |
| `194.247.5.6 → 194.247.5.1 tcp 514→3295` | 42 | 2021-05-20 13:31:03 | TCP ACK/keepalive |
| `2001:470:1f0b:16b0:…:9cbe → …:e6c tcp 55600→514` | 22 | 2021-05-20 13:29:21 | `pi05-random` systemd/ntpd syslog |
| `192.168.3.2 → 192.168.3.85 udp 37745→162` | 1 | 2021-05-19 | SNMP, `password1234` (see F-004) |
| `192.168.3.2 → 192.168.3.85 udp - -` | 158 | 2021-05-19 | fragment set for the same run |

**Strongest alternative explanation.** A real rsh session that happens to carry syslog-looking text.
Refuted by the TCP port: the server answers from 514 with ACKs and the payload begins with `<189>`
priority markers, which is syslog framing, not rsh.

**Test that would confirm/refute.** Filter for `rsh` PDU fields (`rsh.data`, `rsh.error`) — none are
present. For the fragments, check that `ip.id` pairs the 1,514-byte initial fragment (offset 0, MF=1)
with the 504-byte continuation (offset 185, MF=0) for each of the 158 exchanges.

---

## What the four triage questions now answer

1. **Which scenarios are bundled?** F-001: 63 runs, top 14 listed; no cross-run session survives.
2. **Which show hostile or compromised activity?** None. The hostile-shaped patterns — DNS
   exfil-like queries (F-005), long echo runs (F-007), large unknown media (F-008) — resolve to lab
   tests. What is genuinely exposed is cleartext credentials (F-002, F-003, F-004).
3. **What cleartext credentials and identities are exposed?** FTP account
   `ftp1119456-nureintest` / `98fDMjEHP6kV0D62WhK1` (IPv4 and IPv6, one file transferred);
   Telnet `telnetuser` / `L35jFNz0Z4Ao8X6x4Uic` with `R4` route-table output; SNMP communities
   `password1234`, `n5rAD1ig314IqfioYBWw`, `public`; SMTP envelope to
   `johannes@webertest.net` with `MAIL FROM: <>` and subject `SMTP Ping` (no credential).
   All are lab-scoped; none crosses from a lab address into a public one except the FTP server itself.
4. **Are the heavy pairs remote-access or tunnel tests?** F-008: the 84/217 pair is a two-party SIP
   call with G.711/G.722 media on both days; the 2001:470/2a01:488 pair is ICMPv6 echo testing
   (F-007) against the same IPv6 FTP server; the 5.35.226.136 ↔ 192.168.42.x pair is ICMP echo to
   the FTP host. None is a third-party tunnel; `ESP`/`ISAKMP` on 2017-06-27 is a separate IPsec lab.

## Corrections carried into `04_write`

- `flows.csv` note "AirPlay media session" → SIP/RTP voice (F-008).
- `flows.csv` `RSH` protocol on 514 → syslog (F-009).
- `flows.csv` `unknown` on the 158-packet portless UDP row → fragmented SNMP (F-009, F-004).
- `01_triage` "1,809 ICMP echoes" is two runs, and the 941/909 ICMPv6 rows are merged across days
  (F-007).
- Passive FTP data channels are only partly labelled, so the FTP packet total is a floor (F-002).

## Limitations

- No payload decryption: TLS 1.2/1.3, SSH and ESP contents are inferred from metadata only.
- No threat-intelligence enrichment; every "public" peer is unenriched here.
- RTP media is identified by header, not decoded; codec claims are payload-type based.
- The SYN fan-out test is threshold-based; a very slow scan under 8 ports/host would not appear.
- Findings are about this capture. A clean capture cannot prove a host is clean.
