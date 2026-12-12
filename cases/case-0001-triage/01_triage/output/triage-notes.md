# Triage — OLSNS_Ultimate_Pcap_v3.pcapng

Stage: `01_triage` · Written 2026-12-11 · No intent attributed yet.
Re-derived 2026-12-11 with tshark 4.6.10. The first pass used scapy 2.8.0, which left 9,298
802.3 mPacket frames undissected and undercounted IP by 724 packets; the numbers below are the
tshark figures, and `02_flows` reconciles to them exactly.

## Capture facts

| Fact | Value |
|---|---|
| File | `input/OLSNS_Ultimate_Pcap_v3.pcapng` |
| Size | 12,148,796 bytes (11.6 MiB); 10,853,453 bytes on the wire |
| SHA-256 | `4994e1713154b29af9106afab0f8600a58f1039e795974290aacc4faaf403e01` |
| Packets | 38,144 |
| First packet | 2009-05-04 07:34:16.122 UTC |
| Last packet | 2022-11-24 15:25:11.489 UTC |
| Span | 13.6 years (not one continuous capture — see below) |
| Distinct hosts | 451 addresses |
| pcapng interface blocks | 91 |
| Link types | Ethernet (71), Linux cooked SLL (4), IEEE 802.3 mPackets (16) |

## The load-bearing observation

This is a **composite capture, not a single incident**. Four independent signals agree:

- 63 distinct UTC days between 2009 and 2022, with traffic in bursts; the five busiest days hold 21,014 packets (55%).
- 91 pcapng interface blocks across three link-layer types — many merge sessions, not one interface on one host.
- 97 packets carry timestamps earlier than the packet before them; a continuous capture cannot go backwards.
- Dozens of disjoint address plans (10.x, multiple 172.16.x, at least eight 192.168.x/24s) and two generations of IPv6 tunnelling (`2001:470::/32`, `2002::/16`) coexist.

Consequence: a single end-to-end timeline would be fiction. Time and host facts are only meaningful **inside one scenario**. Splitting the file into scenarios is question 1 below and must happen before flow rows are interpreted.

Packets per busy day (UTC):

| Day | Packets | | Day | Packets |
|---|---|---|---|---|
| 2017-11-05 | 4,616 | | 2017-06-27 | 1,560 |
| 2019-11-18 | 4,412 | | 2012-12-11 | 1,508 |
| 2020-12-02 | 4,124 | | 2020-08-19 | 1,295 |
| 2020-11-25 | 3,969 | | 2019-10-30 | 925 |
| 2017-03-03 | 3,893 | | 2019-12-20 | 845 |
| 2019-11-15 | 2,074 | | 2020-10-13 | 632 |

## Protocol mix

Layer 3 (38,144 packets): IPv4 23,401 (61.3%), IPv6 10,588 (27.8%), non-IP/L2-only 3,988 (10.5%), ARP 167 (0.4%). IP total: 33,989.

Transport within the 33,989 IP packets:

| Proto | Packets | Share | Proto | Packets | Share |
|---|---|---|---|---|---|
| UDP | 17,863 | 52.6% | ESP | 1,000 | 2.9% |
| TCP | 7,805 | 23.0% | VRRP | 818 | 2.4% |
| ICMPv6 | 2,533 | 7.5% | L2TPv3 | 706 | 2.1% |
| ICMP | 2,357 | 6.9% | OSPF | 614 | 1.8% |
| | | | EIGRP, AH, GRE, IGMP, PIM, IPv6 frag | 293 | 0.9% |

Application, tshark's highest dissected layer (counts per packet; generic rows are unclassified transport):

| Protocol | Packets | Protocol | Packets |
|---|---|---|---|
| RTP | 6,462 | STP | 2,612 |
| TCP (unclassified) | 5,180 | ICMPv6 | 2,611 |
| UDP (unclassified) | 4,061 | DNS | 1,463 |
| ICMP | 2,639 | NTP | 1,213 |
| ESP | 1,000 | VRRP | 818 |
| GLBP | 777 | HSRPv2 | 768 |
| L2TPv3 | 706 | OSPF | 696 |
| IS-IS hello | 559 | BFD echo | 472 |
| TLS 1.2 | 462 | mDNS | 396 |
| SSHv2 | 360 | LDP | 306 |
| ISAKMP | 274 | SNMP | 234 |
| Chargen | 233 | BGP | 228 |
| DHCPv6 | 198 | NetFlow (cflow) | 196 |
| TLS 1.3 | 183 | HSRP | 177 |

## Hosts and top talkers

451 addresses: 304 public, 73 private, 37 multicast, 34 IPv6 link-local, 2 unspecified, 1 loopback.

| Conversation | Packets | Bytes | What it is |
|---|---|---|---|
| 192.168.7.26 → 192.168.7.12 | 3,368 | 2.76 MB | UDP 61863→1303, 819 B/packet; no dissector match; 2017-11-05 |
| 84.146.135.221 ↔ 217.0.5.215 | 6,462 | ~0.73 MB each way | RTP on 7078/5690 between two public peers; 2019-11-15 and 11-18 |
| 5.35.226.136 ↔ 10.82.185.11 | 248 | 0.26 MB | FTP control + data, cleartext `USER`/`PASS`; 2020-10-13 16:06 |
| 2a01:488:42:1000:… ↔ 2001:470:765b:0:… | 183 | 0.19 MB | FTP over IPv6, cleartext login; 2020-10-13 16:19 |
| 5.35.226.136 ↔ 192.168.42.11/.12 | 1,809 | 0.36 MB | ICMP echo, 299–608 packets per direction; 2020-12-02 |
| 2001:470:7feb:0:… ↔ 2a01:488:42:1000:… | 1,850 | 0.24 MB | ICMPv6 echo; 2020-11-25 and 12-02 |
| 172.16.23.2 ↔ 192.168.47.1 | 162 | 0.02 MB | Telnet with `Username:` prompt; 2020-01-22 |
| fe80::3a63:… ↔ fe80::ca4:… | 905 | 0.74 MB | IPP printing on 631; 2020-08-19 |

## What the content looks like (observation, not conclusion)

- **Apple / home LAN:** mDNS (`_homekit`, `_raop`, `iTunes_Ctrl_…_dacp`), AirPlay RTSP `OPTIONS`/`SETUP`/`GET_PARAMETER`, IPP printing to `NPI025A4D.local:631`, `GET /ctrl-int/1/setproperty`.
- **Routing and switching lab:** 2,612 STP frames across many VLANs, 559 IS-IS hellos, LLDP, CDP, plus BGP/179, OSPF, EIGRP, LDP/646, BFD, and HSRP/VRRP/GLBP — protocol demos rather than host traffic.
- **Tunnels and overlays:** L2TPv3 (706), ISAKMP (274), ESP (1,000), AH, GRE, CAPWAP and VXLAN, DHCPv6.
- **Cleartext credentials:** FTP to 5.35.226.136 from 10.82.185.11 (`USER ftp1119456-nureintest` / `PASS …`), a second FTP session over IPv6 the same day, Telnet `User Access Verification` login, SMTP `HELO`/`MAIL FROM` to `mail.webertest.net`.
- **Sustained echo tests:** 1,809 ICMP echoes between public FTP host 5.35.226.136 and private 192.168.42.11/.12, and 1,850 ICMPv6 echoes on the tunnel pair — both far above incidental ping.
- **Names and demo services:** DNS references cluster on `webernetz.net`, `weberlab.de`, `weberdns.de`; chargen (233), daytime and time services; Let's Encrypt OCSP.

## Questions this capture should answer

1. **Which scenarios are bundled, and where does each begin and end?** Partition the 63 days / 91 interfaces into named runs (Apple LAN, routing lab, IPv6 tests, FTP/mail test, echo tests, …). Everything else depends on this.
2. **Which scenarios show hostile or compromised activity** — scanning/exploitation, spoofing, credential capture, beaconing — rather than a lab demonstration?
3. **What cleartext credentials and identities are exposed** (two FTP sessions, Telnet, SMTP, HTTP), whose are they, and how far do they cross the network?
4. **Are the heavy pairs remote-access or tunnel tests, or third-party traffic?** — RTP 84.146.135.221↔217.0.5.215, ICMPv6 2001:470↔2a01:488, and 1,809 ICMP echoes between 5.35.226.136 and 192.168.42.0/24.

## Limitations

- 29 of 2,860 flows reuse one 5-tuple on two days (mostly ICMPv6); those rows are merged and marked `spans N days`. No row is split by scenario yet.
- Six TCP/UDP flows (163 packets) carry `-` ports: fragmented packets where no port is on the wire.
- Application labels are tshark dissectors, not confirmed intent; "RTP" on 7078/5690 is a heuristic.
- No threat intelligence is available offline; public peer reputation is unenriched here.
- Cleartext strings show what appeared on the wire; they do not establish who owns the accounts.
- The capture cannot show traffic outside the captured links, host state, or the 63 unsampled gaps.

## Commands and artifacts

- First pass (scapy 2.8.0): `uv run --no-project --with scapy python -I 01_triage/triage_stats.py input/OLSNS_Ultimate_Pcap_v3.pcapng` → `output/triage-stats.json`; same for `triage_probe.py` → `output/triage-probe.json`.
- Authoritative pass (tshark 4.6.10 at `C:\Program Files\Wireshark\tshark.exe`): field dump per packet, then `02_flows/flows_build.py`; see `02_flows/output/method.md` for the exact command.
