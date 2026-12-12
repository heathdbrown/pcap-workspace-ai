# Method — how flows.csv was built

Stage: `02_flows` · Built 2026-12-11 · tshark 4.6.10 (Wireshark 4.6.10), Python 3 stdlib.

## Commands

Per-packet field dump (this is the raw input; it is not committed because it is derived):

```
"C:\Program Files\Wireshark\tshark.exe" -r input/OLSNS_Ultimate_Pcap_v3.pcapng \
  -T fields -E separator=/t -E quote=n -E occurrence=f \
  -e frame.time_epoch -e frame.len -e eth.src -e eth.dst -e eth.type \
  -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e ip.proto -e ipv6.nxt \
  -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport \
  -e _ws.col.Protocol -e frame.protocols -e vlan.id \
  -e arp.opcode -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 > packets.tsv
```

Aggregation:

```
uv run --no-project python -I 02_flows/flows_build.py packets.tsv > 02_flows/output/flows-facts.json
```

The script is `02_flows/flows_build.py`; it holds the class rules below.

## What a row means

One row per **unidirectional IP 5-tuple**: `src_ip, dst_ip, proto, src_port, dst_port`. Packets and
bytes are summed; `first_seen`/`last_seen` are UTC to the millisecond; `bytes` is `frame.len`
(on-wire length, including headers).

- `proto` comes from the transport layer, not the port number: `tcp`, `udp`, `icmp`, `icmpv6`, or
  the IP protocol name (`esp`, `ah`, `gre`, `ospf`, `vrrp`, `l2tpv3`, `igmp`, `pim`, …).
- Ports are `-` where the protocol has none (ICMP) or where a fragment carries no port; six
  TCP/UDP rows (163 packets in total) are fragmented that way.
- 29 flows appear on two capture days under the same 5-tuple (mostly ICMPv6). They are merged and
  flagged `spans N days` in `note` rather than being split, because the bundle has no per-scenario
  session id to split on.

## Why a second file

`l2-frames.csv` holds the 4,155 packets that are not IP: 167 ARP frames and 3,988 link-layer-only
frames (STP, IS-IS, LLDP, CDP, loopback, raw). They have no IP 5-tuple, so forcing them into
`flows.csv` would have meant inventing addresses. The companion is keyed by
`src_mac,dst_mac,proto,ethertype,vlan` with its own packets/bytes/first/last/class/note, and the
two files partition the capture: 33,989 + 4,155 = 38,144 packets.

## Classification rules (as implemented)

| Rule order | Test | Class | Note |
|---|---|---|---|
| 1 | FTP control (21) | suspicious | cleartext USER/PASS on the wire |
| 2 | FTP data (20 / negotiated port) | suspicious | cleartext data channel |
| 3 | Telnet (23) | suspicious | cleartext login |
| 4 | ICMP/ICMPv6, ≥100 packets | unknown | sustained echo, confirm intent |
| 5 | ICMP/ICMPv6, small | expected | reachability / neighbour discovery |
| 6 | DNS, mDNS, LLMNR, NTP, DHCP, SSDP, whois, LPD (or their ports) | expected | name, time or discovery service |
| 7 | STP, IS-IS, LLDP, CDP, OSPF, BGP, LDP, BFD, HSRP/VRRP/GLBP (or 179/646) | expected | L2 / routing control plane |
| 8 | TLS, HTTP, QUIC | expected | web or TLS traffic |
| 9 | SMB/NBSS/DCERPC (445/139) | expected | SMB file sharing |
| 10 | IPP (631) | expected | printer |
| 11 | SMTP/IMF | expected | mail test, cleartext envelope |
| 12 | SNMP | expected | SNMP polling |
| 13 | ISAKMP, CAPWAP, VXLAN, ESP, AH, GRE | expected | tunnel / overlay lab |
| 14 | SSH | expected | remote shell (encrypted) |
| 15 | AirPlay / 7000, 7001, 7078, 7100 | expected | AirPlay media session |
| 16 | unclassified `data` | unknown | unclassified payload (adds `public-to-public` when both ends are public) |
| 17 | anything else | unknown | no signature match |

`expected` means "fits the shape of this corpus", not "benign". `suspicious` means "warrants a look",
not "malicious". Rules are deliberately coarse; `03_investigate` decides what they mean.

## Reconciliation

| Check | Value |
|---|---|
| Packets in capture | 38,144 |
| Packets in flows.csv | 33,989 |
| Packets in l2-frames.csv | 4,155 (167 ARP + 3,988 non-IP) |
| Sum of the two | 38,144 |
| Flow rows | 2,860 (2,033 expected, 808 unknown, 19 suspicious) |
| L2 rows | 144 |
| Multi-day flows | 29 |

## Known gaps

- No TCP stream reassembly; ports/bytes are per packet as captured.
- tshark's `-E occurrence=f` takes the first value of repeated fields; QinQ VLANs and multi-label
  MPLS keep only the outer tag.
- Inner packets of VXLAN/CAPWAP tunnels are not separately inventoried; the tunnel's outer flow is.
