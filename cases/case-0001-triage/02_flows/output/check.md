pass

Confirmed 2026-12-11 by the analyst: `flows.csv` is accepted as built, together with the corrected
`01_triage` figures.

Mechanical checks (script on `flows.csv` and `l2-frames.csv`):
- Header is exactly `src_ip,dst_ip,proto,src_port,dst_port,packets,bytes,first_seen,last_seen,class,note`.
- No empty cells; `-` is used where a protocol has no port (ICMP, six fragmented flows).
- Packets reconcile exactly: flows 33,989 + link-layer 4,155 (167 ARP + 3,988 non-IP) = 38,144.
- Rows: 2,860 flows (2,033 expected, 808 unknown, 19 suspicious) and 144 link-layer rows.
- 29 flows are marked `spans N days`; merged on purpose, see `method.md`.
- Files are LF-only (a trailing `\r` from the field dump was fixed before this check).

What the analyst accepted by eye:
- Suspicious rows are the three cleartext sessions: FTP/IPv4 (248 packets, 5.35.226.136 ↔ 10.82.185.11),
  FTP/IPv6 (183 packets, 2001:470:765b::/2a01:488::), Telnet (162 packets, 172.16.23.2 ↔ 192.168.47.1).
- Deliberately left `unknown` for `03_investigate`: 1,809 sustained ICMP echoes to 192.168.42.11/.12,
  1,850 ICMPv6 echoes on the tunnel pair, 6,462 RTP packets between two public peers, and the
  3,368-packet unclassified UDP flow 192.168.7.26→192.168.7.12:1303.
