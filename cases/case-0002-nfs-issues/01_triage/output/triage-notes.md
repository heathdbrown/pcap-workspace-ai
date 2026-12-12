# 01_triage - triage notes

## Capture facts

- File: `input/nfs_bad_stalls.cap` — 717,058 bytes (6,997,336 bytes of frame data).
- Format: pcap, Ethernet, microsecond timestamps.
- Time range (UTC): 2003-08-25 14:02:13.927827 to 2003-08-25 14:02:23.230290 (duration 9.302463 s).
  The capture's own timestamps display as 09:02:13–09:02:23 in local time (UTC-5).
- Packets: 7,038 (average 756.6 packets/s, average frame 994 bytes).
- Timestamps are not in strict order (`capinfos`: Strict time order = False).
- The pcap header reports a 96-byte snaplen, but captured frames range from 60 to 1,514 bytes,
  so no truncation is visible in this file.

### Protocol mix

| Layer / protocol | Frames |
|---|---|
| Ethernet | 7,038 |
| ARP | 1 |
| IP | 7,037 |
| TCP | 7,032 |
| UDP | 4 |
| IGMP | 1 |
| ONC-RPC over TCP | 4,660 |
| ONC-RPC over UDP (portmap) | 4 |
| NFS (over TCP RPC) | 103 |
| MOUNT (over TCP RPC) | 2 |
| portmap (over TCP RPC) | 1 |

RPC program calls seen: NFS v3 (103 calls), portmap v2 (3 calls), MOUNT v1 (1 call), MOUNT v3 (1 call).

### Top talkers and conversations

| Host | Tx frames / bytes | Rx frames / bytes | Role suggested by traffic direction only |
|---|---|---|---|
| 10.65.199.21 | 2,463 / 193 kB | 4,573 / 6,804 kB | sends fewer, smaller frames; receives bulk |
| 10.65.200.11 | 4,573 / 6,804 kB | 2,463 / 193 kB | sends bulk; receives smaller frames |
| 10.65.199.1 | 1 / 60 B | 0 | single ARP frame |
| 224.0.0.1 | 0 | 1 / 60 B | single IGMP frame |

Nearly all traffic is one conversation: `10.65.199.21:799 <-> 10.65.200.11:2049`
(6,999 frames, 6,993 kB, 2.0377 s of the 9.3 s capture, starting 4.0256 s in).
Small side conversations: `10.65.199.21:756 <-> 10.65.200.11:111` (11 frames),
`10.65.199.21:757 <-> 10.65.200.11:1023` (11 frames),
`10.65.199.21:758 <-> 10.65.200.11:1023` (11 frames).

## Questions this capture should answer

1. Do the NFS operations in this capture fail (error replies or missing replies) or merely take
   a long time, and which NFS procedures are affected?
2. Where in the 9.3-second window do the slow exchanges occur, and how long are the gaps between
   request and reply?
3. Is there evidence of RPC-level retransmission (repeated XIDs) or TCP-level loss, duplicate ACKs,
   reordering or resets during those slow exchanges?
4. Are the delays confined to the NFS/port-2049 conversation, or do the portmap and MOUNT
   exchanges show them too?
5. Can these timestamps and frames distinguish a server-side delay from a network-side one?
