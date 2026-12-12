# 03_investigate - findings

Questions answered: Q1 -> F-001/F-002, Q2 -> F-003, Q3 -> F-004, Q4 -> F-005, Q5 -> F-006.
Flow rows are the data rows of `../02_flows/output/flows.csv` (row 1 is the header).
All times UTC, 2003-08-25.

## F-001 - No NFS call went unanswered in this capture (Q1)

- Statement: There are 108 RPC calls, each with exactly one matching reply by XID: 103 NFS
  calls/replies, 3 portmap, 2 MOUNT. No call lacks a reply and no XID appears twice. This rules
  out "the server stopped replying" as the cause of a stall *inside this window*.
- Supporting flow rows: row 2 (`10.65.200.11:2049 -> 10.65.199.21:799`, TCP, 4,556 packets) and
  row 3 (reverse direction, 2,443 packets) carry the NFS calls and replies; rows 4–9 carry the
  portmap/MOUNT calls and replies.
- Confidence: **high** — the flows directly contain the call/reply pairs, and no competing
  explanation survives for the pairing seen here.
- Strongest alternative explanation: a reply may have been sent but not captured or not dissected,
  so "one reply per XID" could be an artifact of the capture rather than of the server.
- Test to confirm/refute: re-run with a snaplen that captures whole RPC records and verify XID
  pairing again; compare with the server's NFS request log for the same interval.

## F-002 - NFS-level error status is not readable in this capture (Q1)

- Statement: NFS procedures are visible (95 READ, 4 ACCESS, 1 each GETATTR/LOOKUP/FSSTAT/PATHCONF),
  but the NFS status field is empty on all 216 RPC frames. Wireshark reports 105 frames with
  "Unknown authentication flavor - cannot dissect", so NFS-level errors (e.g. ACCESS denied,
  stale handle) cannot be ruled out from this file.
- Supporting flow rows: rows 2 and 3 (the NFS/port-2049 conversation); the status limitation
  applies to every dissected NFS frame in those rows.
- Confidence: **high** that the status is absent from this capture; **low** for any claim about
  which NFS errors did or did not occur.
- Strongest alternative explanation: the status values are present in the captured bytes and a
  different dissector/settings could recover them, making this only a tooling limitation.
- Test to confirm/refute: re-dissect the same file with full RPC payload decoding, or recapture
  with a larger snaplen and inspect the NFS reply status fields directly.

## F-003 - NFS exchanges are slow but bounded, not multi-second stalls (Q2)

- Statement: 103 NFS requests span 14:02:17.953585–14:02:19.910051 UTC. Call-to-reply service time
  is 0.000107–0.078450 s (median 0.0396 s); 95 of the 103 are READ calls, and they repeat at a
  roughly 40 ms cadence. The longest gap between consecutive NFS calls is 0.0405 s. No NFS
  transaction in this window approaches the multi-second stall implied by the capture's name.
- Supporting flow rows: rows 2 and 3 (NFS/port-2049 conversation, 6,999 frames, 6,993 kB).
- Confidence: **high** — the call/reply timestamps are directly visible in those flows, with no
  competing explanation for the measured intervals.
- Strongest alternative explanation: the user-visible stall happened outside the 9.3 s window, or
  it was a client-side/application delay that does not appear as a slow NFS call.
- Test to confirm/refute: capture a longer window that includes a reported stall and align it with
  the client's application-level timing; look for an NFS call whose reply is genuinely missing.

## F-004 - No RPC retransmission or TCP loss signal is visible (Q3)

- Statement: 108 XIDs are unique and each appears once as a call and once as a reply — no RPC
  retransmissions. Across the whole capture there are 0 TCP retransmissions, 0 duplicate ACKs,
  0 zero-window segments and 0 RSTs. There are 16 "previous segment not captured" and 31 "ACKed
  segment that wasn't captured" expert entries on the port-2049 flow, and timestamps are not in
  strict order; those are consistent with capture loss/reordering rather than a clean network loss
  signal.
- Supporting flow rows: rows 2 and 3 (port-2049 flow, where all the gap markers occur), plus
  rows 4–9 (portmap/MOUNT flows, which show clean open/reply/finish sequences).
- Confidence: **high** for "no repeated XIDs and no retransmission/dup-ACK/zero-window/RST seen";
  **medium** for "no network loss occurred" (the capture's own gaps leave that open).
- Strongest alternative explanation: segments were genuinely lost on the wire and the capture
  simply did not record the retransmissions, or Wireshark's capture-time drops produced the gaps.
- Test to confirm/refute: capture simultaneously at client and server with a snaplen large enough
  for full frames, then compare sequence numbers and expert hits on both sides.

## F-005 - Portmap and MOUNT are fast; the second port-1023 exchange is teardown (Q4)

- Statement: Portmap (program 100000) calls complete in 0.0002–0.000293 s and MOUNT (100005) in
  0.000217–0.000275 s — far faster than the ~40 ms NFS READ replies. The later connection from
  port 758 to port 1023 at 14:02:19.952 is a GETPORT + UMNT exchange (dissector labels:
  "V2 GETPORT Reply ... Port:1023", "V1 UMNT Reply"), i.e. mount teardown, not a retry or a slow
  operation. This resolves the two `unknown` rows from the flow inventory.
- Supporting flow rows: rows 4 and 7 (portmap over TCP), rows 11–14 (portmap over UDP), rows 5,
  6, 8 and 9 (MOUNT/GETPORT/UMNT on port 1023; row 6 and row 9 are the later pair).
- Confidence: **high** — the dissector names and sub-millisecond timestamps directly show this.
- Strongest alternative explanation: a client might re-query GETPORT and unmount after a failed
  mount attempt, so the later exchange could still be a reaction to an earlier problem.
- Test to confirm/refute: check the client's mount/unmount log or strace around 14:02:19.95 and
  confirm the port-758 connection is a normal unmount of the same export.

## F-006 - This capture cannot fully separate server delay from network delay (Q5)

- Statement: The ~40 ms cadence is visible as time between a client call and the server's reply on
  the port-2049 flow, which points toward server-side or server-path service time. But the RPC
  payload is not dissectable, the timestamps are out of order, and there are uncaptured segments,
  so the data do not prove where the delay was introduced. Treat this as a lead, not a conclusion.
- Supporting flow rows: rows 2 and 3 (the NFS conversation, where the service times and gap
  markers are measured).
- Confidence: **low** — a lead consistent with the flows, but not evidenced well enough to exclude
  a network-side cause.
- Strongest alternative explanation: queuing or transit delay on the server-to-client path would
  produce the same call/reply spacing without the server being slow.
- Test to confirm/refute: take synchronized captures at the server and client, compare the same
  XIDs' timestamps at both points, and collect server NFS/SAN latency metrics for the same period.
