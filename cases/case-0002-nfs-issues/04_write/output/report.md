# Case 0002 - NFS issues

**Case:** case-0002-nfs-issues
**Capture:** nfs_bad_stalls.cap · 2003-08-25T14:02:13.927827Z–2003-08-25T14:02:23.230290Z
**Analyst:** heath (case owner), with OpenCode assistant
**Status:** draft

## Executive summary

The capture is a 9.3-second NFS v3 session between 10.65.199.21 and 10.65.200.11, dominated by
95 READ calls with replies at a roughly 40 ms cadence. Every one of the 108 RPC calls has exactly
one reply, no XID repeats, and the slowest transaction takes 0.078450 s, so the reported
multi-second stalls are not reproduced in this window. NFS-level error status cannot be read
because the RPC records are truncated and not fully dissected, and TCP shows no retransmissions,
duplicate ACKs, zero-window events or resets — though some segments were not captured. The
recommendation is to recapture with a full snaplen, simultaneously at client and server, and align
the capture with a user-visible stall before drawing a conclusion about cause.

## Scope and data

- Captures: `nfs_bad_stalls.cap`, 717,058 bytes, 7,038 packets
- Time range: 2003-08-25T14:02:13.927827Z–2003-08-25T14:02:23.230290Z (9.302463 s)
- Hosts in scope: 10.65.199.21 (NFS client), 10.65.200.11 (NFS server), 10.65.199.1 (ARP/IGMP
  sender), 224.0.0.1 (multicast destination), 10.65.199.31 (ARP target)
- Not captured / out of scope: NFS status codes and full RPC payloads, server and client logs,
  application-level stall timing, SAN/storage metrics, any traffic outside the 9.3 s window

## Timeline

| Time (UTC) | Event | Evidence |
|---|---|---|
| 14:02:13.927827 | Capture starts with an ARP request; timestamps are not strictly ordered | EV-012 |
| 14:02:17.952279 | Portmap V2 DUMP call and reply | EV-002 |
| 14:02:17.952791 | MOUNT V3 MNT call and reply | EV-003 |
| 14:02:17.953585 | First NFS GETATTR call, replied to 0.000150 s later | EV-001 |
| 14:02:18.430184 | Slowest NFS READ call begins | EV-006 |
| 14:02:18.508634 | Slowest NFS READ reply arrives, 0.078450 s after the call | EV-006 |
| 14:02:19.949527 | Last NFS reply observed | EV-007 |
| 14:02:19.952218 | GETPORT and V1 UMNT teardown on port 1023 | EV-015 |
| 14:02:23.230290 | Capture ends with an IGMP message | EV-012 |

## Findings

### F-001 — No NFS call went unanswered

- **Severity:** info
- **Confidence:** high
- **Statement:** All 108 RPC calls have exactly one matching reply by XID: 103 NFS, 3 portmap and
  2 MOUNT. No XID appears twice and no call lacks a reply, so the server did not stop replying
  during this window.
- **Evidence:** EV-001, EV-002, EV-003
- **Alternative explanation:** A reply could have been sent but not captured or dissected; the
  clean pairing might be an artifact of the capture rather than of the server. Re-dissection or a
  fresh capture would distinguish this.
- **What would confirm or refute it:** Recapture with a snaplen that holds whole RPC records and
  repeat the XID pairing; compare with the server's NFS request log for the same interval.

### F-002 — NFS-level error status is not readable

- **Severity:** info
- **Confidence:** high
- **Statement:** Procedures are visible (95 READ, 4 ACCESS, and one each GETATTR, LOOKUP, FSSTAT
  and PATHCONF), but the NFS status field is empty on all 216 RPC frames. A total of 105 frames
  carry the expert message "Unknown authentication flavor - cannot dissect", so NFS-level errors
  such as access denial or a stale handle cannot be excluded.
- **Evidence:** EV-004, EV-005
- **Alternative explanation:** The status values may be present in the captured bytes and
  recoverable with different dissection settings, making this only a tooling limitation.
- **What would confirm or refute it:** Re-dissect the same file with full RPC payload decoding, or
  recapture with a larger snaplen and read the NFS reply status fields directly.

### F-003 — NFS exchanges are slow but bounded, not multi-second stalls

- **Severity:** info
- **Confidence:** high
- **Statement:** The 103 NFS requests span 14:02:17.953585–14:02:19.910051 UTC with call-to-reply
  times of 0.000107–0.078450 s (median 0.0396 s) and at most 0.0405 s between consecutive calls.
  No transaction approaches the multi-second stall implied by the capture's filename.
- **Evidence:** EV-006, EV-007, EV-008
- **Alternative explanation:** The user-visible stall may have occurred outside this 9.3 s window,
  or it may have been an application delay that never appears as a slow NFS call.
- **What would confirm or refute it:** Capture a longer window that includes a reported stall and
  align it with the client's application timing; look for a call whose reply is genuinely missing.

### F-004 — No RPC retransmission or TCP loss signal is visible

- **Severity:** info
- **Confidence:** high
- **Statement:** All 108 XIDs are unique with one call and one reply each. The capture contains no
  TCP retransmissions, duplicate ACKs, zero-window segments or RSTs. It does contain 16
  "previous segment not captured" and 31 "ACKed segment that wasn't captured" markers on the
  port-2049 flow, plus out-of-order timestamps, which are consistent with capture loss rather than
  a clean loss signal on the wire.
- **Evidence:** EV-009, EV-010, EV-011, EV-012
- **Alternative explanation:** Segments may have been genuinely lost and the retransmissions not
  captured, or Wireshark may have dropped packets at capture time, producing the same gaps.
- **What would confirm or refute it:** Capture simultaneously at client and server with a snaplen
  large enough for full frames, then compare sequence numbers and expert hits on both sides.

### F-005 — Portmap and MOUNT are fast; the later exchange is teardown

- **Severity:** info
- **Confidence:** high
- **Statement:** Portmap calls complete in 0.0002–0.000293 s and MOUNT calls in 0.000217–0.000275 s,
  much faster than the roughly 40 ms READ replies. The second port-1023 connection at
  14:02:19.952 is a GETPORT plus V1 UMNT exchange, i.e. unmount teardown rather than a retry or a
  slow operation; this resolves the two `unknown` rows in the flow inventory.
- **Evidence:** EV-002, EV-003, EV-013, EV-014, EV-015
- **Alternative explanation:** A client could re-query GETPORT and unmount after a failed mount, so
  the later exchange might still be a reaction to an earlier problem.
- **What would confirm or refute it:** Check the client's mount and unmount log around
  14:02:19.95 and confirm that the port-758 connection is a normal unmount of the same export.

### F-006 — Server delay versus network delay remains undecided

- **Severity:** low
- **Confidence:** low
- **Statement:** The roughly 40 ms spacing is visible between a client call and the server's reply
  on the port-2049 flow, which is consistent with server-side or server-path service time, but the
  RPC payload is truncated, timestamps are out of order and some TCP segments were not captured.
  The data therefore do not establish where the delay was introduced; treat this as a lead.
- **Evidence:** EV-006, EV-016, EV-017
- **Alternative explanation:** Queuing or transit delay on the server-to-client path would produce
  the same call/reply spacing without a slow server.
- **What would confirm or refute it:** Take synchronized captures at the server and client, compare
  the same XIDs' timestamps at both points, and collect server NFS or SAN latency metrics.

## Recommendations

1. Recapture with a snaplen of at least 1,514 bytes and full RPC/NFS dissection; owner: case owner;
   priority: medium.
2. Capture at the client and server simultaneously with synchronized clocks and compare XID
   timestamps; owner: case owner with server administrator; priority: medium.
3. Correlate a user-visible stall with application timing and server NFS/SAN metrics before
   attributing cause; owner: case owner; priority: high.

## Limitations

The RPC records are truncated, so NFS status codes and reply payloads are unavailable. Capture
timestamps are not in strict order and some segments were not captured, so the absence of TCP loss
signals is not conclusive. Only 9.3 seconds of one client/server pair are present; no server logs,
client application traces or storage metrics were supplied, and nothing outside this window can be
inferred from this case.

## Appendix

- Evidence table: [evidence.csv](evidence.csv)
- Flow inventory: [flows.csv](../../02_flows/output/flows.csv)
