# 05_close - close and archive

## Outcome

The case is deliverable and closes at `written`. `report.md` answers all five triage questions:
the capture contains 103 NFS v3 calls, all with matching replies, 95 of them READs at roughly
40 ms per transaction; no call exceeds 0.078450 s, so the reported multi-second stalls are not
reproduced in this 9.3-second window; there are no repeated XIDs and no TCP retransmissions,
duplicate ACKs, zero-window events or RSTs; portmap and MOUNT are sub-millisecond and the later
port-1023 exchange is UMNT teardown; and the capture cannot separate server-side from network-side
delay. `evidence.csv` carries 17 rows covering all six findings, and every stage check from
`01_triage` through `04_write` starts with `pass`. The report is handed over with the explicit
caveat that NFS status codes are unreadable in this file, so "no NFS error" is not a conclusion.

## Open questions

- Did an NFS-level error occur? The RPC records are truncated (105 frames with an unknown
  authentication flavor), so the status field is absent from the capture.
- Where and when did the user-visible stalls actually happen? They fall outside this window or
  outside the NFS call/reply timing measured here.
- Was the ~40 ms service time caused by the server, the storage path, or transit? The capture
  cannot decide, and some TCP segments were not captured.
- Is the later GETPORT/UMNT exchange a normal unmount? Dissection says yes; client logs would
  confirm it.

## Changes to consider in the factory (new cases only; live cases unchanged)

- `_shared/rubric.md`: the rubric is still marked draft. Add guidance for assigning severity and
  confidence to negative findings ("no X observed") and to capture-limitation findings, where the
  absence of a field is a high-confidence observation but the underlying question stays low.
- `_templates/case/01_triage/CONTEXT.md`: add an explicit prompt to record the pcap snaplen,
  RPC/NFS payload truncation and strict-time-order status during triage. Those three facts drove
  limitations in all later stages and were only discovered during investigation.
- `_templates/report.md`: add a short "Open questions" section so limitations that are not
  findings are still handed over prominently; here they live only in the report's Limitations
  and close.md.

No factory file was edited as part of this case.
