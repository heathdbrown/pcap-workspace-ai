# Evidence table schema

One row per observable fact, in `04_write/output/evidence.csv`.

| Column | Required | Meaning |
|---|---|---|
| `evidence_id` | yes | `EV-001`, unique within the case |
| `finding_id` | yes | the `F-001` it supports; must exist in `findings.md` |
| `timestamp` | yes | first seen, UTC, ISO 8601 (`2026-12-11T14:03:22Z`) |
| `src_ip` | yes | source address |
| `dst_ip` | yes | destination address |
| `proto` | yes | `TCP`, `UDP`, `ICMP`, ... |
| `src_port` | if any | blank for portless protocols |
| `dst_port` | if any | blank for portless protocols |
| `pcap` | yes | capture file name, as it sits in `input/` |
| `packet_ref` | yes | frame number or stream index you can reopen |
| `observation` | yes | one factual sentence; no interpretation |
| `confidence` | yes | `low`, `medium`, `high` (see [rubric](rubric.md)) |

Rules: one fact per row; a row never carries two findings; interpretation lives in `findings.md`, not here. Keep the header exactly as above so the table stays queryable.
