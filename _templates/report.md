# {Case title}

> Copy this file to `04_write/output/report.md`, replace every `{...}`, and delete this line.

**Case:** case-NNNN-short-slug
**Capture:** {file(s)} · {start}–{end} UTC
**Analyst:** {name}
**Status:** draft

## Executive summary

{3–5 sentences: what the capture shows, the single most important finding, and the recommendation.}

## Scope and data

- Captures: {file, size, packet count}
- Time range: {start}–{end} UTC
- Hosts in scope: {list}
- Not captured / out of scope: {list}

## Timeline

| Time (UTC) | Event | Evidence |
|---|---|---|
| {hh:mm:ss} | {event} | EV-00X |

## Findings

### F-001 — {short title}

- **Severity:** {critical/high/medium/low/info}
- **Confidence:** {low/medium/high}
- **Statement:** {what happened, in one or two sentences}
- **Evidence:** EV-00X, EV-00Y
- **Alternative explanation:** {what else could explain it, and why that is weaker}
- **What would confirm or refute it:** {the next test}

{Repeat one section per finding.}

## Recommendations

1. {action, owner if known, priority}

## Limitations

{What this capture cannot show; where the analysis stops.}

## Appendix

- Evidence table: [evidence.csv](evidence.csv)
- Flow inventory: [flows.csv](../../02_flows/output/flows.csv)
