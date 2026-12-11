# Severity and confidence rubric

Draft — refine it after your third real case, then freeze it.

## Severity (what it would cost if true)

| Level | Means |
|---|---|
| critical | active compromise or data loss happening now |
| high | credible path to compromise; act this week |
| medium | exposure or misconfiguration worth fixing |
| low | hygiene, hardening, or an informational anomaly |
| info | context only; no action |

## Confidence (how well this capture supports it)

| Level | Means |
|---|---|
| high | one or more flows directly show it; no competing explanation survives |
| medium | flows are consistent with it, but another explanation is possible |
| low | a lead: pattern or prior knowledge, not yet evidenced in this capture |

Every finding in `findings.md` names both. A `low` finding may appear in the report, but never as a headline.
