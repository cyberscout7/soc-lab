# From this lab to ArcSight

This lab runs Wazuh, not ArcSight. The job of an L1 analyst is the same; the names differ.

| ArcSight ESM | Here |
|---|---|
| SmartConnector: collects and normalises logs | log inputs and decoders |
| Active channel: a live, filtered list of events | Threat Hunting → Events with a filter |
| Correlation rule | rules with `frequency` and `if_matched_sid`, such as 100272 and 100233 |
| Active list: a watch list rules can look up | `lab-bad-domains`, used by rule 100221 |
| Dashboard, data monitor | dashboard |
| Case | a line in `tickets.csv` |
| Priority, 0 to 10 | rule level, 0 to 15 |

**CEF.** ArcSight's Common Event Format is an open text format many products can send. `docker compose run --rm lab cef 1`
writes your alerts in it. The line starts with a fixed header, then has `key=value` pairs:

```
CEF:0|vendor|product|version|event id|name|severity 0-10|src=... dhost=... duser=... act=...
```

In an interview, say what is true: "I have practised triage and written correlation rules in Wazuh, I know how the ideas map to
ArcSight, and I have not used ArcSight itself yet."
