# How the rules were measured

![Results](../docs/results.svg)

## Method

1. 122 recordings of attack tools were split in two **by a hash of the file name**, before any rule existed.
2. Round 1: 36 rules were written while looking at the first half only, and [committed](https://github.com/cyberscout7/soc-lab/commit/f13854c).
   Then the second half was measured: **40 of 66 (61%)**.
3. Round 2: the misses were studied, 27 rules were added and 3 widened, and
   [committed](https://github.com/cyberscout7/soc-lab/commit/04a52c5). As the second half was no longer unseen, a new dataset by another
   author was measured: **95 of 278 (34%)**.
4. False alerts were counted on clean machines that no rule was tuned on: Windows 11 in round 1, Windows Server 2022 with Active Directory in
   round 2. The Windows 10 machine was used for tuning.

An attack counts as caught when at least one rule fires. That is generous: it does not say that the alert explains the attack. By the
stricter measure, *a rule fired whose ATT&CK technique is the one the publisher names*, round 1 scored 24 of 61 on the held-out half and round 2
scores 44 of 61 (seen by then).

## What the numbers say

- **91% on known attacks fell to 61% on new ones.** Rules fit what their author has seen. A figure without unseen data means little.
- **34% on the third set** has three causes. 38 of the 183 misses are in logs that no rule reads (BITS, Defender, RDP, SQL Server). Many others hold one
  to five events showing one rare trick, such as the many ways around User Account Control. The rest are plain gaps.
- **85 false alerts on servers, 72 from one rule:** `remote_thread` fires when Sysmon cannot name the source process, which was rare on workstations.
  It stays as it is here, so that the published numbers can be repeated. It is first in [the backlog](../docs/BACKLOG.md).

## Pitfalls avoided

- The researchers cleared the event log before most recordings. A rule for *log cleared* would have earned credit for that, so it earns none.
- The names of the held-out recordings had been listed before round 1; their contents had not been read.
- Many recordings come from the same few test machines, so the held-out half is less different from the tuning half than a real company would be.
- The recordings date from 2019 to 2023, and clean machines are quieter than used ones: expect more false alerts in real life.

- Technique numbers follow ATT&CK v18. Later versions split Defense Evasion into Stealth and Defense Impairment and renumbered some techniques
  (T1562.002 became T1685.001). Wazuh 4.14 and the recordings use the older numbers.

## Repeat it

```bash
docker compose run --rm lab benchmark fresh
```

`tune`, `test` or `fresh`; each prints every miss and false alert. The [benchmark workflow](../.github/workflows/benchmark.yml) runs all three and
fails if any number differs from the files here.

The verdicts come from a small Sigma engine in Python ([sigma.py](../lab/sigma.py)), because pushing 3.8 million events through the SIEM would be far slower.
It was checked against the SIEM: Wazuh judged 929 of 929 sample events the same way, with all 63 rules exercised. A smaller version of that check, 164
events, runs on every push.

Data, downloaded when needed and not stored here: [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets) (MIT),
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0) and [evtx-baseline](https://github.com/NextronSystems/evtx-baseline).
