# SOC Lab

[![CI](https://github.com/cyberscout7/soc-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberscout7/soc-lab/actions/workflows/ci.yml)
[![Benchmark](https://github.com/cyberscout7/soc-lab/actions/workflows/benchmark.yml/badge.svg)](https://github.com/cyberscout7/soc-lab/actions/workflows/benchmark.yml)

**A security operations centre on one computer: 63 detection rules in a real SIEM, measured on 400 recordings of real attack techniques, with graded
practice in alert triage, web attack and disk forensics.**

| 63 rules | 58 ATT&CK techniques | 61% → 89% | 929 of 929 | 7 |
|:---:|:---:|:---:|:---:|:---:|
| in Sigma, compiled to Wazuh and Splunk | covered by at least one rule (ATT&CK v18) | of the same 66 attacks caught, before and after studying the misses | test events judged by Wazuh as the benchmark predicted | false alerts in 1.7 million events of a normal Windows 11 machine |

On a new dataset by another author the rules caught **34%**, and on Active Directory servers they raised 85 false alerts, 72 from one rule. Those numbers
are here on purpose: [how it was measured, and what it means](results/README.md).

## Architecture

![Architecture](docs/architecture.svg)

## Results

![Share of recorded attacks that raised an alert](docs/results.svg)

Every number can be repeated with one command, and [a workflow](.github/workflows/benchmark.yml) fails if any of them changes.
See [all 63 rules with their hits and false alerts](docs/DETECTIONS.md) and [the known gaps](docs/BACKLOG.md).

## A real attack, caught

![Alerts of the PsExec-style attack](docs/psexec.png)

A recording of the Empire tool taking over a workstation in 22 seconds. [Read the investigation](docs/INVESTIGATION.md): ticket, timeline,
ATT&CK mapping, what went to L2, and what the SIEM missed.

## How a detection is made

```mermaid
flowchart LR
    A[Study an attack<br/>recording] --> B[Write a<br/>Sigma rule]
    B --> C{Catches it?}
    C -- no --> B
    C -- yes --> D{False alerts on<br/>normal logs?}
    D -- too many --> B
    D -- few --> E[Compile to<br/>Wazuh and Splunk]
    E --> F[CI checks it in<br/>the real SIEM]
    F --> G[Measure on<br/>unseen attacks]
    G -- misses --> A
    G ~~~ Z["&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;"]
    style Z fill:none,stroke:none
```

## How an alert is worked

```mermaid
flowchart LR
    A[Alert in queue] --> B[Look at events<br/>before and after]
    B --> C[Check address, domain, hash,<br/>handbook and changes]
    C --> D{Malicious?}
    D -- no --> E[False positive:<br/>record why, close]
    D -- yes --> F{Attacker got in?}
    F -- no --> G[Medium: ticket,<br/>same shift]
    F -- yes --> H[High or critical: ticket,<br/>L2 within 15 to 30 minutes]
    G ~~~ Z["&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;"]
    style Z fill:none,stroke:none
```

## Stations

| Station | What you do | Guide |
|---|---|---|
| **SOC / SIEM** | Triage ten alerts per shift, write tickets, escalate, spot a silent log source. Your work is graded | [Playbook](docs/SOC_PLAYBOOK.md) |
| **Threat hunting** | Replay six recorded attacks into the SIEM and rebuild what happened | [Example](docs/INVESTIGATION.md) |
| **Detection engineering** | Pick a gap, write the rule, measure what it catches and what it costs | [Backlog](docs/BACKLOG.md) |
| **VAPT** | Attack a vulnerable shop, then find your own attack in the SIEM | [VAPT](docs/VAPT.md) |
| **Forensics** | Hash a disk image, recover a deleted file, find persistence and a disguised file | [Forensics](docs/FORENSICS.md) |
| **ArcSight, Splunk** | How the ideas map to ArcSight ESM, with CEF export; all rules as Splunk searches | [ArcSight](docs/ARCSIGHT.md), [Splunk](docs/SPLUNK.md) |

In a shift **the alert never gives the answer away.** The same rule fires for ransomware deleting backups and for the backup team freeing
space. You decide from the events around it, the [company handbook](docs/COMPANY.md) and the handover, where some approved changes *nearly* match.

![Alert queue of a shift](docs/queue.png)

## Tech stack

| Layer | Used |
|---|---|
| SIEM | Wazuh 4.14: manager, OpenSearch indexer, dashboard |
| Detection | Sigma, MITRE ATT&CK, Wazuh XML rules with correlation and watch lists, Splunk SPL |
| Logs | Sysmon, Windows Security, System and PowerShell, Linux SSH, nginx; simulated EDR, VPN, DNS, mail, firewall, IDS and WAF |
| VAPT | OWASP Juice Shop, Nmap, Burp Suite |
| Forensics | The Sleuth Kit, ext2 disk images |
| Engineering | Python, Docker Compose, GitHub Actions |

## Start it

Needs Docker with about 6 GB of memory free and 10 GB of disk. On Linux, or inside WSL on Windows, run this first:

```bash
sudo sysctl -w vm.max_map_count=262144
```

Prepare it, once:

```bash
docker compose run --rm lab setup
```

Start it; the first time downloads about 3 GB:

```bash
docker compose up -d
```

Replay a real attack, after about a minute:

```bash
docker compose run --rm lab replay psexec
```

Begin shift 1:

```bash
docker compose run --rm lab shift 1
```

Open <https://localhost:8443> and sign in with `admin` / `SecretPassword`. Stop with `docker compose down`; add `-v` to erase everything.

## Limits

- Shifts use generated logs in simplified JSON. The hunts and the benchmark use real recordings, made in test networks.
- The benchmark covers Windows. Linux and web rules are tested by the shifts only.
- The Splunk searches are converted by Sigma's tool and have not been run in a Splunk server.
- Real queues are bigger, messier and mostly false positives.
- Antivirus may react to `lab/samples`, which holds single log lines that mention attack tools. They are text, and long commands are cut.
- Passwords are public. The lab listens on this computer only; keep it that way, above all the vulnerable shop.

Based on configuration from [wazuh-docker](https://github.com/wazuh/wazuh-docker) (GPLv2), so this repository uses the same licence.
Not affiliated with Wazuh, Splunk, OWASP or OpenText.
