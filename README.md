# SOC Lab

A small security operations centre that runs on one computer: a real SIEM, realistic attacks hidden among harmless look-alikes,
a vulnerable website to test and a disk to examine. Your work is marked.

![Alert queue in the SIEM](docs/queue.png)

**Wazuh 4.14 SIEM · MITRE ATT&CK · OWASP Juice Shop · The Sleuth Kit · CEF export · Python · Docker**

| Station | What you do | Guide |
|---|---|---|
| **SOC / SIEM** | Triage ten alerts per shift, write tickets, escalate, spot a silent log source | [Playbook](docs/SOC_PLAYBOOK.md) |
| **VAPT** | Attack a vulnerable shop, then look for your own attack in the SIEM and write the rule that was missing | [VAPT](docs/VAPT.md) |
| **Forensics** | Hash a disk image, recover a deleted file, find persistence and a disguised file | [Forensics](docs/FORENSICS.md) |
| **ArcSight** | How each idea maps to ArcSight ESM; export alerts in its CEF format | [ArcSight](docs/ARCSIGHT.md) |

## What it detects

Twelve custom rules, on top of those that ship with Wazuh:

| Log source | Detection | ATT&CK |
|---|---|---|
| EDR | Encoded PowerShell · shadow copies deleted · malware found | T1059.001 · T1490 · T1204.002 |
| Windows | New member of Administrators | T1098 |
| VPN | Impossible travel · repeated MFA prompts denied | T1078 · T1621 |
| DNS | Known bad domain, from a watch list | T1071.004 |
| Mail | Phishing delivered | T1566.002 |
| Firewall, IDS | Port scan · exploit attempt | T1046 · T1210 |
| WAF, web server | Repeated SQL injection · UNION SELECT that succeeded | T1190 |
| Linux | SSH password guessing, and guessing that ends in a login (Wazuh's own rules) | T1110 |

**The alert never gives the answer away.** The same rule fires for ransomware deleting backups and for the backup team freeing
space. You decide from the events around it, the [company handbook](docs/COMPANY.md) and the shift handover, where some approved
changes *nearly* match. Every shift number gives a different mix, with 3 to 5 false positives in ten.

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

Begin shift 1, after about a minute:

```bash
docker compose run --rm lab shift 1
```

Open <https://localhost:8443> and sign in with `admin` / `SecretPassword`. Stop with `docker compose down`; add `-v` to erase everything.

## How it works

```
 shift generator ─▶ auth.log, events.json ─┐
                                           ├─▶ Wazuh manager ─▶ indexer ─▶ dashboard ─▶ you ─▶ tickets.csv ─▶ grade
 you ─▶ Juice Shop ─▶ web-access.log ──────┘    rules, watch list
```

[CI](.github/workflows/ci.yml) starts the complete SIEM, runs a shift and fails if any of the ten cases does not raise its alerts or
if ordinary activity reaches the queue.

## Limits

- The logs are generated, not taken from real attacks, and are simplified JSON rather than each vendor's own format.
- Real queues are bigger, messier and mostly false positives.
- Passwords are public. The lab listens on this computer only; keep it that way, above all the vulnerable shop.

Based on configuration from [wazuh-docker](https://github.com/wazuh/wazuh-docker) (GPLv2), so this repository uses the same licence.
Not affiliated with Wazuh, OWASP or OpenText.
