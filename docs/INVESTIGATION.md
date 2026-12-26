# Worked example: a remote takeover in 22 seconds

What a finished investigation looks like. The events are a real recording of the Empire attack tool
([source](https://github.com/OTRF/Security-Datasets), MIT licence), made in a test network. Work through it yourself first:

```bash
docker compose run --rm lab replay psexec
```

![The alerts of this attack in the SIEM](psexec.png)

## Ticket

| | |
|---|---|
| **Verdict** | True positive |
| **Severity** | Critical: the attacker has SYSTEM on WORKSTATION6 |
| **Escalate** | Yes, to L2 at once |
| **Host, account** | WORKSTATION6, reached from 172.18.39.5 with the account `pgustavo` |

## Timeline (UTC, 20 September 2020)

| Time | Evidence | Meaning | ATT&CK |
|---|---|---|---|
| 16:16:56 | Security 4624, type 3: `pgustavo` from 172.18.39.5 | Login over the network with a valid account | T1078 |
| 16:16:56.569 | Sysmon 13 and System 7045: service `Updater` runs `%COMSPEC% /C start /b ... powershell -enc` | A service that starts a hidden, encoded shell. No real updater does this | T1543.003 |
| 16:16:56.597 | Sysmon 1: `services.exe` starts `cmd.exe` as SYSTEM | The service ran | T1569.002 |
| 16:16:56.620 | Sysmon 1: `cmd.exe` starts `powershell.exe -noP -sta -w 1 -enc` | The payload starts | T1059.001 |
| 16:17:00 | PowerShell 4104: script block that switches off script logging | The attacker hides the next steps | T1562.002 |
| 16:17:18.795 | Sysmon 1: `whoami.exe`, child of that PowerShell | A person, or a script, checks what they got | T1033 |

## Why it is not a false positive

- Administrators do install services remotely. They do not give them a Base64 command and a hidden window.
- The name `Updater` is meant to look harmless; the path is a shell, not a program.
- The chain service → cmd → PowerShell → whoami has no gap: each parent process is the one before.

## Sent to L2

> WORKSTATION6 is compromised as SYSTEM since 16:16:56 UTC through a remote service install by `pgustavo` from 172.18.39.5.
> Suggest: isolate WORKSTATION6 **and** 172.18.39.5, disable `pgustavo`, keep memory before any restart.
> Not known: how the attacker got the account, and whether other machines had a service `Updater`. Search for event 7045 with
> that name everywhere.

## What the SIEM missed

The network login raised no alert, which is right: it is ordinary by itself. The link between login and service was made by hand. A
correlation rule, *network login followed by a new service on the same host within ten seconds*, would do it: a good next rule to write.
