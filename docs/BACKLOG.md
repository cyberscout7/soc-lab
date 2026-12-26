# Detection backlog

Real gaps, found by the benchmark. Each is a good exercise: write the rule, run `lab rules`, measure it, and note what it costs in false alerts.

| # | Gap | Hint |
|---|---|---|
| 1 | `remote_thread` raises 72 false alerts on servers | The source is `<unknown process>`. Filter it, or lower the severity? What would you lose? |
| 2 | Port forwarding with netsh | `portproxy` in the command, or under `Services\PortProxy` in the registry |
| 3 | System event log cleared | Event 104 in the System log |
| 4 | UAC switched off | `EnableLUA` set to 0 |
| 5 | PowerShell logging switched off | `ScriptBlockLogging` in the registry |
| 6 | Winlogon shell or startup folder replaced | `Winlogon\Shell`, `User Shell Folders` |
| 7 | WinRM shell from `winrs` | Parent process `winrshost.exe` |
| 8 | Password spraying | Many 4771 or 4625 events, one address, many accounts: needs a correlation rule |
| 9 | Login followed by a new service | See the [worked example](INVESTIGATION.md) |
| 10 | BITS, Defender and RDP logs | Not read by any rule yet |

To add a rule: copy a file in `detections/sigma`, give it a new `id` and the next free `wazuh_id` (steps of 20), then:

```bash
docker compose run --rm lab rules
```

```bash
docker compose restart wazuh.manager
```

```bash
docker compose run --rm lab benchmark tune
```

The unit tests need one example event for each rule: add it to `MADE_UP` in `lab/test_lab.py`. Also run `detections/splunk/build.sh` and `python lab/figures.py`,
or CI will point out that those files are out of date.
