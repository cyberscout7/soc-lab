# The same detections in Splunk

[savedsearches.conf](../detections/splunk/savedsearches.conf) holds all 63 rules as Splunk searches, converted by
[Sigma's own tool](https://github.com/SigmaHQ/sigma-cli) with [build.sh](../detections/splunk/build.sh). For example, encoded PowerShell:

```
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image IN ("*\\powershell.exe", "*\\pwsh.exe")) (CommandLine IN ("* -enc *", "* -encodedcommand *", "* -ec *")) NOT ParentImage="*\\ccmexec.exe"
```

**Status: converted, not yet run in a Splunk server.** They expect the sources that Splunk's Windows add-on uses; adjust `source` to your own.

To try one: install Splunk Enterprise (the licence is between you and Splunk), send it Sysmon and Security logs, and paste a search. To alert on it, use
*Save As → Alert*. To load all, copy the file to `etc/apps/search/local/`; nothing runs on a schedule until you turn that on.

## From a search to an answer

The converted searches find single events. An analyst then needs context:

| Question | Add |
|---|---|
| Which hosts, how often? | `\| stats count min(_time) max(_time) by host` |
| Is it rare? | `\| stats dc(host) as hosts by CommandLine \| where hosts < 3` |
| What happened around it? | `host=WORKSTATION6 earliest=-5m latest=+5m \| table _time EventCode Image CommandLine \| sort _time` |
| Did a login follow the guesses? | `\| stats count(eval(EventCode=4625)) as failed count(eval(EventCode=4624)) as ok by src_ip \| where failed > 10 AND ok > 0` |
