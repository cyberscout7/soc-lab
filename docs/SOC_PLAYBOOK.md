# SOC station: work a shift

1. `docker compose run --rm lab shift 1`, and read `work/shift-1/handover.md` and [COMPANY.md](COMPANY.md).
2. Open <https://localhost:8443> (`admin` / `SecretPassword`; the browser warns because the certificate is
   the lab's own). Go to **Threat Hunting → Events** and filter `rule.level >= 7`. That is your queue: ten cases
   on ten hosts.
3. For each, search `data.host: <host>` without the level filter to see what happened before and after. For SSH use
   `predecoder.hostname: <host>`.
4. Write one line per host in `work/shift-1/tickets.csv`.
5. `docker compose run --rm lab sources`. Has a log source gone quiet? A silent source is an incident too: you are blind there.
6. `docker compose run --rm lab grade 1`. Read why for every case, including those you got right.

Run one shift at a time. Any number gives a new shift. Aim for 9 of 10 on three shifts in a row.

## Ticket columns

| Column | Write |
|---|---|
| `host` | exactly as in the alert |
| `verdict` | `tp`: something malicious happened, even if it was blocked. `fp`: nothing malicious happened |
| `severity` | `low`, `medium`, `high`, `critical` |
| `escalate` | `yes` or `no`: does L2 need to act now? |
| `technique` | MITRE ATT&CK id, for practice; not graded |
| `summary` | who, what, when, evidence, what you did. L2 should not need to repeat your work |

## Severity and response time

| Severity | Means | Escalate within |
|---|---|---|
| critical | the attacker got in, or damage is under way | 15 minutes |
| high | likely compromise of one account or machine | 30 minutes |
| medium | real attack, stopped or not yet successful | no escalation; same shift |
| low | blocked noise, or a false positive | no escalation; record and close |

## Questions for each type of alert

- **SSH guessing:** did any login succeed afterwards, from the same address? Is the source ours?
- **Encoded PowerShell:** what started it? Decode it (it is Base64 of UTF-16LE text). Did it connect anywhere?
- **Bad domain:** once, or again and again? Is this machine supposed to do that?
- **Impossible travel:** is the address one of ours? Were there denied MFA prompts first?
- **New administrator:** does a change match the person, the account **and** the server?
- **Shadow copies deleted:** which program did it, one copy or all, and are files being renamed?
- **Malware:** quarantined or not? Look the hash up. What ran next?
- **SQL injection:** blocked or allowed? How big were the responses?
- **Phishing:** did the user open the link? A POST means a form was sent.
- **Port scan:** was everything denied? Did the server connect back out?

## Checking addresses, domains and hashes

Look them up on [VirusTotal](https://www.virustotal.com), [AbuseIPDB](https://www.abuseipdb.com) and
[URLhaus](https://urlhaus.abuse.ch). Most here are reserved for documentation and will show nothing, which is itself a
lesson: "no result" does not mean "safe". One hash is real and worth looking up. Never upload a company's file to a public
service: search by hash.
