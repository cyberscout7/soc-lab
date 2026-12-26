"""Send recorded Windows events to the SIEM, and check that it judges them exactly as the benchmark does."""
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

import benchmark
import sigma

LOG = "/lab-logs/windows.json"
SAMPLES = Path(__file__).with_name("samples") / "windows.jsonl"
URL = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{benchmark.OTRF}/datasets/atomic/windows/"
# Good first hunts: name -> recording
HUNTS = {
    "ntds-theft": "credential_access/host/cmd_dumping_ntds_dit_file_volume_shadow_copy.zip",
    "lsass-dump": "credential_access/host/psh_lsass_memory_dump_comsvcs.zip",
    "script-launcher": "execution/host/empire_launcher_vbs.zip",
    "psexec": "lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip",
    "msbuild-wmi": "lateral_movement/host/empire_msbuild_dcerpc_wmi_smb.zip",
    "exchange-webshell": "persistence/host/proxylogon_ssrf_rce_poc.zip",
}


def slim(event):
    """Only what Windows wrote, with long values cut because Wazuh reads lines up to 64 KB.

    Names that start in lower case (host, port, tags) were added by the collector that made the recording. One of them,
    port, breaks the SIEM's index: the alert is raised, but never appears in the dashboard."""
    return {k: v[:6000] for k, v in event.items() if k[0].isupper() and k != "Message"}


def send(events, run):
    with open(LOG, "a") as f:
        for i, event in enumerate(events):
            f.write(json.dumps({"soc_log": "windows", "lab_id": f"{run}-{i}", **{sigma.WAZUH_NAMES.get(k, k): v for k, v in event.items()}}) + "\n")
            if i % 200 == 199:              # do not outrun the SIEM's input queue
                f.flush()
                time.sleep(0.5)


def hunt(name):
    if name not in HUNTS:
        raise SystemExit("usage: replay NAME, where NAME is one of: " + ", ".join(HUNTS))
    path = Path("/tmp") / HUNTS[name].rsplit("/", 1)[-1]
    urllib.request.urlretrieve(URL + urllib.parse.quote(HUNTS[name]), path)
    wanted = {(c, i) for r in sigma.load() for c, ids in r.events for i in ids or ()} - {("Sysmon", 12)}
    quiet = {"4656", "4658", "4663", "4690", "4703", "5156", "5158", "5447"}          # bulk that would bury the rest
    events = [e for e in map(benchmark.flat, benchmark.lines(path, [0])) if e and
              ((e["Channel"], int(e["EventID"])) in wanted or e["Channel"] in ("Security", "System") and e["EventID"] not in quiet)]
    run = f"{name}-{int(time.time())}"
    send(map(slim, events), run)
    print(f"Sent {len(events)} recorded events. In Threat Hunting, search:  data.lab_id: {run}*")


def check(search, samples=SAMPLES):
    """Every sample event must raise an alert from one of the rules the benchmark says it matches, and no others."""
    rules = sigma.load()
    events = [slim(json.loads(line)) for line in Path(samples).read_text().splitlines()]
    expected = [{r.number for r in rules if r.matches(e)} for e in events]
    run = f"check-{int(time.time())}"
    send(events, run)
    got = {}
    for _ in range(12):
        time.sleep(5)
        before = len(got)
        hits = search({"size": 9000, "query": {"prefix": {"data.lab_id": run}}})
        got = {int(h["_source"]["data"]["lab_id"].rsplit("-", 1)[1]): int(h["_source"]["rule"]["id"]) for h in hits}
        if got and len(got) == before:
            break
    wrong = 0
    for i, want in enumerate(expected):
        rule = got.get(i)
        family = rule - (rule - sigma.FIRST_ID) % 20 if rule else None        # one Sigma rule can become several in Wazuh
        if (family in want) != bool(want) or (rule and not want):
            wrong += 1
            print("DIFFERENT", i, events[i]["Channel"], events[i]["EventID"], "Wazuh:", rule, "benchmark:", sorted(want))
    seen = set().union(*expected)
    print(f"{len(events) - wrong} of {len(events)} events judged the same by Wazuh; "
          f"{sum(map(bool, expected))} of them attacks, covering {len(seen)} of {len(rules)} rules")
    return wrong == 0
