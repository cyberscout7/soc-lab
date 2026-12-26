"""Measure the detection rules on recordings of real attacks and on normal Windows activity.

  python benchmark.py tune      the half used to write the rules, and a normal Windows 10 machine
  python benchmark.py test      the half kept aside, and a normal Windows 11 machine

Data (downloaded, never stored in this repository):
  attacks  OTRF Security Datasets, MIT licence: recordings of attack tools running in a test network
  normal   NextronSystems evtx-baseline: logs of clean machines in ordinary use
"""
import collections
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import yaml

import sigma

DATA = Path(os.environ.get("BENCHMARK_DATA", "/work/benchmark"))
OTRF = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
BASE = "https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/"
NORMAL = {"tune": ("win10-client.tgz", "d48f1b328d48db6c6dfaa9b6e232dbb454d93e833c6e1248efc0faf690b6808e"),
          "test": ("win11-client.tgz", "6caab8391ac3cf7135e2fd5f545c7b116a2b445ec061f83d05873f8081ff0202")}
CHANNELS = {"microsoft-windows-sysmon/operational": "Sysmon", "security": "Security", "system": "System",
            "microsoft-windows-powershell/operational": "PowerShell"}
# The researchers cleared the event log before recording. That is their housekeeping, not the attack, so it earns nothing.
NO_CREDIT = {"event_log_cleared"}
RULES = None


def download():
    DATA.mkdir(parents=True, exist_ok=True)
    repo = DATA / "attacks"
    if not (repo / "datasets").exists():
        git = ["git", "-C", str(repo)]
        repo.mkdir(exist_ok=True)
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "sparse-checkout", "set", "--no-cone", "/datasets/atomic/windows/**/host/*",
                        "/datasets/atomic/_metadata/*"], check=True)
        subprocess.run([*git, "fetch", "-q", "--depth", "1", "--filter=blob:none",
                        "https://github.com/OTRF/Security-Datasets", OTRF], check=True)
        subprocess.run([*git, "remote", "add", "origin", "https://github.com/OTRF/Security-Datasets"], check=False)
        subprocess.run([*git, "config", "remote.origin.promisor", "true"], check=True)
        subprocess.run([*git, "checkout", "-q", OTRF], check=True)


def normal_log(part):
    name, digest = NORMAL[part]
    path = DATA / name
    if not path.exists():
        urllib.request.urlretrieve(BASE + name, path)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise SystemExit(f"{path} is not the expected file; delete it and try again")
    return path


def in_half(name, part):
    """Decided by the file name alone, before any rule was written."""
    return int(hashlib.sha256(name.encode()).hexdigest(), 16) % 2 == (0 if part == "tune" else 1)


def flat(raw):
    """One event as a flat dictionary, whichever way it was recorded. None if no rule reads its channel."""
    data = raw.get("event_data") or raw
    channel = CHANNELS.get(str(raw.get("Channel") or raw.get("log_name") or "").lower())
    number = raw.get("EventID") or raw.get("event_id")
    if not channel or not number:
        return None
    event = {k: str(v) for k, v in data.items() if v is not None and not isinstance(v, (dict, list))}
    event.update(Channel=channel, EventID=str(number),
                 Computer=str(raw.get("Hostname") or raw.get("computer_name") or raw.get("Computer") or "?"))
    if channel == "Security" and event["EventID"] == "4688":            # the same facts as Sysmon event 1, other names
        event.setdefault("Image", event.get("NewProcessName", ""))
        event.setdefault("ParentImage", event.get("ParentProcessName", ""))
    return event


def recorded(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if name.endswith(".json") and not name.startswith("__MACOSX"):
                    with z.open(name) as f:
                        yield from f
    else:
        with tarfile.open(path) as t:
            for member in t:
                if member.isfile() and member.name.endswith(".json"):
                    yield from t.extractfile(member)


def start(folder):
    global RULES
    RULES = sigma.load(folder)


def scan_attack(path):
    count, unreadable, hits, sample = 0, 0, collections.Counter(), {}
    for line in recorded(path):
        count += 1
        try:
            event = flat(json.loads(line))
        except ValueError:
            unreadable += 1
            continue
        for rule in RULES if event else ():
            if rule.matches(event):
                hits[rule.name] += 1
                sample.setdefault(rule.name, event)
    return str(path), count, unreadable, dict(hits), sample


def scan_normal(args):
    from evtx import PyEvtxParser
    path, member = args
    target = DATA / "normal" / path.stem / Path(member).name
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(path) as t, open(target, "wb") as out:
            source = t.extractfile(member)
            while block := source.read(1 << 20):
                out.write(block)
    count, hits, sample, days = 0, collections.Counter(), {}, set()
    for record in PyEvtxParser(str(target), number_of_threads=2).records_json():
        count += 1
        body = json.loads(record["data"])["Event"]
        system = body["System"]
        number = system["EventID"]
        raw = dict(body.get("EventData") or {}, Channel=system["Channel"], Computer=system["Computer"],
                   EventID=number["#text"] if isinstance(number, dict) else number)
        days.add(system["TimeCreated"]["#attributes"]["SystemTime"][:10])
        event = flat(raw)
        for rule in RULES if event else ():
            if rule.matches(event):
                hits[rule.name] += 1
                sample.setdefault(rule.name, []).append(event)
    return member, count, dict(hits), sample, sorted(days)


def techniques():
    """ATT&CK techniques and title of every recording, from the publisher's own description."""
    table = {}
    for path in (DATA / "attacks/datasets/atomic/_metadata").glob("*.yaml"):
        doc = yaml.safe_load(path.read_text())
        ids = {str(m["technique"]) + (f".{m['sub-technique']}" if m.get("sub-technique") else "")
               for m in doc.get("attack_mappings") or []}
        for f in doc.get("files") or []:
            table[f["link"].rsplit("/", 1)[-1]] = (doc["title"], sorted(ids))
    return table


def family(ids):
    return {i.split(".")[0] for i in ids}


def run(part, folder=sigma.RULES):
    download()
    rules = {r.name: r for r in sigma.load(folder)}
    files = sorted(p for p in (DATA / "attacks/datasets/atomic/windows").glob("*/host/*") if in_half(p.name, part))
    normal = normal_log(part)
    wanted = ("Sysmon%4Operational.evtx", "/Security.evtx", "/System.evtx", "-PowerShell%4Operational.evtx")
    with tarfile.open(normal) as t:
        members = [n for n in t.getnames() if n.endswith(wanted)]
    with ProcessPoolExecutor(min(4, os.cpu_count()), initializer=start, initargs=(folder,)) as pool:
        clean = [pool.submit(scan_normal, (normal, m)) for m in members]
        attacks = list(pool.map(scan_attack, sorted(files, key=lambda p: -p.stat().st_size)))
        clean = [c.result() for c in clean]
    names = techniques()
    rows, samples = [], []
    for path, count, unreadable, hits, sample in sorted(attacks):
        title, ids = names.get(Path(path).name, (Path(path).name.split(".")[0], []))
        hits = {h: n for h, n in hits.items() if h not in NO_CREDIT}
        fired = {t for h in hits for t in rules[h].techniques}
        rows.append({"file": Path(path).name, "tactic": Path(path).parts[-3], "title": title, "techniques": ids,
                     "events": count, "unreadable": unreadable, "rules": hits, "detected": bool(hits),
                     "technique_match": bool(family(ids) & family(fired))})
        samples += [e for e in sample.values()]
    noise = collections.Counter()
    for _, _, hits, _, _ in clean:
        noise.update(hits)
    result = {
        "part": part, "rules": len(rules), "recordings": len(rows), "attack_events": sum(r["events"] for r in rows),
        "detected": sum(r["detected"] for r in rows), "labelled": sum(bool(r["techniques"]) for r in rows),
        "technique_match": sum(r["technique_match"] for r in rows),
        "normal_events": sum(c[1] for c in clean), "normal_days": len({d for c in clean for d in c[4]}),
        "false_alerts": sum(noise.values()), "false_alerts_by_rule": dict(noise.most_common()), "rows": rows}
    return result, samples, [e for c in clean for es in c[3].values() for e in es]


def main():
    part = sys.argv[1]
    result, _, false = run(part)
    out = Path(os.environ.get("BENCHMARK_OUT", "/work")) / f"benchmark-{part}.json"
    out.write_text(json.dumps(result, indent=1) + "\n")
    print(f"{result['detected']} of {result['recordings']} attacks raised an alert, "
          f"{result['technique_match']} of the {result['labelled']} with a published ATT&CK technique matched it")
    print(f"{result['false_alerts']} alerts in {result['normal_events']:,} events of normal activity over "
          f"{result['normal_days']} days: {result['false_alerts_by_rule']}")
    for row in result["rows"]:
        if not row["technique_match"]:
            print("  missed" if not row["detected"] else "  other ", row["file"], row["techniques"], *row["rules"])
    for event in false[:40]:
        print("  false:", {k: v[:160] for k, v in event.items() if k in ("Image", "SourceImage", "ParentImage", "CommandLine", "TargetObject", "Details", "GrantedAccess", "Destination", "ImagePath")})


if __name__ == "__main__":
    main()
