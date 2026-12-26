"""Measure the detection rules on recordings of real attacks and on normal Windows activity.

  python benchmark.py tune      the half used to write the rules, and a normal Windows 10 machine
  python benchmark.py test      the half kept aside, and a normal Windows 11 machine
  python benchmark.py fresh     recordings by another author, and normal Windows servers with Active Directory

Data (downloaded, never stored in this repository):
  attacks  OTRF Security Datasets, MIT licence: recordings of attack tools running in a test network
  fresh    sbousseaden EVTX-ATTACK-SAMPLES, GPL-3.0
  normal   NextronSystems evtx-baseline: logs of clean machines in ordinary use
"""
import collections
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import time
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
          "test": ("win11-client.tgz", "6caab8391ac3cf7135e2fd5f545c7b116a2b445ec061f83d05873f8081ff0202"),
          "fresh": ("win2022-ad.tgz", "dde89557c8dd19756d1fb4797f566aaa94509847c2740968bf04b5bea0b34ec1")}
SAMPLES = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
CHANNELS = {"microsoft-windows-sysmon/operational": "Sysmon", "security": "Security", "system": "System",
            "microsoft-windows-powershell/operational": "PowerShell"}
# The researchers cleared the event log before recording. That is their housekeeping, not the attack, so it earns nothing.
NO_CREDIT = {"event_log_cleared"}
RULES = None


def checkout(folder, url, commit, only=()):
    if (folder / ".done").exists():
        return
    folder.mkdir(parents=True, exist_ok=True)
    git = ["git", "-C", str(folder)]
    steps = [["init", "-q"], ["config", "remote.origin.url", url], ["config", "remote.origin.promisor", "true"]]
    if only:
        steps.append(["sparse-checkout", "set", "--no-cone", *only])
    steps += [["fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit], ["checkout", "-q", commit]]
    for step in steps:
        subprocess.run([*git, *step], check=True)
    (folder / ".done").touch()


def recordings(part):
    if part == "fresh":
        folder = DATA / "samples"
        checkout(folder, "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES", SAMPLES)
        return sorted(folder.rglob("*.evtx"))
    checkout(DATA / "attacks", "https://github.com/OTRF/Security-Datasets", OTRF,
             ("/datasets/atomic/windows/**/host/*", "/datasets/atomic/_metadata/*"))
    return sorted(p for p in (DATA / "attacks/datasets/atomic/windows").glob("*/host/*") if in_half(p.name, part))


def fetch(url, path, tries=5):
    """Download, and try again if the server is busy. A partial file never takes the final name."""
    part = Path(f"{path}.part")
    for attempt in range(1, tries + 1):
        try:
            urllib.request.urlretrieve(url, part)
            return part.replace(path)
        except OSError as error:                    # includes every URL and HTTP error
            if attempt == tries or getattr(error, "code", 500) in (403, 404):
                raise SystemExit(f"Could not download {url}: {error}")
            time.sleep(3 * attempt)


def normal_log(part):
    name, digest = NORMAL[part]
    path = DATA / name
    if not path.exists():
        fetch(BASE + name, path)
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
    if path.suffix == ".json":
        with open(path, "rb") as f:
            yield from f
    elif zipfile.is_zipfile(path):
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
    count, bad, hits, sample = 0, [0], collections.Counter(), {}
    for raw in evtx(path, bad) if path.suffix == ".evtx" else lines(path, bad):
        count += 1
        event = flat(raw)
        for rule in RULES if event else ():
            if rule.matches(event):
                hits[rule.name] += 1
                sample.setdefault(rule.name, event)
    return str(path), count, bad[0], dict(hits), sample


def lines(path, bad):
    for line in recorded(path):
        try:
            yield json.loads(line)
        except ValueError:
            bad[0] += 1


def evtx(path, bad, days=None):
    from evtx import PyEvtxParser
    for record in readable(iter(PyEvtxParser(str(path), number_of_threads=2).records_json()), bad):
        body = json.loads(record["data"])["Event"]
        system, number = body["System"], body["System"]["EventID"]
        if days is not None:
            days.add(system["TimeCreated"]["#attributes"]["SystemTime"][:10])
        yield dict(body.get("EventData") or {}, Channel=system["Channel"], Computer=system["Computer"],
                   EventID=number["#text"] if isinstance(number, dict) else number)


def readable(records, bad):
    """Skip damaged records, and count them."""
    while True:
        try:
            yield next(records)
        except StopIteration:
            return
        except RuntimeError:
            bad[0] += 1


def scan_normal(args):
    path, member = args
    target = DATA / "normal" / path.stem / member
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(path) as t, open(target, "wb") as out:
            source = t.extractfile(member)
            while block := source.read(1 << 20):
                out.write(block)
    count, hits, sample, days, bad = 0, collections.Counter(), {}, set(), [0]
    for raw in evtx(target, bad, days):
        count += 1
        event = flat(raw)
        for rule in RULES if event else ():
            if rule.matches(event):
                hits[rule.name] += 1
                sample.setdefault(rule.name, []).append(event)
    return member, count, dict(hits), sample, sorted(days), bad[0]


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
    rules = {r.name: r for r in sigma.load(folder)}
    files = recordings(part)
    normal = normal_log(part)
    wanted = ("Sysmon%4Operational.evtx", "/Security.evtx", "/System.evtx", "-PowerShell%4Operational.evtx")
    with tarfile.open(normal) as t:
        members = [n for n in t.getnames() if n.endswith(wanted)]
    with ProcessPoolExecutor(min(4, os.cpu_count()), initializer=start, initargs=(folder,)) as pool:
        clean = [pool.submit(scan_normal, (normal, m)) for m in members]
        attacks = list(pool.map(scan_attack, sorted(files, key=lambda p: -p.stat().st_size)))
        clean = [c.result() for c in clean]
    names = {} if part == "fresh" else techniques()
    rows, samples = [], []
    for path, count, unreadable, hits, sample in sorted(attacks):
        title, ids = names.get(Path(path).name, (Path(path).name.split(".")[0], []))
        hits = {h: n for h, n in hits.items() if h not in NO_CREDIT}
        fired = {t for h in hits for t in rules[h].techniques}
        rows.append({"file": Path(path).name, "tactic": Path(path).parts[-2 if part == "fresh" else -3], "title": title, "techniques": ids,
                     "events": count, "unreadable": unreadable, "rules": hits, "detected": bool(hits),
                     "technique_match": bool(family(ids) & family(fired))})
        samples += [e for e in sample.values()]
    noise = collections.Counter()
    for _, _, hits, _, _, _ in clean:
        noise.update(hits)
    result = {
        "part": part, "rules": len(rules), "recordings": len(rows), "attack_events": sum(r["events"] for r in rows),
        "detected": sum(r["detected"] for r in rows), "labelled": sum(bool(r["techniques"]) for r in rows),
        "technique_match": sum(r["technique_match"] for r in rows),
        "normal_events": sum(c[1] for c in clean), "normal_unreadable": sum(c[5] for c in clean),
        "normal_days": len({d for c in clean for d in c[4]}),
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
