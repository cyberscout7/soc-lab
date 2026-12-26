"""Lab commands. Run with: docker compose run --rm lab COMMAND NUMBER"""
import base64
import csv
import datetime as dt
import json
import os
import random
import ssl
import subprocess
import sys
import time
import urllib.request

import cef
import certs
import evidence
import replay
import shift
import sigma

USAGE = """usage: docker compose run --rm lab COMMAND [NUMBER]

  setup             prepare certificates and log files (once, before the first start)
  shift N           start practice shift N: sends about a minute of logs to the SIEM
  sources           show each log source and whether it has gone quiet
  cef N             write the alerts of the last hour to work/shift-N/alerts.cef (ArcSight format)
  grade N           mark the tickets in work/shift-N/tickets.csv
  evidence N        create disk image N for the forensics station
  grade-evidence N  mark work/evidence-N/answers.csv
  replay NAME       send a recorded real attack to the SIEM (no name: list them)
  rules             compile detections/sigma for Wazuh
  check-rules       check that the SIEM applies the rules exactly as the benchmark does
  benchmark PART    measure the rules: tune, test or fresh (downloads 0.2 to 0.3 GB, needs 4 GB of disk)
  tools             a shell with sleuthkit (fls, icat, istat) and file, in /work

N is any number; each gives a different set of cases, and the same number always gives the same set."""

LOGS = "/lab-logs"


def new_csv(path, header, rows=()):
    if os.path.exists(path):  # never overwrite the analyst's work
        return
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def open_up(folder):
    """The container runs as root; let the person at the keyboard edit the files."""
    os.chmod(folder, 0o777)
    for name in os.listdir(folder):
        if name != "original.sha256":
            os.chmod(os.path.join(folder, name), 0o666)


def run_shift(n):
    folder = f"/work/shift-{n}"
    os.makedirs(folder, exist_ok=True)
    with open(f"{folder}/handover.md", "w") as f:
        f.write(shift.handover(n))
    new_csv(f"{folder}/tickets.csv", shift.FIELDS)
    open_up(folder)
    events = shift.timeline(n)
    print(f"Read work/shift-{n}/handover.md now. Sending {len(events)} events; alerts appear as they arrive.")
    with open(f"{LOGS}/auth.log", "a") as auth, open(f"{LOGS}/events.json", "a") as js:
        for e in events:
            t = shift.now()
            if isinstance(e, tuple):
                auth.write(f"{t:%b} {t.day:2d} {t:%H:%M:%S} {e[1]} {e[2]}\n")
                auth.flush()
            else:
                js.write(json.dumps({"time": t.isoformat(timespec="seconds"), "shift": str(n), **e}) + "\n")
                js.flush()
            time.sleep(random.uniform(0.3, 0.7))
    print(f"Done. Write one ticket per host in work/shift-{n}/tickets.csv, then run: docker compose run --rm lab grade {n}")


def search(body):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # self-signed, inside the lab's own network
    login = base64.b64encode(b"admin:SecretPassword").decode()
    req = urllib.request.Request("https://wazuh.indexer:9200/wazuh-alerts-*/_search", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Basic {login}"})
    with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
        return json.load(r)["hits"]["hits"]


def queue(window):
    return [h["_source"] for h in search({"size": 5000, "sort": ["timestamp"], "query": {"bool": {"filter": [
        {"range": {"rule.level": {"gte": shift.QUEUE}}}, {"prefix": {"location": LOGS}}, {"range": {"timestamp": {"gte": window}}}],
        "must_not": [{"term": {"location": replay.LOG}}]}}})]


def export_cef(n):
    alerts = queue("now-1h")
    with open(f"/work/shift-{n}/alerts.cef", "w") as f:
        f.writelines(cef.line(a) + "\n" for a in alerts)
    print(f"Wrote {len(alerts)} alerts to work/shift-{n}/alerts.cef")


def sources():
    last, count = {}, {}
    with open(f"{LOGS}/events.json") as f:
        for text in f:
            e = json.loads(text)
            if e.get("act") == "heartbeat":
                last[e["lab_source"]] = dt.datetime.fromisoformat(e["time"])
                count[e["lab_source"]] = count.get(e["lab_source"], 0) + 1
    if not last:
        sys.exit("No logs yet. Start a shift first.")
    newest = max(last.values())
    print(f"{'SOURCE':10} {'CHECK-INS':>9}  LAST SEEN (UTC)      STATE")
    for s in shift.SOURCES:
        quiet = s not in last or (newest - last[s]).total_seconds() > 20
        print(f"{s:10} {count.get(s, 0):9}  {last[s].strftime('%Y-%m-%d %H:%M:%S') if s in last else 'never':19}  {'SILENT' if quiet else 'ok'}")


def verify(n):
    """Used to test the lab itself: did every case raise its alerts, and nothing else reach the queue?"""
    fired = {}
    for s in queue("now-30m"):
        host = s.get("data", {}).get("host") or s.get("predecoder", {}).get("hostname")
        fired.setdefault(host, set()).add(s["rule"]["id"])
    bad = 0
    cases = shift.build(n)
    for c in cases:
        missing = set(c.rules) - fired.get(c.host, set())
        bad += bool(missing)
        print("MISSING" if missing else "ok", c.host, c.verdict, "fired", sorted(fired.get(c.host, [])), "missing" if missing else "", sorted(missing) or "")
    extra = {h: sorted(v) for h, v in fired.items() if h and h not in {c.host for c in cases}}
    print("alerts on other hosts:", extra or "none")
    return bad == 0 and not extra


def make_evidence(n):
    folder = f"/work/evidence-{n}"
    os.makedirs(folder, exist_ok=True)
    if os.path.exists(f"{folder}/image.dd"):
        sys.exit(f"work/evidence-{n} already exists. Pick another number, or delete that folder to start again.")
    evidence.build(n, f"{folder}/image.dd")
    with open(f"{folder}/original.sha256", "w") as f:
        f.write(evidence.sha256(f"{folder}/image.dd"))
    new_csv(f"{folder}/answers.csv", ["question", "answer", "meaning"], [[q, "", m] for q, m in evidence.QUESTIONS.items()])
    open_up(folder)
    print(f"Created work/evidence-{n}/image.dd. Fill in answers.csv, then run: docker compose run --rm lab grade-evidence {n}")


def main(args):
    if args == ["setup"]:
        for name in ("auth.log", "events.json", "web-access.log", "windows.json"):  # the SIEM only watches files it finds at start
            open(f"{LOGS}/{name}", "a").close()
        return certs.create("/certs")
    if args == ["sources"]:
        return sources()
    if args == ["rules"]:
        rules = sigma.load()
        sigma.RULES.parent.joinpath("wazuh/windows_rules.xml").write_text(sigma.to_wazuh(rules))
        return print(f"Compiled {len(rules)} rules. Load them with: docker compose restart wazuh.manager")
    if args[:1] == ["check-rules"]:
        return 0 if replay.check(search, *args[1:]) else 1
    if args[:1] == ["replay"]:
        return replay.hunt(args[1] if len(args) > 1 else "")
    if args[:1] == ["benchmark"] and args[1:] in (["tune"], ["test"], ["fresh"]):
        return subprocess.call([sys.executable, "/lab/benchmark.py", args[1]])
    if args == ["tools"]:
        return subprocess.call(["sh"], cwd="/work")
    if len(args) != 2 or not args[1].isdigit():
        sys.exit(USAGE)
    cmd, n = args[0], int(args[1])
    if cmd == "shift":
        run_shift(n)
    elif cmd == "evidence":
        make_evidence(n)
    elif cmd == "cef":
        export_cef(n)
    elif cmd == "verify":
        return 0 if verify(n) else 1
    elif cmd in ("grade", "grade-evidence"):
        try:
            shift.grade(n, f"/work/shift-{n}/tickets.csv") if cmd == "grade" else evidence.grade(n, f"/work/evidence-{n}")
        except FileNotFoundError as e:
            sys.exit(f"{e.filename} does not exist yet. Start it first: docker compose run --rm lab {'shift' if cmd == 'grade' else 'evidence'} {n}")
    else:
        sys.exit(USAGE)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
