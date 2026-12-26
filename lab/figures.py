"""Draw docs/architecture.svg and docs/results.svg. The numbers come from results/ and detections/, never typed here."""
import json
from html import escape
from pathlib import Path

import sigma

ROOT = Path(__file__).resolve().parent.parent
INK, SOFT, LINE, BLUE, GREY = "#191919", "#5f5f5f", "#d9d9d9", "#257de0", "#a9b4c0"


def text(x, y, s, size=13, color=INK, weight=400, anchor="start"):
    return f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" text-anchor="{anchor}">{escape(s)}</text>'


def page(w, h, title, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" '
            f'aria-label="{escape(title)}" font-family="Inter,Segoe UI,Helvetica,Arial,sans-serif">'
            '<defs><marker id="a" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto">'
            f'<path d="M0 0L8 4L0 8z" fill="{SOFT}"/></marker></defs>'
            f'<rect width="{w}" height="{h}" rx="12" fill="#fff"/>' + "".join(body) + "</svg>\n")


def box(x, y, w, h, title, lines, strong=False):
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{"#eaf3fd" if strong else "#fff"}" '
           f'stroke="{BLUE if strong else "#b9c2cc"}" stroke-width="1.5"/>', text(x + 14, y + 25, title, 14.5, weight=650)]
    return "".join(out + [text(x + 14, y + 46 + 18 * i, s, 12.5, SOFT) for i, s in enumerate(lines)])


def arrow(points, label="", lx=0, ly=0, dash=False):
    d = "M" + " L".join(f"{x} {y}" for x, y in points)
    style = ' stroke-dasharray="5 4"' if dash else ""
    return f'<path d="{d}" fill="none" stroke="{SOFT}" stroke-width="1.6" marker-end="url(#a)"{style}/>' + (text(lx, ly, label, 12, SOFT) if label else "")


def lane(y, h, name):
    return f'<rect x="20" y="{y}" width="1160" height="{h}" rx="10" fill="#f6f8fa"/>' + text(36, y + 24, name.upper(), 11.5, SOFT, 700)


def load(name):
    return json.loads((ROOT / "results" / f"{name}.json").read_text())


def architecture():
    rules = sigma.load()
    total = load("round2-tune")["recordings"] + load("round2-heldout")["recordings"]
    fresh = load("round2-fresh")["recordings"]
    normal = sum(load(n)["normal_events"] for n in ("round2-tune", "round2-heldout", "round2-fresh")) / 1e6
    b = [text(36, 44, "SOC Lab architecture", 22, weight=700),
         text(36, 68, "One set of rules, tested on recorded attacks, running in a real SIEM, worked by an analyst", 14, SOFT)]
    b += [lane(90, 142, "1  Data"),
          box(36, 126, 212, 90, "Recorded attacks", [f"{total + fresh} recordings, 2 authors", "Mimikatz, Empire, Covenant"]),
          box(264, 126, 212, 90, "Normal Windows logs", [f"{normal:.1f} million events", "Windows 10, 11, Server 2022"]),
          box(492, 126, 212, 90, "Shift generator", ["10 cases a shift, 7 log types", "attacks and look-alikes"]),
          box(720, 126, 212, 90, "Vulnerable web shop", ["OWASP Juice Shop, nginx", "you attack it"]),
          box(948, 126, 216, 90, "Disk image", ["deleted, disguised and", "persistent files"])]
    b += [lane(262, 158, "2  Detection as code"),
          box(36, 300, 212, 104, "Benchmark", ["catch rate on attacks", "false alerts on normal logs", "tuned and unseen data apart"]),
          box(300, 300, 236, 104, f"{len(rules)} Sigma rules", [f"{len({t for r in rules for t in r.techniques})} ATT&CK techniques", "one YAML file each", "versioned and tested in git"], True),
          box(606, 300, 180, 104, "Compilers", ["own compiler: Wazuh", "sigma-cli: Splunk", "CI fails if out of date"]),
          box(948, 300, 216, 104, "Splunk searches", ["savedsearches.conf", "converted, not yet run", "in a Splunk server"])]
    b += [lane(450, 142, "3  SIEM (Wazuh 4.14, Docker Compose)"),
          box(300, 486, 236, 90, "Manager", ["decode, correlate, watch lists", "tag with ATT&CK technique"], True),
          box(606, 486, 180, 90, "Indexer", ["OpenSearch", "stores and searches"]),
          box(948, 486, 216, 90, "Dashboard", ["alert queue, threat hunting", "TLS, this computer only"])]
    b += [lane(622, 142, "4  Analyst"),
          box(36, 658, 212, 90, "Forensics", ["The Sleuth Kit: hash, recover,", "timeline, report"]),
          box(300, 658, 236, 90, "Grading", ["verdict, severity, escalation", "explains every case"]),
          box(606, 658, 180, 90, "Tickets", ["evidence, technique", "escalate to L2 in time"]),
          box(948, 658, 216, 90, "Triage and hunting", ["true or false positive?", "alerts export as ArcSight CEF"], True)]
    b += [arrow([(190, 216), (190, 298)]), arrow([(330, 216), (330, 246), (226, 246), (226, 298)]),
          arrow([(250, 338), (298, 338)]), text(251, 330, "misses", 11.5, SOFT), arrow([(298, 374), (250, 374)]), text(255, 391, "rules", 11.5, SOFT),
          arrow([(536, 352), (604, 352)]), arrow([(786, 352), (946, 352)], "Splunk", 846, 344),
          arrow([(696, 404), (696, 436), (450, 436), (450, 484)], "Wazuh rules", 612, 430),
          arrow([(598, 216), (598, 246), (560, 246), (560, 512), (538, 512)]),
          arrow([(826, 216), (826, 436), (880, 436), (880, 606), (418, 606), (418, 578)], "web server log", 888, 440),
          arrow([(536, 540), (604, 540)]), arrow([(786, 531), (878, 531)]).replace(' marker-end="url(#a)"', ""), arrow([(882, 531), (946, 531)]),
          arrow([(1056, 576), (1056, 656)]), arrow([(946, 703), (788, 703)]), arrow([(604, 703), (538, 703)]),
          arrow([(1164, 171), (1172, 171), (1172, 776), (142, 776), (142, 750)], dash=True)]
    return page(1200, 800, "SOC Lab architecture", b)


def results():
    rows = [("Round 1: 36 rules", None, None),
            ("Tuning half", "round1-tune", False), ("Held-out half", "round1-heldout", True),
            ("Round 2: 63 rules, written from round 1's misses", None, None),
            ("Tuning half", "round2-tune", False), ("Former held-out half", "round2-heldout", False),
            ("New dataset, other author", "round2-fresh", True)]
    b = [text(32, 42, "How many recorded attacks raised an alert?", 21, weight=700),
         text(32, 66, "Only the blue bars are a fair test: those attacks were not seen while the rules were written.", 14, SOFT),
         f'<rect x="32" y="84" width="12" height="12" rx="3" fill="{BLUE}"/>', text(50, 95, "not seen before", 13),
         f'<rect x="172" y="84" width="12" height="12" rx="3" fill="{GREY}"/>', text(190, 95, "seen while writing rules", 13),
         text(790, 95, "False alerts on normal logs", 13, weight=650)]
    y, left, width = 128, 236, 400
    for name, file, unseen in rows:
        if not file:
            b.append(text(32, y + 14, name, 13.5, weight=650))
            y += 32
            continue
        d = load(file)
        share = d["detected"] / d["recordings"]
        w = width * share
        b += [text(32, y + 17, name, 13.5), f'<path d="M{left} {y - 6}v36" stroke="{LINE}"/><path d="M{left} {y}h{w - 4:.1f}a4 4 0 0 1 4 4v16a4 4 0 0 1 -4 4h-{w - 4:.1f}z" fill="{BLUE if unseen else GREY}"/>',
              text(left + w + 10, y + 17, f"{share:.0%}", 14.5, weight=700),
              text(left + w + 52, y + 17, f"{d['detected']} of {d['recordings']}", 13, SOFT),
              text(790, y + 17, f"{d['false_alerts']}", 14.5, weight=700),
              text(818, y + 17, f"in {d['normal_events']:,} events", 13, SOFT)]
        y += 36
    top = max(load("round2-fresh")["false_alerts_by_rule"].items(), key=lambda kv: kv[1])
    b.append(text(32, y + 20, f"{top[1]} of the last {load('round2-fresh')['false_alerts']} false alerts come from one rule ({top[0]}), first on the list to fix.", 13, SOFT))
    return page(1000, y + 40, "Share of recorded attacks that raised an alert", b)


def table():
    """docs/DETECTIONS.md: every rule, and how often it was right and wrong."""
    parts = [load(n) for n in ("round2-tune", "round2-heldout", "round2-fresh")]
    out = ["# Detection rules", "", "Generated by `lab/figures.py` from [the rules](../detections/sigma) and [the results](../results).",
           "*Attacks* counts recordings, of 400, in which the rule fired. *False* counts alerts in 2.9 million events of normal activity.",
           "A dash means that no recording exercised the rule: it is tested on a made-up event only.", "",
           "| Rule | Severity | ATT&CK | Log | Attacks | False |", "|---|---|---|---|---:|---:|"]
    for r in sorted(sigma.load(), key=lambda r: (-sigma.LEVELS[r.level], r.title)):
        hits = sum(r.name in row["rules"] for p in parts for row in p["rows"])
        false = sum(p["false_alerts_by_rule"].get(r.name, 0) for p in parts)
        out.append(f"| [{r.title}](../detections/sigma/{r.name}.yml) | {r.level} | {', '.join(r.techniques)} | "
                   f"{r.source.replace('_', ' ')} | {hits or '-'} | {false} |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    (ROOT / "docs/DETECTIONS.md").write_text(table())
    (ROOT / "docs/architecture.svg").write_text(architecture())
    (ROOT / "docs/results.svg").write_text(results())
