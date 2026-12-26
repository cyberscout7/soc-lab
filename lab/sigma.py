"""A small Sigma engine: read rules, test events against them, compile them to Wazuh.

It supports the part of Sigma these rules use, and refuses anything else instead of guessing:
the modifiers contains, startswith, endswith and all, and conditions made of and, or, not and brackets.
"""
import re
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

import yaml

HERE = Path(__file__).resolve().parent
RULES = next(p for p in (HERE.parent / "detections/sigma", Path("/detections/sigma")) if p.exists())
LEVELS = {"low": 5, "medium": 8, "high": 12, "critical": 14}
FIRST_ID = 101000
WAZUH_NAMES = {"Status": "ResultStatus"}      # Wazuh keeps these names for itself

# Which events a Sigma log source means: (channel, event ids)
SOURCES = {
    "process_creation": [("Sysmon", (1,)), ("Security", (4688,))],
    "create_remote_thread": [("Sysmon", (8,))],
    "process_access": [("Sysmon", (10,))],
    "registry_event": [("Sysmon", (12, 13, 14))],
    "file_event": [("Sysmon", (11,))],
    "wmi_event": [("Sysmon", (19, 20, 21))],
    "ps_module": [("PowerShell", (4103,))],
    "ps_script": [("PowerShell", (4104,))],
    "security": [("Security", None)],
    "system": [("System", None)],
}


class Rule:
    def __init__(self, text, name=""):
        doc = yaml.safe_load(text)
        self.name, self.title, self.level = name, doc["title"], doc["level"]
        self.number = doc["custom"]["wazuh_id"]
        self.techniques = [t[7:].upper() for t in doc["tags"] if re.match(r"attack\.t\d", t)]
        self.source = doc["logsource"].get("category") or doc["logsource"]["service"]
        self.events = SOURCES[self.source]
        detection = dict(doc["detection"])
        self.tree = parse(detection.pop("condition"), set(detection))
        self.tests = {k: [test(f, v) for f, v in block.items()] for k, block in detection.items()}
        self.keys = {(c, i) for c, ids in self.events for i in ids or ()} or None

    def matches(self, event):
        if not any(event["Channel"] == c and (ids is None or int(event["EventID"]) in ids) for c, ids in self.events):
            return False
        return self._eval(self.tree, event)

    def _eval(self, node, event):
        kind = node[0]
        if kind == "name":
            return all(_hit(t, event) for t in self.tests[node[1]])
        if kind == "not":
            return not self._eval(node[1], event)
        return (all if kind == "and" else any)(self._eval(n, event) for n in node[1:])


def _hit(tests, event):
    field, patterns = tests
    value = event.get(field)
    return value is not None and all(p.search(value) for p in patterns)


def test(key, value):
    """One 'Field|modifier: values' line, as (field, patterns that must all be found)."""
    field, *mods = key.split("|")
    if set(mods) - {"contains", "startswith", "endswith", "all"}:
        raise ValueError(f"unsupported modifier in {key}")
    values = [str(v) for v in (value if isinstance(value, list) else [value])]
    if any(c in v for v in values for c in "*?"):
        raise ValueError(f"wildcards are not supported in {key}")
    values = [re.escape(v.replace("\\\\", "\\")) for v in values]      # in Sigma, a double backslash means one
    start = "" if "contains" in mods or "endswith" in mods else "^"
    end = "" if "contains" in mods or "startswith" in mods else r"\Z"
    groups = values if "all" in mods else ["(?:" + "|".join(values) + ")"]
    return field, [re.compile(start + g + end, re.I | re.S) for g in groups]


def parse(text, names):
    tokens = re.findall(r"\(|\)|\w+", text)

    def either():
        parts = [both()]
        while tokens and tokens[0] == "or":
            tokens.pop(0)
            parts.append(both())
        return parts[0] if len(parts) == 1 else ("or", *parts)

    def both():
        parts = [one()]
        while tokens and tokens[0] == "and":
            tokens.pop(0)
            parts.append(one())
        return parts[0] if len(parts) == 1 else ("and", *parts)

    def one():
        token = tokens.pop(0)
        if token == "not":
            return "not", one()
        if token == "(":
            inner = either()
            tokens.pop(0)
            return inner
        if token not in names:
            raise ValueError(f"unknown name {token} in condition: {text}")
        return "name", token

    tree = either()
    if tokens:
        raise ValueError(f"cannot read condition: {text}")
    return tree


def alternatives(rule, node, negate=False):
    """The condition as a list of alternatives; each is a list of (field, pattern, negated) that must all hold."""
    kind = node[0]
    if kind == "not":
        return alternatives(rule, node[1], not negate)
    if kind == "name":
        flat = [(f, p.pattern, negate) for f, ps in rule.tests[node[1]] for p in ps]
        return [[x] for x in flat] if negate else [flat]
    parts = [alternatives(rule, n, negate) for n in node[1:]]
    if (kind == "or") != negate:
        return [a for p in parts for a in p]
    result = [[]]
    for p in parts:
        result = [a + b for a in result for b in p]
    return result


def to_wazuh(rules):
    out = ["<!-- Compiled from detections/sigma. Do not edit: run `lab rules`. -->",
           '<group name="lab,windows,">',
           f'  <rule id="{FIRST_ID}" level="0">', "    <decoded_as>json</decoded_as>",
           '    <field name="soc_log">^windows$</field>',
           "    <description>Windows event from the lab.</description>", "  </rule>"]
    order = sorted(rules, key=lambda r: (-LEVELS[r.level], r.number))      # the most serious match wins
    for r in order:
        extra = 0
        for channel, ids in r.events:
            for tests in alternatives(r, r.tree):
                out.append(f'  <rule id="{r.number + extra}" level="{LEVELS[r.level]}">')
                out.append(f"    <if_sid>{FIRST_ID}</if_sid>")
                out.append(f'    <field name="Channel" type="pcre2">^{channel}$</field>')
                if ids:
                    out.append(f'    <field name="EventID" type="pcre2">^(?:{"|".join(map(str, ids))})$</field>')
                for field, pattern, negated in tests:
                    no = ' negate="yes"' if negated else ""
                    out.append(f'    <field name={quoteattr(WAZUH_NAMES.get(field, field))} type="pcre2"{no}>(?is){escape(pattern)}</field>')
                out.append(f"    <description>{escape(r.title)} on $(Computer)</description>")
                out.append("    <mitre>" + "".join(f"<id>{t}</id>" for t in r.techniques) + "</mitre>")
                out.append("  </rule>")
                extra += 1
        if extra > 20:
            raise ValueError(f"{r.name} compiles to {extra} Wazuh rules; ids are 20 apart")
    return "\n".join(out + ["</group>", ""])


def load(folder=RULES):
    return [Rule(p.read_text(), p.stem) for p in sorted(Path(folder).glob("*.yml"))]
