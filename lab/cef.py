"""Writes alerts in Common Event Format, the open format ArcSight uses to exchange events."""


def header(v):
    return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def value(v):
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n")


def line(alert):
    rule, d = alert["rule"], alert.get("data", {})
    ext = {
        "rt": alert["timestamp"],
        "dhost": d.get("host") or alert.get("predecoder", {}).get("hostname"),
        "duser": d.get("account") or d.get("dstuser"),
        "src": d.get("src_ip") or d.get("srcip"),
        "dst": d.get("dst_ip"),
        "dpt": d.get("dst_port"),
        "act": d.get("act"),
        "request": d.get("url"),
        "fileHash": d.get("sha256"),
        "cs1Label": "command" if d.get("command") else None,
        "cs1": d.get("command"),
        "cs2Label": "mitre" if rule.get("mitre") else None,
        "cs2": ",".join(rule["mitre"]["id"]) if rule.get("mitre") else None,
    }
    severity = round(rule["level"] / 15 * 10)  # Wazuh rates 0 to 15, CEF 0 to 10
    return ("CEF:0|Wazuh|Wazuh|4.14|" + "|".join(header(v) for v in (rule["id"], rule["description"], severity)) + "|"
            + " ".join(f"{k}={value(v)}" for k, v in ext.items() if v not in (None, "")))
