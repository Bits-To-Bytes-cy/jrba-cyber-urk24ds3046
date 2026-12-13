"""Log triage and incident timeline builder for Sembaruthi Pharmacy."""
import csv
from collections import Counter
from datetime import datetime
import ipaddress
import os
import re
import sys

import sec_utils

_AUTH_HEADER_RE = re.compile(
    r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"
)
_SSHD_FAILED_RE = re.compile(
    r"^Failed password for (invalid user )?(\S+) from (\S+) port (\d+)"
)
_SSHD_ACCEPTED_RE = re.compile(
    r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)"
)
_SUDO_CMD_RE = re.compile(r"^\s*(\S+)\s*:.*COMMAND=(.+)$")
_USERADD_RE = re.compile(r"^new user:\s+name=([^,\s]+)")
_ACCESS_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
)
_INTERNAL_NET = ipaddress.ip_network("10.20.0.0/16")


# AI-assisted (Gemini via Antigravity), checked by me
def parse_auth_line(line, year=2026):
    """Parse one auth.log line into a structured dict, or return None if ignored."""
    m = _AUTH_HEADER_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    ts_str, host, process, _pid, message = m.groups()
    ts = sec_utils.parse_syslog_ts(ts_str, year)
    record = {
        "ts": ts,
        "host": host,
        "process": process,
        "event": None,
        "user": None,
        "ip": None,
        "port": None,
        "method": None,
        "invalid_user": False,
        "command": None,
    }
    if process == "sshd":
        if (sub := _SSHD_FAILED_RE.match(message)):
            record.update(
                event="failed",
                invalid_user=bool(sub.group(1)),
                user=sub.group(2),
                ip=sub.group(3),
                port=int(sub.group(4)),
                method="password",
            )
            return record
        if (sub := _SSHD_ACCEPTED_RE.match(message)):
            record.update(
                event="accepted",
                method=sub.group(1),
                user=sub.group(2),
                ip=sub.group(3),
                port=int(sub.group(4)),
                invalid_user=False,
            )
            return record
        return None
    if process == "sudo":
        if (sub := _SUDO_CMD_RE.match(message)):
            record.update(
                event="sudo",
                user=sub.group(1),
                command=sub.group(2).strip(),
            )
            return record
        return None
    if process == "useradd":
        if (sub := _USERADD_RE.match(message)):
            record.update(
                event="new_user",
                user=sub.group(1),
            )
            return record
        return None
    return None


# AI-assisted (Gemini via Antigravity), checked by me
def load_auth(path="data/auth.log", year=2026):
    """Load and parse all relevant auth events from auth.log in file order."""
    events = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parsed = parse_auth_line(line, year=year)
            if parsed is not None:
                events.append(parsed)
    return events


# AI-assisted (Gemini via Antigravity), checked by me
def parse_access_line(line):
    """Parse one nginx access.log line into a structured dict, or return None."""
    m = _ACCESS_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    ip, raw_ts, method, path, status_s, size_s, referrer, agent = m.groups()
    ts = datetime.strptime(raw_ts.split()[0], "%d/%b/%Y:%H:%M:%S")
    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status_s),
        "size": 0 if size_s == "-" else int(size_s),
        "referrer": referrer,
        "agent": agent,
    }


# AI-assisted (Gemini via Antigravity), checked by me
def load_access(path="data/access.log"):
    """Load and parse all access.log requests in file order."""
    requests = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parsed = parse_access_line(line)
            if parsed is not None:
                requests.append(parsed)
    return requests


# AI-assisted (Gemini via Antigravity), checked by me
def auth_summary(events):
    """Summarize failed/accepted auth events and top failed source IPs."""
    failed = sum(1 for e in events if e["event"] == "failed")
    accepted = sum(1 for e in events if e["event"] == "accepted")
    invalid_user = sum(
        1 for e in events if e["event"] == "failed" and e["invalid_user"] is True
    )
    ip_counts = Counter(
        e["ip"] for e in events if e["event"] == "failed" and e["ip"] is not None
    )
    top_failed_ips = sorted(ip_counts.items(), key=lambda x: (-x[1], x[0]))[:5]
    return {
        "failed": failed,
        "accepted": accepted,
        "invalid_user": invalid_user,
        "failed_ips": len(ip_counts),
        "top_failed_ips": top_failed_ips,
    }


# AI-assisted (Gemini via Antigravity), checked by me
def compromised_logins(events, min_failures=5):
    """Find external password-based accepted logins preceded by >= min_failures failures."""
    failures = Counter()
    compromised = []
    for e in sorted(events, key=lambda item: item["ts"]):
        ip = e["ip"]
        if not ip or ipaddress.ip_address(ip) in _INTERNAL_NET:
            continue
        if e["event"] == "failed":
            failures[ip] += 1
        elif (
            e["event"] == "accepted"
            and e["method"] == "password"
            and failures[ip] >= min_failures
        ):
            compromised.append({
                "ts": e["ts"],
                "ip": ip,
                "user": e["user"],
                "failures_before": failures[ip],
            })
    return compromised


# AI-assisted (Gemini via Antigravity), checked by me
def web_summary(requests):
    """Summarize web requests, status distributions, errors, and top 404 IPs."""
    raw_status = Counter(r["status"] for r in requests)
    status_counts = {k: raw_status[k] for k in sorted(raw_status)}
    ip_404 = Counter(r["ip"] for r in requests if r["status"] == 404)
    top_404_ips = sorted(ip_404.items(), key=lambda x: (-x[1], x[0]))[:3]
    return {
        "requests": len(requests),
        "unique_ips": len({r["ip"] for r in requests}),
        "status_counts": status_counts,
        "client_errors": sum(1 for r in requests if 400 <= r["status"] <= 499),
        "server_errors": sum(1 for r in requests if r["status"] >= 500),
        "top_404_ips": top_404_ips,
    }


# AI-assisted (Gemini via Antigravity), checked by me
def incident_timeline(auth_events, web_requests, ips):
    """Build and collapse a chronological timeline across auth and web logs."""
    target_ips = set(ips)
    rows = []
    for e in auth_events:
        if e["ip"] in target_ips or e["event"] in ("sudo", "new_user"):
            rows.append({
                "ts": e["ts"],
                "source": "auth",
                "ip": e["ip"] if e["ip"] is not None else "-",
                "activity": e["event"],
                "detail": e["command"] if e["event"] == "sudo" else e["user"],
            })
    for r in web_requests:
        if r["ip"] in target_ips:
            rows.append({
                "ts": r["ts"],
                "source": "web",
                "ip": r["ip"],
                "activity": f"{r['method']} {r['status']}",
                "detail": r["path"],
            })
    rows.sort(key=lambda row: (row["ts"], 0 if row["source"] == "auth" else 1))

    collapsed = []
    for row in rows:
        if (
            collapsed
            and collapsed[-1]["source"] == row["source"]
            and collapsed[-1]["ip"] == row["ip"]
            and collapsed[-1]["activity"] == row["activity"]
        ):
            collapsed[-1]["last"] = row["ts"]
            collapsed[-1]["count"] += 1
        else:
            collapsed.append({
                "first": row["ts"],
                "last": row["ts"],
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": 1,
                "detail": row["detail"],
            })
    return collapsed


# AI-assisted (Gemini via Antigravity), checked by me
def write_timeline(rows, path="out/timeline.csv"):
    """Write collapsed incident timeline rows to CSV and return the path."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fieldnames = ["first", "last", "source", "ip", "activity", "count", "detail"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({
                "first": row["first"].strftime("%Y-%m-%d %H:%M:%S"),
                "last": row["last"].strftime("%Y-%m-%d %H:%M:%S"),
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": row["count"],
                "detail": row["detail"],
            })
    return path


# AI-assisted (Gemini via Antigravity), checked by me
def main(argv=None):
    """Run triage summary and write the incident timeline CSV."""
    _ = argv
    auth_events = load_auth()
    web_requests = load_access()
    a_sum = auth_summary(auth_events)
    comp = compromised_logins(auth_events)
    w_sum = web_summary(web_requests)
    rows = incident_timeline(auth_events, web_requests, ["203.0.113.45", "203.0.113.77"])
    out_path = write_timeline(rows)

    print(
        f"Auth events: {len(auth_events)} "
        f"(failed {a_sum['failed']}, accepted {a_sum['accepted']}, "
        f"invalid-user tries {a_sum['invalid_user']})"
    )
    top3_failed = ", ".join(f"{ip} ({cnt})" for ip, cnt in a_sum["top_failed_ips"][:3])
    print(f"Top failed IPs: {top3_failed}")
    for c in comp:
        ts_fmt = c["ts"].strftime("%Y-%m-%d %H:%M:%S")
        print(
            f"Compromised: {c['user']} from {c['ip']} at {ts_fmt} "
            f"(after {c['failures_before']} failures)"
        )
    print(
        f"Web requests: {w_sum['requests']} from {w_sum['unique_ips']} IPs; "
        f"4xx {w_sum['client_errors']}, 5xx {w_sum['server_errors']}"
    )
    if w_sum["top_404_ips"]:
        top_ip, top_cnt = w_sum["top_404_ips"][0]
        print(f"Top 404 IP: {top_ip} ({top_cnt})")
    print(f"Timeline: {len(rows)} rows saved to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
