"""Rule-based detections, ground-truth evaluation, and alert export."""
from collections import defaultdict
import csv
from datetime import timedelta
import os
import sys
from urllib.parse import unquote

import triage

# AI-assisted (Gemini via Antigravity), checked by me
RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

# AI-assisted (Gemini via Antigravity), checked by me
WEB_PATTERNS = [
    "../",
    "/etc/passwd",
    "' or '1'='1",
    "union select",
    "<script",
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login",
    "/backup/",
]


# AI-assisted (Gemini via Antigravity), checked by me
def _make_alert(rule, ip, user, first, last, count):
    """Build a normalized 8-key alert dictionary."""
    technique, severity = RULES[rule]
    return {
        "rule": rule,
        "technique": technique,
        "severity": severity,
        "ip": ip,
        "user": user,
        "first": first,
        "last": last,
        "count": count,
    }


# AI-assisted (Gemini via Antigravity), checked by me
def max_in_window(times, minutes):
    """Return the maximum number of datetimes within any inclusive minutes window."""
    if not times:
        return 0
    ordered = sorted(times)
    limit = timedelta(minutes=minutes)
    best = 0
    left = 0
    for right, ts in enumerate(ordered):
        while ts - ordered[left] > limit:
            left += 1
        best = max(best, right - left + 1)
    return best


# AI-assisted (Gemini via Antigravity), checked by me
def _group_window_alerts(ts_by_ip, rule, threshold, minutes):
    """Emit one alert per IP whose timestamps reach threshold within minutes."""
    alerts = []
    for ip in sorted(ts_by_ip):
        ts_list = ts_by_ip[ip]
        if max_in_window(ts_list, minutes) >= threshold:
            alerts.append(
                _make_alert(rule, ip, None, min(ts_list), max(ts_list), len(ts_list))
            )
    return alerts


# AI-assisted (Gemini via Antigravity), checked by me
def detect_bruteforce(events, threshold=10, minutes=5):
    """Detect SSH brute-force sources exceeding threshold failures in minutes."""
    by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed" and e["ip"] is not None:
            by_ip[e["ip"]].append(e["ts"])
    return _group_window_alerts(by_ip, "SSH_BRUTE_FORCE", threshold, minutes)


# AI-assisted (Gemini via Antigravity), checked by me
def detect_password_spray(events, min_users=10, minutes=60):
    """Detect SSH password spraying across distinct usernames per IP within minutes."""
    by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed" and e["ip"] is not None:
            by_ip[e["ip"]].append((e["ts"], e["user"]))

    limit = timedelta(minutes=minutes)
    alerts = []
    for ip in sorted(by_ip):
        pairs = sorted(by_ip[ip], key=lambda item: item[0])
        triggered = False
        for i, (t0, _) in enumerate(pairs):
            distinct_users = set()
            for j in range(i, len(pairs)):
                tj, uj = pairs[j]
                if tj - t0 > limit:
                    break
                if uj is not None:
                    distinct_users.add(uj)
            if len(distinct_users) >= min_users:
                triggered = True
                break
        if triggered:
            all_users = {u for _, u in pairs if u is not None}
            alerts.append(
                _make_alert(
                    "SSH_PASSWORD_SPRAY",
                    ip,
                    None,
                    pairs[0][0],
                    pairs[-1][0],
                    len(all_users),
                )
            )
    return alerts


# AI-assisted (Gemini via Antigravity), checked by me
def detect_login_after_bruteforce(events, min_failures=5):
    """Alert on successful password logins preceded by brute-force failures."""
    alerts = []
    for item in triage.compromised_logins(events, min_failures=min_failures):
        alerts.append(
            _make_alert(
                "LOGIN_AFTER_BRUTE_FORCE",
                item["ip"],
                item["user"],
                item["ts"],
                item["ts"],
                item["failures_before"],
            )
        )
    return alerts


# AI-assisted (Gemini via Antigravity), checked by me
def detect_new_account(events):
    """Alert on newly created local user accounts."""
    return [
        _make_alert("NEW_LOCAL_ACCOUNT", None, e["user"], e["ts"], e["ts"], 1)
        for e in events
        if e["event"] == "new_user"
    ]


# AI-assisted (Gemini via Antigravity), checked by me
def detect_credential_stuffing(requests, threshold=10, minutes=10):
    """Detect web credential stuffing via 401 POST /api/login bursts."""
    by_ip = defaultdict(list)
    for r in requests:
        if (
            r["method"] == "POST"
            and r["path"] == "/api/login"
            and r["status"] == 401
            and r["ip"] is not None
        ):
            by_ip[r["ip"]].append(r["ts"])
    return _group_window_alerts(by_ip, "WEB_CREDENTIAL_STUFFING", threshold, minutes)


# AI-assisted (Gemini via Antigravity), checked by me
def stuffing_successes(requests, ips):
    """Return chronological (ts, ip) tuples for 200 POST /api/login from target IPs."""
    target_ips = set(ips)
    hits = [
        (r["ts"], r["ip"])
        for r in requests
        if r["ip"] in target_ips
        and r["method"] == "POST"
        and r["path"] == "/api/login"
        and r["status"] == 200
    ]
    return sorted(hits, key=lambda item: (item[0], item[1]))


# AI-assisted (Gemini via Antigravity), checked by me
def is_attack_path(path):
    """Return True if URL-decoded path contains any known web attack pattern."""
    decoded = unquote(path).lower()
    return any(pattern in decoded for pattern in WEB_PATTERNS)


# AI-assisted (Gemini via Antigravity), checked by me
def detect_web_attacks(requests):
    """Detect IPs sending web requests matching known attack path patterns."""
    by_ip = defaultdict(list)
    for r in requests:
        if r["ip"] is not None and is_attack_path(r["path"]):
            by_ip[r["ip"]].append(r["ts"])
    alerts = []
    for ip in sorted(by_ip):
        ts_list = by_ip[ip]
        alerts.append(
            _make_alert(
                "WEB_ATTACK_PATTERN",
                ip,
                None,
                min(ts_list),
                max(ts_list),
                len(ts_list),
            )
        )
    return alerts


# AI-assisted (Gemini via Antigravity), checked by me
def run_all(auth_events, web_requests):
    """Run all six detectors with default settings and sort alerts chronologically."""
    alerts = []
    alerts.extend(detect_bruteforce(auth_events))
    alerts.extend(detect_password_spray(auth_events))
    alerts.extend(detect_login_after_bruteforce(auth_events))
    alerts.extend(detect_new_account(auth_events))
    alerts.extend(detect_credential_stuffing(web_requests))
    alerts.extend(detect_web_attacks(web_requests))
    alerts.sort(key=lambda a: (a["first"], a["rule"]))
    return alerts


# AI-assisted (Gemini via Antigravity), checked by me
def load_truth(path="data/ground_truth.csv"):
    """Load ground-truth IPs grouped by activity name."""
    truth = defaultdict(set)
    with open(path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            activity = row["activity"].strip()
            ip = row["ip"].strip()
            if activity and ip:
                truth[activity].add(ip)
    return dict(truth)


# AI-assisted (Gemini via Antigravity), checked by me
def evaluate(alert_ips, truth_ips):
    """Compute TP, FP, FN, precision, and recall comparing alert_ips to truth_ips."""
    predicted = set(alert_ips)
    actual = set(truth_ips)
    tp = len(predicted & actual)
    fp = len(predicted - actual)
    fn = len(actual - predicted)
    precision = round(tp / (tp + fp), 2) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 2) if (tp + fn) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall}


# AI-assisted (Gemini via Antigravity), checked by me
def threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20)):
    """Evaluate SSH brute-force detection across multiple threshold values."""
    rows = []
    for t in thresholds:
        alerts = detect_bruteforce(events, threshold=t)
        metrics = evaluate([a["ip"] for a in alerts], truth_ips)
        rows.append({"threshold": t, **metrics})
    return rows


# AI-assisted (Gemini via Antigravity), checked by me
def write_alerts(alerts, path="out/alerts.csv"):
    """Write alert records to UTF-8 CSV and return the output path."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fieldnames = ["first", "last", "rule", "technique", "severity", "ip", "user", "count"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for a in alerts:
            writer.writerow({
                "first": a["first"].strftime("%Y-%m-%d %H:%M:%S"),
                "last": a["last"].strftime("%Y-%m-%d %H:%M:%S"),
                "rule": a["rule"],
                "technique": a["technique"],
                "severity": a["severity"],
                "ip": "-" if a["ip"] is None else a["ip"],
                "user": "-" if a["user"] is None else a["user"],
                "count": a["count"],
            })
    return path


# AI-assisted (Gemini via Antigravity), checked by me
def main(argv=None):
    """Run detections, evaluate against ground truth, and export out/alerts.csv."""
    _ = argv
    auth_events = triage.load_auth()
    web_requests = triage.load_access()
    truth = load_truth()

    alerts = run_all(auth_events, web_requests)
    out_path = write_alerts(alerts)

    print(f"Alerts: {len(alerts)}")
    for rule, (technique, _severity) in RULES.items():
        matched = [a for a in alerts if a["rule"] == rule]
        count = len(matched)
        suffix = ""
        if count in (1, 2):
            key = "user" if rule in ("LOGIN_AFTER_BRUTE_FORCE", "NEW_LOCAL_ACCOUNT") else "ip"
            suffix = " " + ", ".join(str(a[key]) for a in matched)
        print(f"{rule} ({technique}): {count}{suffix}")

    print("Brute-force threshold (5 min): TP FP FN precision recall")
    for row in threshold_table(auth_events, truth["brute_force"]):
        print(
            f"{row['threshold']}: {row['tp']} {row['fp']} {row['fn']} "
            f"{row['precision']:.2f} {row['recall']:.2f}"
        )

    cred_ips = [a["ip"] for a in alerts if a["rule"] == "WEB_CREDENTIAL_STUFFING"]
    cred_eval = evaluate(cred_ips, truth["credential_stuffing"])
    successes = stuffing_successes(web_requests, cred_ips)
    succ_ips = ", ".join(ip for _, ip in successes)
    print(
        f"Credential stuffing: {len(cred_ips)} IPs "
        f"(precision {cred_eval['precision']:.2f}, recall {cred_eval['recall']:.2f}), "
        f"{len(successes)} logins succeeded: {succ_ips}"
    )
    print(f"Saved {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
