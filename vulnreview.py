"""CVSS v3.1 scoring, SSH/Nginx configuration audit, and risk register export."""
import csv
import os
import sys

import sec_utils

# AI-assisted (Gemini via Antigravity), checked by me
_VALID_METRICS = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"H", "L", "N"},
    "I": {"H", "L", "N"},
    "A": {"H", "L", "N"},
}

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_CIA_WEIGHTS = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_WEIGHTS_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_WEIGHTS_C = {"N": 0.85, "L": 0.68, "H": 0.50}


# AI-assisted (Gemini via Antigravity), checked by me
def parse_vector(vector):
    """Parse and validate a CVSS:3.1 base metric vector string."""
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise ValueError(f"Invalid CVSS 3.1 vector prefix: {vector!r}")
    body = vector[len("CVSS:3.1/"):]
    if not body:
        raise ValueError("Empty CVSS 3.1 vector metrics")
    parsed = {}
    for segment in body.split("/"):
        if ":" not in segment:
            raise ValueError(f"Invalid metric segment: {segment!r}")
        key, value = segment.split(":", 1)
        if key not in _VALID_METRICS or key in parsed or value not in _VALID_METRICS[key]:
            raise ValueError(f"Invalid metric or value: {segment!r}")
        parsed[key] = value
    if len(parsed) != len(_VALID_METRICS):
        raise ValueError("Missing required CVSS 3.1 base metrics")
    return {k: parsed[k] for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")}


# AI-assisted (Gemini via Antigravity), checked by me
def cvss31_base_score(vector):
    """Compute the official CVSS v3.1 base score rounded up to 1 decimal."""
    m = parse_vector(vector)
    av = _AV_WEIGHTS[m["AV"]]
    ac = _AC_WEIGHTS[m["AC"]]
    pr_map = _PR_WEIGHTS_U if m["S"] == "U" else _PR_WEIGHTS_C
    pr = pr_map[m["PR"]]
    ui = _UI_WEIGHTS[m["UI"]]
    c = _CIA_WEIGHTS[m["C"]]
    i = _CIA_WEIGHTS[m["I"]]
    a = _CIA_WEIGHTS[m["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if m["S"] == "U":
        return sec_utils.roundup(min(impact + exploitability, 10))
    return sec_utils.roundup(min(1.08 * (impact + exploitability), 10))


# AI-assisted (Gemini via Antigravity), checked by me
def parse_sshd_config(text):
    """Parse sshd_config text using OpenSSH first-match-wins semantics."""
    cfg = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        keyword = parts[0].lower()
        value = parts[1].strip()
        if keyword not in cfg:
            cfg[keyword] = value
    return cfg


# AI-assisted (Gemini via Antigravity), checked by me
def nginx_directives(text):
    """Extract (name, value) directive tuples from nginx config in file order."""
    directives = []
    for raw_line in text.splitlines():
        cleaned = raw_line.split("#", 1)[0].strip()
        if not cleaned.endswith(";"):
            continue
        stmt = cleaned[:-1].strip()
        parts = stmt.split(None, 1)
        if len(parts) == 2 and parts[1].strip():
            directives.append((parts[0].lower(), parts[1].strip()))
    return directives


# AI-assisted (Gemini via Antigravity), checked by me
def _make_finding(fid, asset, setting, found, recommended, vector):
    """Build a standardized finding dictionary with CVSS score and severity."""
    score = cvss31_base_score(vector)
    return {
        "id": fid,
        "asset": asset,
        "setting": setting,
        "found": found,
        "recommended": recommended,
        "vector": vector,
        "score": score,
        "severity": sec_utils.cvss_severity(score),
    }


# AI-assisted (Gemini via Antigravity), checked by me
def audit_sshd(text):
    """Audit sshd_config against six baseline hardening checks."""
    cfg = parse_sshd_config(text)
    findings = []

    def _effective(keyword, default):
        raw = cfg.get(keyword)
        return (raw if raw is not None else default, raw if raw is not None else "(not set)")

    eff, found = _effective("permitrootlogin", "prohibit-password")
    if eff.lower() not in ("no", "prohibit-password"):
        findings.append(_make_finding(
            "SSH-1", "sshd", "permitrootlogin", found, "no",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ))

    eff, found = _effective("passwordauthentication", "yes")
    if eff.lower() != "no":
        findings.append(_make_finding(
            "SSH-2", "sshd", "passwordauthentication", found, "no (keys only)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        ))

    eff, found = _effective("maxauthtries", "6")
    if int(eff) > 4:
        findings.append(_make_finding(
            "SSH-3", "sshd", "maxauthtries", found, "4 or less",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        ))

    eff, found = _effective("permitemptypasswords", "no")
    if eff.lower() != "no":
        findings.append(_make_finding(
            "SSH-4", "sshd", "permitemptypasswords", found, "no",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ))

    eff, found = _effective("x11forwarding", "no")
    if eff.lower() != "no":
        findings.append(_make_finding(
            "SSH-5", "sshd", "x11forwarding", found, "no",
            "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        ))

    if not cfg.get("allowusers", "").strip():
        findings.append(_make_finding(
            "SSH-6", "sshd", "allowusers", "(not set)",
            "AllowUsers with the named admin accounts",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
        ))

    return findings


# AI-assisted (Gemini via Antigravity), checked by me
def audit_nginx(text):
    """Audit nginx configuration against five baseline hardening checks."""
    directives = nginx_directives(text)
    findings = []

    if any(name == "autoindex" and val.lower() == "on" for name, val in directives):
        findings.append(_make_finding(
            "WEB-1", "nginx", "autoindex", "on", "off (never list folders)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        ))

    server_tokens = [val for name, val in directives if name == "server_tokens"]
    if not server_tokens:
        findings.append(_make_finding(
            "WEB-2", "nginx", "server_tokens", "(not set = on)", "off",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        ))
    elif server_tokens[0].lower() != "off":
        findings.append(_make_finding(
            "WEB-2", "nginx", "server_tokens", server_tokens[0], "off",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        ))

    if not any(name == "limit_req" for name, _val in directives):
        findings.append(_make_finding(
            "WEB-3", "nginx", "limit_req", "(not set)", "limit_req on /api/login",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        ))

    for name, val in directives:
        if name == "ssl_protocols":
            tokens = {tok.lower() for tok in val.split()}
            if {"tlsv1", "tlsv1.1"} & tokens:
                findings.append(_make_finding(
                    "WEB-4", "nginx", "ssl_protocols", val, "TLSv1.2 TLSv1.3",
                    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                ))
                break

    has_hsts = any(
        name == "add_header"
        and val.lstrip("\"'").lower().startswith("strict-transport-security")
        for name, val in directives
    )
    if not has_hsts:
        findings.append(_make_finding(
            "WEB-5", "nginx", "add_header Strict-Transport-Security",
            "(not set)", "max-age=31536000",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        ))

    return findings


# AI-assisted (Gemini via Antigravity), checked by me
def risk_register(sshd_text, nginx_text):
    """Combine sshd, nginx, and shop web app findings sorted by score descending then id."""
    rows = []
    rows.extend(audit_sshd(sshd_text))
    rows.extend(audit_nginx(nginx_text))
    rows.append(_make_finding(
        "APP-1", "shop web app", "/search?q=",
        "<script> is sent back in the page (200)",
        "encode output; add a Content-Security-Policy",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ))
    rows.append(_make_finding(
        "APP-2", "shop web app", "/product?id=",
        "SQL text in id gives HTTP 500",
        "parameterised SQL queries; validate id as a number",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ))
    rows.sort(key=lambda row: (-row["score"], row["id"]))
    return rows


# AI-assisted (Gemini via Antigravity), checked by me
def write_register(rows, path="out/risk_register.csv"):
    """Write the sorted risk register rows to UTF-8 CSV and return the path."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fieldnames = [
        "id", "asset", "setting", "found", "recommended", "vector", "score", "severity"
    ]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


# AI-assisted (Gemini via Antigravity), checked by me
def main(argv=None):
    """Run configuration audits, build risk register CSV, and print top findings."""
    _ = argv
    with open("config/sshd_config", encoding="utf-8") as fh:
        sshd_text = fh.read()
    with open("config/nginx.conf", encoding="utf-8") as fh:
        nginx_text = fh.read()

    rows = risk_register(sshd_text, nginx_text)
    write_register(rows)

    counts = {sev: sum(1 for r in rows if r["severity"] == sev)
              for sev in ("Critical", "High", "Medium", "Low")}
    print(
        f"Findings: {len(rows)} "
        f"(Critical {counts['Critical']}, High {counts['High']}, "
        f"Medium {counts['Medium']}, Low {counts['Low']})"
    )
    for row in rows[:3]:
        print(f"{row['id']} {row['setting']} = {row['found']}: {row['score']:.1f} {row['severity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
