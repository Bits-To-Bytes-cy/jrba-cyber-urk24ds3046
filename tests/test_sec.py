import pytest
import detections
import phishing
import sec_utils
import triage
import vulnreview


@pytest.fixture(scope="module")
def auth():
    return triage.load_auth()


def test_auth_log_has_failed_logins(auth):
    assert sum(e["event"] == "failed" for e in auth) == 162


def test_defang_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"


def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_lookalike_domain():
    assert phishing.is_lookalike("sembaruthl.example") is True


# my own tests below
from datetime import datetime


def test_parse_syslog_ts_single_digit_day():
    assert sec_utils.parse_syslog_ts("Nov 18 02:10:03", 2026) == datetime(2026, 11, 18, 2, 10, 3)
    assert sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026) == datetime(2026, 11, 8, 2, 10, 3)


def test_is_private_ip_rfc1918_boundaries():
    for ip in ("10.20.0.31", "172.16.0.1", "172.31.5.1", "192.168.1.1"):
        assert sec_utils.is_private_ip(ip) is True
    for ip in ("100.64.0.1", "101.0.0.1", "172.15.255.255", "172.32.0.1", "203.0.113.45", "127.0.0.1"):
        assert sec_utils.is_private_ip(ip) is False


def test_defang_ip_and_https():
    assert sec_utils.defang("203.0.113.45") == "203[.]0[.]113[.]45"
    assert sec_utils.defang("https://shop.sembaruthi.example/login") == "hxxps://shop[.]sembaruthi[.]example/login"
    assert sec_utils.defang("sembaruthl.example") == "sembaruthl[.]example"


def test_shannon_entropy_bits():
    assert sec_utils.shannon_entropy("") == 0.0
    assert sec_utils.shannon_entropy("aaaa") == 0.0
    assert sec_utils.shannon_entropy("ab") == 1.0
    assert sec_utils.shannon_entropy("abcd") == 2.0


def test_roundup_cvss31_precision():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6
    assert sec_utils.roundup(4.000000001) == 4.0
    assert sec_utils.roundup(0.1 + 0.2) == 0.3
    assert sec_utils.roundup(0.0) == 0.0


def test_cvss_severity_boundaries():
    assert sec_utils.cvss_severity(0.0) == "None"
    assert sec_utils.cvss_severity(0.1) == "Low"
    assert sec_utils.cvss_severity(3.9) == "Low"
    assert sec_utils.cvss_severity(4.0) == "Medium"
    assert sec_utils.cvss_severity(6.9) == "Medium"
    assert sec_utils.cvss_severity(7.0) == "High"
    assert sec_utils.cvss_severity(8.9) == "High"
    assert sec_utils.cvss_severity(9.0) == "Critical"
    assert sec_utils.cvss_severity(10.0) == "Critical"


# AI-assisted (Gemini via Antigravity), checked by me
import csv
from datetime import timedelta


def test_triage_parse_auth_and_access_edge_cases():
    assert triage.parse_auth_line("Nov 18 02:10:01 pharm-web01 CRON[1234]: (root) CMD (run-parts)") is None
    assert (
        triage.parse_auth_line(
            "Nov 18 02:17:25 pharm-web01 sshd[4100]: Disconnected from authenticating user root 203.0.113.45 port 55100 [preauth]"
        )
        is None
    )

    parsed = triage.parse_auth_line(
        "Nov  8 02:10:03 pharm-web01 sshd[4001]: Failed password for invalid user admin from 203.0.113.45 port 55123 ssh2"
    )
    assert parsed is not None
    assert parsed["ts"] == datetime(2026, 11, 8, 2, 10, 3)
    assert parsed["event"] == "failed"
    assert parsed["invalid_user"] is True
    assert parsed["user"] == "admin"
    assert parsed["ip"] == "203.0.113.45"
    assert parsed["port"] == 55123
    assert isinstance(parsed["port"], int)

    req = triage.parse_access_line(
        '203.0.113.77 - - [17/Nov/2026:22:14:02 +0530] "GET /.env HTTP/1.1" 404 - "-" "curl/8.0"'
    )
    assert req is not None
    assert req["size"] == 0
    assert req["status"] == 404
    assert triage.parse_access_line("not a valid nginx access line") is None


def test_triage_compromised_logins_ignores_internal_and_publickey():
    base = datetime(2026, 11, 18, 2, 0, 0)
    events = [
        {"ts": base + timedelta(seconds=60), "ip": "10.20.0.31", "event": "accepted", "method": "password", "user": "ops"},
        {"ts": base + timedelta(seconds=60), "ip": "198.51.100.77", "event": "accepted", "method": "publickey", "user": "deploy"},
        {"ts": base + timedelta(seconds=60), "ip": "203.0.113.99", "event": "accepted", "method": "password", "user": "backup"},
    ]
    for i in range(6):
        events.append({"ts": base + timedelta(seconds=i), "ip": "10.20.0.31", "event": "failed", "method": "password", "user": "ops"})
    for i in range(5):
        events.append({"ts": base + timedelta(seconds=i), "ip": "198.51.100.77", "event": "failed", "method": "password", "user": "deploy"})
        events.append({"ts": base + timedelta(seconds=i), "ip": "203.0.113.99", "event": "failed", "method": "password", "user": "backup"})

    flagged = triage.compromised_logins(events, min_failures=5)
    assert len(flagged) == 1
    assert flagged[0]["ip"] == "203.0.113.99"
    assert flagged[0]["user"] == "backup"
    assert flagged[0]["failures_before"] == 5


def test_triage_write_timeline_with_tmp_path(tmp_path):
    rows = triage.incident_timeline(
        triage.load_auth(), triage.load_access(), ["203.0.113.45", "203.0.113.77"]
    )
    out_file = tmp_path / "timeline.csv"
    returned = triage.write_timeline(rows, path=str(out_file))
    assert returned == str(out_file)
    assert out_file.exists()
    with open(out_file, encoding="utf-8", newline="") as fh:
        csv_rows = list(csv.reader(fh))
    assert csv_rows[0] == ["first", "last", "source", "ip", "activity", "count", "detail"]
    data_rows = csv_rows[1:]
    assert len(data_rows) == 11
    assert data_rows[0][-1] == "/.env"
    assert data_rows[-1][-1] == "/usr/bin/systemctl restart nginx"


def test_detections_max_in_window_boundary_and_unsorted():
    assert detections.max_in_window([], 5) == 0
    times = [
        datetime(2026, 11, 18, 0, 5, 1),
        datetime(2026, 11, 18, 0, 0, 0),
        datetime(2026, 11, 18, 0, 5, 0),
    ]
    assert detections.max_in_window(times, 5) == 2


def test_detections_rules_and_evaluate():
    assert detections.evaluate(["a", "b"], ["b", "c"]) == {
        "tp": 1,
        "fp": 1,
        "fn": 1,
        "precision": 0.5,
        "recall": 0.5,
    }
    assert detections.evaluate([], []) == {
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "precision": 0.0,
        "recall": 0.0,
    }
    assert detections.is_attack_path("/search?q=%3Cscript%3Ealert(1)") is True
    assert detections.is_attack_path("/products/paracetamol") is False
    assert len(detections.run_all(triage.load_auth(), triage.load_access())) == 19


def test_detections_threshold_table_and_stuffing():
    auth_events = triage.load_auth()
    web_requests = triage.load_access()
    truth = detections.load_truth()
    table = {
        row["threshold"]: row
        for row in detections.threshold_table(auth_events, truth["brute_force"])
    }
    assert table[10]["precision"] == 1.0
    assert table[10]["recall"] == 1.0
    assert table[5]["fp"] == 1
    assert table[20]["fn"] == 1

    cred_ips = [a["ip"] for a in detections.detect_credential_stuffing(web_requests)]
    successes = detections.stuffing_successes(web_requests, cred_ips)
    assert len(successes) == 2
    assert [ip for _ts, ip in successes] == ["198.51.100.53", "198.51.100.58"]


def test_phishing_lookalike_and_verdicts():
    assert phishing.is_lookalike("sembaruth1-portal.example") is True
    assert phishing.is_lookalike("shop.sembaruthi.example") is False
    assert phishing.is_lookalike("medilink-distributors.example") is False
    assert phishing.is_lookalike("") is False
    assert phishing.is_lookalike(None) is False
    assert phishing.verdict(6) == "phishing"
    assert phishing.verdict(5) == "suspicious"
    assert phishing.verdict(3) == "suspicious"
    assert phishing.verdict(2) == "clean"


def test_phishing_email_scores_and_iocs():
    expected = {
        "data/emails/mail1.eml": (20, "phishing"),
        "data/emails/mail2.eml": (0, "clean"),
        "data/emails/mail3.eml": (4, "suspicious"),
        "data/emails/mail4.eml": (6, "phishing"),
    }
    for path, (exp_score, exp_verdict) in expected.items():
        res = phishing.analyse(path)
        assert res["score"] == exp_score
        assert res["verdict"] == exp_verdict
    assert phishing.iocs("data/emails/mail1.eml")[0] == (
        "ip",
        "203[.]0[.]113[.]45",
        "mail1.eml",
    )


def test_vulnreview_parse_vector_invalid_raises():
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_vulnreview_cvss31_scores_scope_and_zero_impact():
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N") == 6.5
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_vulnreview_safe_configs_and_first_match_sshd():
    safe_sshd = "\n".join([
        "PermitRootLogin no",
        "PasswordAuthentication no",
        "MaxAuthTries 4",
        "PermitEmptyPasswords no",
        "X11Forwarding no",
        "AllowUsers deploy",
    ])
    assert vulnreview.audit_sshd(safe_sshd) == []

    dup_sshd = safe_sshd.replace("PasswordAuthentication no", "PasswordAuthentication yes\nPasswordAuthentication no")
    dup_ids = [f["id"] for f in vulnreview.audit_sshd(dup_sshd)]
    assert "SSH-2" in dup_ids

    safe_nginx = "\n".join([
        "autoindex off;",
        "server_tokens off;",
        "limit_req zone=login;",
        "ssl_protocols TLSv1.2 TLSv1.3;",
        'add_header Strict-Transport-Security "max-age=31536000";',
    ])
    assert vulnreview.audit_nginx(safe_nginx) == []


def test_vulnreview_main_cli_output_with_capsys(capsys, tmp_path, monkeypatch):
    orig_write = vulnreview.write_register
    monkeypatch.setattr(
        vulnreview,
        "write_register",
        lambda rows: orig_write(rows, path=str(tmp_path / "risk_register.csv")),
    )
    assert vulnreview.main() == 0
    out = capsys.readouterr().out
    assert "Findings: 12 (Critical 2, High 2, Medium 6, Low 2)" in out
    assert "APP-2 /product?id= = SQL text in id gives HTTP 500: 9.8 Critical" in out
