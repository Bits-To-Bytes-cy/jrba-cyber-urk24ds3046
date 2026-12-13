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
