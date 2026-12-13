"""Email forensics, lookalike detection, scoring, and IOC extraction."""
import csv
import email
import email.parser
import email.policy
import email.utils
import glob
from html.parser import HTMLParser
import os
import re
import sys

import sec_utils

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"

_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)=([a-zA-Z0-9_-]+)", re.IGNORECASE)
_URL_RE = re.compile(r"""https?://[^\s"'<>]+""")
_IP_BRACKET_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")

_SUSPICIOUS_EXTS = (".html", ".htm", ".exe", ".js", ".zip", ".iso", ".scr", ".vbs")
_SUBJECT_KEYWORDS = (
    "urgent",
    "suspend",
    "overdue",
    "immediately",
    "verify",
    "won",
    "winner",
    "prize",
    "gift",
    "today",
    "confidential",
)
_BODY_KEYWORDS = ("bank transfer", "wire transfer", "gift card", "upi")


# AI-assisted (Gemini via Antigravity), checked by me
def _registered_domain(domain):
    """Return the last two dot-separated labels of a domain in lower case, or None."""
    if not domain:
        return None
    cleaned = domain.strip().lower().rstrip(".")
    parts = cleaned.split(".")
    if len(parts) < 2 or not all(parts):
        return None
    return ".".join(parts[-2:])


# AI-assisted (Gemini via Antigravity), checked by me
def load_email(path):
    """Parse an .eml file from disk using email.policy.default."""
    with open(path, "rb") as f:
        return email.parser.BytesParser(policy=email.policy.default).parse(f)


# AI-assisted (Gemini via Antigravity), checked by me
def auth_results(msg):
    """Extract spf, dkim, and dmarc states from all Authentication-Results headers."""
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for header in msg.get_all("Authentication-Results", []):
        for match in _AUTH_RE.finditer(str(header)):
            key = match.group(1).lower()
            val = match.group(2).lower()
            if val != "none":
                results[key] = val
    return results


# AI-assisted (Gemini via Antigravity), checked by me
def sender_domains(msg):
    """Extract lower-case domains for From, Return-Path, and Reply-To headers."""
    header_map = {
        "from": "From",
        "return_path": "Return-Path",
        "reply_to": "Reply-To",
    }
    domains = {}
    for key, hdr in header_map.items():
        raw = msg.get(hdr)
        if not raw:
            domains[key] = None
            continue
        addr = email.utils.parseaddr(str(raw))[1]
        if "@" in addr:
            dom = addr.rsplit("@", 1)[1].strip().lower()
            domains[key] = dom or None
        else:
            domains[key] = None
    return domains


# AI-assisted (Gemini via Antigravity), checked by me
def body_texts(msg):
    """Return a list of (content_type, content) tuples for non-attachment text parts."""
    parts = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment" or part.get_filename() is not None:
            continue
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            parts.append((ctype, part.get_content()))
    return parts


# AI-assisted (Gemini via Antigravity), checked by me
def extract_urls(msg):
    """Return unique A-Z sorted http/https URLs extracted from email body texts."""
    urls = set()
    for _ctype, text in body_texts(msg):
        for match in _URL_RE.finditer(text):
            cleaned = match.group(0).rstrip(".,)")
            if cleaned:
                urls.add(cleaned)
    return sorted(urls)


# AI-assisted (Gemini via Antigravity), checked by me
class _LinkParser(HTMLParser):
    """HTML parser collecting (visible_text, href) pairs for anchor tags."""

    def __init__(self):
        super().__init__()
        self._in_a = False
        self._href = ""
        self._buf = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = ""
            for k, v in attrs:
                if k.lower() == "href" and v is not None:
                    href = v.strip()
                    break
            self._in_a = True
            self._href = href
            self._buf = []

    def handle_data(self, data):
        if self._in_a:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._in_a:
            visible = "".join(self._buf).strip()
            if self._href:
                self.links.append((visible, self._href))
            self._in_a = False
            self._href = ""
            self._buf = []


# AI-assisted (Gemini via Antigravity), checked by me
def link_mismatches(msg):
    """Detect <a> tags whose visible URL text domain differs from the href domain."""
    mismatches = []
    for ctype, text in body_texts(msg):
        if ctype != "text/html":
            continue
        parser = _LinkParser()
        parser.feed(text)
        parser.close()
        for visible, href in parser.links:
            if visible.lower().startswith("http"):
                if sec_utils.url_domain(visible) != sec_utils.url_domain(href):
                    mismatches.append((visible, href))
    return mismatches


# AI-assisted (Gemini via Antigravity), checked by me
def attachments(msg):
    """Return metadata dicts (filename, size, sha256) for email attachments."""
    items = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename is None:
            continue
        data = part.get_payload(decode=True) or b""
        items.append({
            "filename": filename,
            "size": len(data),
            "sha256": sec_utils.sha256_hex(data),
        })
    return items


# AI-assisted (Gemini via Antigravity), checked by me
def originating_ip(msg):
    """Extract the bracketed IPv4 address from the bottom-most Received header."""
    received = msg.get_all("Received", [])
    if not received:
        return None
    match = _IP_BRACKET_RE.search(str(received[-1]))
    return match.group(1) if match else None


# AI-assisted (Gemini via Antigravity), checked by me
def is_lookalike(domain):
    """Return True if an untrusted domain contains a label segment within edit distance 2 of BRAND."""
    if not domain:
        return False
    cleaned = domain.strip().lower().rstrip(".")
    labels = cleaned.split(".")
    if len(labels) < 2 or not all(labels):
        return False
    reg = ".".join(labels[-2:])
    if reg == TRUSTED:
        return False
    for part in labels[-2].split("-"):
        if part and sec_utils.levenshtein(part, BRAND) <= 2:
            return True
    return False


# AI-assisted (Gemini via Antigravity), checked by me
def score_email(msg):
    """Score an email across 12 phishing indicators and return (score, reasons)."""
    score = 0
    reasons = []
    auth = auth_results(msg)
    domains = sender_domains(msg)
    urls = extract_urls(msg)
    mismatches = link_mismatches(msg)
    atts = attachments(msg)
    subject = str(msg.get("Subject", "")).lower()
    body = " ".join(text for _ctype, text in body_texts(msg)).lower()

    if auth["spf"] != "pass":
        score += 2
        reasons.append(f"SPF {auth['spf']}")
    if auth["dkim"] != "pass":
        score += 1
        reasons.append(f"DKIM {auth['dkim']}")
    if auth["dmarc"] == "fail":
        score += 2
        reasons.append("DMARC fail")
    if domains["reply_to"] and domains["reply_to"] != domains["from"]:
        score += 2
        reasons.append("Reply-To domain mismatch")
    if domains["return_path"] and domains["return_path"] != domains["from"]:
        score += 1
        reasons.append("Return-Path domain mismatch")
    if is_lookalike(domains["from"]):
        score += 3
        reasons.append(f"Lookalike From domain ({domains['from']})")
    if mismatches:
        score += 3
        reasons.append("Mismatched link text and href domain")
    if any(is_lookalike(sec_utils.url_domain(u)) for u in urls):
        score += 2
        reasons.append("Lookalike URL domain in body")
    if any(u.lower().startswith("http://") for u in urls):
        score += 1
        reasons.append("Cleartext http:// URL in body")
    if any(att["filename"].lower().endswith(_SUSPICIOUS_EXTS) for att in atts):
        score += 2
        reasons.append("Suspicious attachment extension")
    if any(kw in subject for kw in _SUBJECT_KEYWORDS):
        score += 1
        reasons.append("Urgency or lure keyword in subject")
    if any(kw in body for kw in _BODY_KEYWORDS):
        score += 2
        reasons.append("Financial transfer lure in body")

    return score, reasons


# AI-assisted (Gemini via Antigravity), checked by me
def verdict(score):
    """Map numeric risk score to 'phishing', 'suspicious', or 'clean'."""
    if score >= 6:
        return "phishing"
    if score >= 3:
        return "suspicious"
    return "clean"


# AI-assisted (Gemini via Antigravity), checked by me
def analyse(path):
    """Load, score, and summarize a single .eml file."""
    msg = load_email(path)
    score, reasons = score_email(msg)
    return {
        "file": os.path.basename(path),
        "from": str(msg.get("From", "")),
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons,
    }


# AI-assisted (Gemini via Antigravity), checked by me
def iocs(path):
    """Extract defanged IP, domain, URL, and raw sha256 IOC tuples from an .eml file."""
    source = os.path.basename(path)
    msg = load_email(path)
    rows = []

    ip = originating_ip(msg)
    if ip is not None:
        rows.append(("ip", sec_utils.defang(ip), source))

    urls = extract_urls(msg)
    raw_domains = set()
    for dom in sender_domains(msg).values():
        if dom and _registered_domain(dom) != TRUSTED:
            raw_domains.add(dom)
    for url in urls:
        dom = sec_utils.url_domain(url)
        if dom and _registered_domain(dom) != TRUSTED:
            raw_domains.add(dom)
    for dom in sorted(raw_domains):
        rows.append(("domain", sec_utils.defang(dom), source))

    for url in urls:
        if _registered_domain(sec_utils.url_domain(url)) != TRUSTED:
            rows.append(("url", sec_utils.defang(url), source))

    for att in attachments(msg):
        rows.append(("sha256", att["sha256"], source))

    return rows


# AI-assisted (Gemini via Antigravity), checked by me
def write_iocs(rows, path="out/iocs.csv"):
    """Write (type, value, source) IOC tuples to UTF-8 CSV and return the path."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["type", "value", "source"])
        writer.writerows(rows)
    return path


# AI-assisted (Gemini via Antigravity), checked by me
def main(argv=None):
    """Analyse all .eml files in data/emails and export IOCs for phishing verdicts."""
    _ = argv
    all_iocs = []
    for path in sorted(glob.glob("data/emails/*.eml")):
        res = analyse(path)
        auth = res["auth"]
        print(
            f"{res['file']}: score {res['score']} -> {res['verdict']} "
            f"(spf={auth['spf']} dkim={auth['dkim']} dmarc={auth['dmarc']})"
        )
        if res["verdict"] == "phishing":
            all_iocs.extend(iocs(path))
    out_path = write_iocs(all_iocs)
    print(f"IOCs: {len(all_iocs)} saved to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
