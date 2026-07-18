"""
Heuristic analysis of a single URL to flag likely phishing / fake-website
characteristics. Pure heuristics — no network calls required, so it's safe
to run against untrusted URLs without ever visiting them.
"""
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import features as feat


@dataclass
class UrlFinding:
    url: str
    domain: str
    score: int  # 0-100, higher = more suspicious
    reasons: list = field(default_factory=list)

    @property
    def verdict(self):
        if self.score >= 60:
            return "likely phishing"
        if self.score >= 30:
            return "suspicious"
        return "likely benign"


def analyze_url(url: str) -> UrlFinding:
    reasons = []
    score = 0

    parsed = urlparse(url)
    host = parsed.netloc.lower()
    # strip port if present
    host_no_port = host.split(":")[0]

    if feat.is_ip_address(host_no_port):
        score += 30
        reasons.append("Link uses a raw IP address instead of a domain name")

    if "@" in url:
        score += 25
        reasons.append("URL contains '@', which browsers use to hide the real destination")

    if parsed.scheme != "https":
        score += 10
        reasons.append("Link does not use HTTPS")

    brand_hit = feat.closest_brand(host_no_port)
    if brand_hit:
        brand, dist = brand_hit
        score += 45
        reasons.append(
            f"Domain looks like a misspelled/lookalike version of '{brand}' "
            f"(edit distance {dist})"
        )

    if feat.has_suspicious_tld(host_no_port):
        score += 15
        reasons.append(f"Uses a top-level domain often abused for phishing ({host_no_port.split('.')[-1]})")

    if feat.has_many_subdomains(host_no_port):
        score += 15
        reasons.append("Unusually many subdomains, often used to bury the real domain")

    first_label = host_no_port.split(".")[0]
    if first_label.count("-") >= 2:
        score += 10
        reasons.append("Domain name uses multiple hyphens, often used to bury a lookalike brand name")

    if len(url) > 90:
        score += 5
        reasons.append("Unusually long URL")

    if re.search(r"(login|verify|secure|account|update|reset|confirm)", parsed.path.lower()):
        score += 5
        reasons.append("Path contains credential-related keywords (login/verify/secure/update)")

    score = min(score, 100)
    return UrlFinding(url=url, domain=host_no_port, score=score, reasons=reasons)


def analyze_urls(urls):
    return [analyze_url(u) for u in urls]
