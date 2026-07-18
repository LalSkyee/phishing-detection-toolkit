"""
Heuristic analysis of an email (headers + body) for phishing indicators.
Works on plain .eml files or raw strings.
"""
import email
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser, Parser

from . import features as feat
from .url_analyzer import analyze_url


@dataclass
class EmailFinding:
    subject: str
    from_addr: str
    score: int
    reasons: list = field(default_factory=list)
    url_findings: list = field(default_factory=list)

    @property
    def verdict(self):
        if self.score >= 60:
            return "likely phishing"
        if self.score >= 30:
            return "suspicious"
        return "likely benign"


def _get_body_text(msg) -> str:
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    parts.append(part.get_content())
                except Exception:
                    pass
        return "\n".join(parts)
    try:
        return msg.get_content()
    except Exception:
        return ""


def analyze_email_bytes(raw: bytes) -> EmailFinding:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    return _analyze_message(msg)


def analyze_email_text(raw: str) -> EmailFinding:
    msg = Parser(policy=policy.default).parsestr(raw)
    return _analyze_message(msg)


def _analyze_message(msg) -> EmailFinding:
    reasons = []
    score = 0

    subject = msg.get("subject", "") or ""
    from_addr = msg.get("from", "") or ""
    reply_to = msg.get("reply-to", "") or ""
    body = _get_body_text(msg)

    # 1. Display name / actual address mismatch, e.g. "PayPal Support <foo@random.net>"
    from_domain = from_addr.split("@")[-1].rstrip(">").strip().lower() if "@" in from_addr else ""
    if from_domain:
        brand_hit = feat.closest_brand(from_domain)
        if brand_hit:
            brand, dist = brand_hit
            score += 30
            reasons.append(
                f"Sender domain '{from_domain}' looks like a lookalike for '{brand}'"
            )

    display_name = from_addr.split("<")[0].strip().lower()
    for brand in feat.COMMON_BRANDS:
        if brand in display_name and brand not in from_domain:
            score += 25
            reasons.append(
                f"Display name mentions '{brand}' but the actual sending domain "
                f"('{from_domain}') does not match"
            )
            break

    # 2. Reply-To differs from From (classic redirect-the-reply trick)
    if reply_to and reply_to.lower() not in from_addr.lower():
        score += 15
        reasons.append(f"Reply-To ({reply_to}) differs from From address")

    # 3. Urgency / pressure language
    urgency_hits = feat.count_urgency_phrases(subject + " " + body)
    if urgency_hits:
        score += min(urgency_hits * 8, 24)
        reasons.append(f"Contains {urgency_hits} urgency/pressure phrase(s) typical of phishing")

    # 4. Links in the body
    urls = feat.extract_urls(body)
    url_findings = [analyze_url(u) for u in urls]
    if url_findings:
        max_url_score = max(f.score for f in url_findings)
        score += round(max_url_score * 0.4)  # weight link risk into overall score
        risky = [f for f in url_findings if f.score >= 30]
        if risky:
            reasons.append(f"{len(risky)} suspicious link(s) found in the body")

    # 5. Generic greeting (weak signal, small weight)
    if body and not any(g in body.lower()[:200] for g in ["hi ", "hello ", "dear "]):
        pass  # left as an easy feature to extend

    score = min(score, 100)
    return EmailFinding(
        subject=subject,
        from_addr=from_addr,
        score=score,
        reasons=reasons,
        url_findings=url_findings,
    )
