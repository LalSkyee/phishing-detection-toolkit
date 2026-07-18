"""
Shared feature-extraction helpers used by both the URL analyzer and the
email analyzer.
"""
import re
from urllib.parse import urlparse

# Brands most commonly impersonated in phishing — used only to flag
# *lookalike* domains (typosquatting), never to build lookalikes ourselves.
COMMON_BRANDS = [
    "paypal", "microsoft", "apple", "amazon", "google", "netflix",
    "bankofamerica", "wellsfargo", "chase", "facebook", "instagram",
    "linkedin", "dropbox", "docusign", "outlook", "office365",
]

SUSPICIOUS_TLDS = {
    ".zip", ".mov", ".xyz", ".top", ".gq", ".tk", ".ml", ".cf", ".ga",
    ".click", ".link", ".work", ".country", ".rest",
}

URGENCY_WORDS = [
    "urgent", "immediately", "verify your account", "suspended",
    "act now", "limited time", "click here", "confirm your identity",
    "unusual activity", "password will expire", "final notice",
    "your account will be closed", "unauthorized access",
]

def levenshtein(a: str, b: str) -> int:
    """Simple edit-distance implementation (no external deps required)."""
    if a == b:
        return 0
    if len(a) == 0:
        return len(b)
    if len(b) == 0:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr[j] = min(
                prev[j] + 1,       # deletion
                curr[j - 1] + 1,   # insertion
                prev[j - 1] + cost  # substitution
            )
        prev = curr
    return prev[-1]


def closest_brand(domain: str, threshold: int = 2):
    """
    Returns (brand, distance) if `domain` is suspiciously close to a
    well-known brand name (but isn't it exactly), else None.

    Checks the full first label of the domain (e.g. "paypa1-secure-login")
    as well as each hyphen-separated token within it (e.g. "paypa1",
    "secure", "login"), since phishing domains commonly bury a lookalike
    brand token among other words.
    """
    first_label = domain.split(".")[0].lower()
    if first_label in COMMON_BRANDS:
        return None  # exact match to the real brand name, not a lookalike

    candidates = {first_label} | set(first_label.split("-"))
    best = None
    for candidate in candidates:
        if not candidate or candidate in COMMON_BRANDS:
            continue
        for brand in COMMON_BRANDS:
            dist = levenshtein(candidate, brand)
            if dist <= threshold and dist > 0:
                if best is None or dist < best[1]:
                    best = (brand, dist)
    return best


def is_ip_address(host: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))


def extract_urls(text: str):
    return re.findall(r"https?://[^\s\"'<>\)]+", text)


def domain_of(url: str) -> str:
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return ""


def count_urgency_phrases(text: str) -> int:
    lower = text.lower()
    return sum(1 for phrase in URGENCY_WORDS if phrase in lower)


def has_suspicious_tld(domain: str) -> bool:
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def has_many_subdomains(domain: str, limit: int = 3) -> bool:
    # e.g. "login.secure.account.paypal.verify-user.com" -> lots of dots
    return domain.count(".") > limit
