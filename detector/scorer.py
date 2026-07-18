"""
Combines the rule-based heuristics (email_analyzer / url_analyzer) with the
ML classifier's probability into a single, explainable risk report.
"""
import os
from dataclasses import dataclass, field

from . import email_analyzer, ml_classifier


@dataclass
class CombinedReport:
    subject: str
    from_addr: str
    heuristic_score: int
    ml_probability: float
    final_score: int
    verdict: str
    reasons: list = field(default_factory=list)
    url_findings: list = field(default_factory=list)


def score_email_text(raw_email_text: str, body_only_text: str = None) -> CombinedReport:
    """
    raw_email_text: full RFC822 email text (headers + body) for the heuristic analyzer.
    body_only_text: optional plain text to feed the ML model; if omitted, the
                    heuristic analyzer's extracted body/subject is reused.
    """
    finding = email_analyzer.analyze_email_text(raw_email_text)

    ml_input = body_only_text or (finding.subject + " " + " ".join(
        f.url for f in finding.url_findings
    ))
    ml_prob = 0.0
    model_path = ml_classifier.MODEL_PATH
    if os.path.exists(model_path):
        try:
            ml_prob = ml_classifier.predict_proba(ml_input, model_path)
        except Exception:
            ml_prob = 0.0

    # Blend: 60% heuristics, 40% ML probability (scaled to 0-100)
    final = round(finding.score * 0.6 + (ml_prob * 100) * 0.4)
    final = min(final, 100)

    if final >= 60:
        verdict = "likely phishing"
    elif final >= 30:
        verdict = "suspicious"
    else:
        verdict = "likely benign"

    return CombinedReport(
        subject=finding.subject,
        from_addr=finding.from_addr,
        heuristic_score=finding.score,
        ml_probability=round(ml_prob, 3),
        final_score=final,
        verdict=verdict,
        reasons=finding.reasons,
        url_findings=finding.url_findings,
    )
