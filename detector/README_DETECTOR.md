# Detector internals

## URL heuristics (`url_analyzer.py`)
Each check adds points to a 0-100 risk score:

| Check | Points | Why |
|---|---|---|
| Raw IP address instead of domain | 30 | Legit sites almost never link via bare IP |
| `@` in the URL | 25 | Classic trick to hide the real destination host |
| Not HTTPS | 10 | Weak signal alone, but adds up |
| Lookalike brand name (edit distance ≤2 from a known brand) | 45 | Typosquatting, e.g. `paypa1` |
| Risky TLD (`.tk`, `.xyz`, `.top`, ...) | 15 | Cheap/free TLDs are disproportionately abused |
| Many subdomains | 15 | Used to bury the real domain, e.g. `login.secure.paypal.evil.com` |
| Multiple hyphens in the domain label | 10 | `paypal-secure-login-verify.com` pattern |
| Credential keywords in path (`login`, `verify`, `reset`, ...) | 5 | Weak but relevant signal |
| Very long URL | 5 | Weak signal |

Score ≥60 → "likely phishing", ≥30 → "suspicious", else "likely benign".

## Email heuristics (`email_analyzer.py`)
- Sender domain lookalike-brand check (reuses the URL logic).
- Display-name / actual-domain mismatch ("PayPal Support" from a non-PayPal domain).
- Reply-To differs from From.
- Urgency/pressure language count (from a fixed phrase list).
- Any links found in the body are scored with `url_analyzer` and folded in.

## ML classifier (`ml_classifier.py`)
TF-IDF (1-2 grams) + Logistic Regression, trained on `data/sample_emails.csv` (20 rows —
enough to demo the pipeline, not enough to be a real production model). To get a useful
model, retrain on a real, larger, properly-labeled dataset such as the public
[Phishing Email Dataset on Kaggle] or your own organization's reported-phishing corpus
(with permission), then point `ml_classifier.train(path=...)` at it.

## Combined score (`scorer.py`)
`final_score = 0.6 * heuristic_score + 0.4 * (ml_probability * 100)`

The blend is deliberately simple and easy to explain in a report; feel free to tune the
weights once you've evaluated against your own labeled data.
