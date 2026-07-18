# Phishing Attack Simulation & Detection Toolkit

A learning project for security awareness training and phishing detection, built in Python.

It has two halves:

1. **Detector** — analyzes emails and URLs for phishing indicators (suspicious links,
   spoofed domains, urgency language, lookalike brand names, header anomalies) and scores
   them with a lightweight ML classifier.
2. **Simulator** — generates realistic-looking (but clearly watermarked) training emails
   for an *internal, authorized* phishing-awareness campaign, and tracks who clicked, so
   you can measure and improve organizational awareness. Clicks land on an in-house
   "you just clicked a simulated phishing link" training page — there is no credential
   harvesting, no lookalike login clone, and no real message spoofing.

## ⚠️ Read this before you use it

Phishing simulation on real people is a form of social engineering. Even when done for
good reasons (security training), it can be legally and ethically fraught if done wrong.
Before running any simulated campaign:

- **Get written authorization** from whoever owns the systems/users you're testing
  (management, legal, IT security) — never target people who haven't consented to be
  part of an authorized program.
- **Only test people in your own organization**, never external/third parties.
- **Disclose after the fact** (org-wide "here's what we learned" debrief), and never use
  results punitively against individuals.
- **Don't reuse this code to impersonate real senders or clone real login pages** — that
  crosses from "awareness training" into building an actual phishing kit, which is illegal
  to use against anyone who hasn't explicitly agreed to be tested, and this project is not
  designed to do that (see "What this project deliberately does NOT do" below).
- If you need an enterprise-grade simulation platform, look at established, audited tools
  built for this exact purpose (e.g. **GoPhish**, **Microsoft Defender Attack Simulator**,
  **KnowBe4**) — they have mature consent/reporting workflows this toy project doesn't.

## What this project deliberately does NOT do

- No cloning of real companies' login pages.
- No spoofed "From" addresses impersonating real senders.
- No credential capture of any kind.
- No sending to real, non-consenting recipients — the included "mailer" only writes to
  a local mailbox / prints to console by default.

## Project layout

```
phishing-detection-toolkit/
├── detector/
│   ├── url_analyzer.py       # URL/domain heuristics (typosquatting, IP links, TLD risk, etc.)
│   ├── email_analyzer.py     # Header + body heuristics (urgency language, mismatched links, etc.)
│   ├── ml_classifier.py      # Lightweight text classifier (TF-IDF + Logistic Regression)
│   ├── features.py           # Shared feature extraction
│   └── scorer.py             # Combines heuristics + ML into one risk score/report
├── simulation/
│   ├── templates.py          # Watermarked training-email templates
│   ├── campaign.py           # Builds a campaign, generates per-user tracking links
│   └── tracker.py            # Local click-tracking + reporting (Flask app)
├── data/
│   └── sample_emails.csv     # Small labeled sample dataset for training/demo
├── tests/
│   └── test_detector.py
├── docs/
│   └── ETHICS.md
├── demo.py                    # End-to-end CLI demo
├── requirements.txt
└── README.md
```

## Quickstart

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Train + demo the detector on the sample dataset
python demo.py detect --train

# Score a single URL
python demo.py check-url "http://paypa1-secure-login.com/reset"

# Score a raw email file
python demo.py check-email samples/example_phish.eml

# Build a local, safe training campaign (no real sending)
python demo.py simulate --campaign-name "Q3 Awareness Test" --users data/sample_users.csv
```

## How detection works

See `detector/README_DETECTOR.md` for details on the heuristics and the model.

## How the simulation works

See `simulation/README_SIMULATION.md` — campaigns generate personalized tracking links
that point at a local Flask app; when "clicked," the user is shown a page explaining it
was a training exercise and given tips, and the click is logged for reporting.

## License

MIT — for educational use. See `docs/ETHICS.md` before running anything against real users.
