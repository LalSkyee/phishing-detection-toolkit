#!/usr/bin/env python3
"""
End-to-end CLI demo for the phishing detection & (safe) simulation toolkit.

Usage:
  python demo.py detect --train
  python demo.py check-url "http://paypa1-secure-login.com/reset"
  python demo.py check-email samples/example_phish.eml
  python demo.py simulate --campaign-name "Q3 Awareness Test" --users data/sample_users.csv --template password-expiry
"""
import argparse
import sys

from detector import ml_classifier, scorer, url_analyzer
from simulation import campaign as camp


def cmd_detect(args):
    if args.train:
        print("Training ML classifier on data/sample_emails.csv ...")
        result = ml_classifier.train()
        print(f"Train size: {result['n_train']}, Test size: {result['n_test']}")
        print(f"Accuracy: {result['accuracy']:.2f}")
        print(result["report"])
    else:
        print("Nothing to do — pass --train to (re)train the model.")


def cmd_check_url(args):
    finding = url_analyzer.analyze_url(args.url)
    print(f"URL: {finding.url}")
    print(f"Domain: {finding.domain}")
    print(f"Risk score: {finding.score}/100  ->  {finding.verdict}")
    if finding.reasons:
        print("Reasons:")
        for r in finding.reasons:
            print(f"  - {r}")


def cmd_check_email(args):
    with open(args.path, "r", encoding="utf-8") as f:
        raw = f.read()
    report = scorer.score_email_text(raw)
    print(f"Subject: {report.subject}")
    print(f"From: {report.from_addr}")
    print(f"Heuristic score: {report.heuristic_score}/100")
    print(f"ML phishing probability: {report.ml_probability}")
    print(f"Final score: {report.final_score}/100  ->  {report.verdict}")
    if report.reasons:
        print("Reasons:")
        for r in report.reasons:
            print(f"  - {r}")
    if report.url_findings:
        print("Links found:")
        for uf in report.url_findings:
            print(f"  - {uf.url}  (score {uf.score}, {uf.verdict})")


def cmd_simulate(args):
    out_path, campaign = camp.build_campaign(
        name=args.campaign_name,
        users_csv=args.users,
        template_id=args.template,
        base_url=args.base_url,
    )
    print(f"Campaign written to: {out_path}\n")
    camp.print_campaign_preview(campaign)
    print("\nTo track clicks, run: python -m simulation.tracker")
    print(f"Then check results at: {args.base_url}/report/{args.campaign_name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p_detect = sub.add_parser("detect", help="Train/evaluate the ML phishing classifier")
    p_detect.add_argument("--train", action="store_true")
    p_detect.set_defaults(func=cmd_detect)

    p_url = sub.add_parser("check-url", help="Score a single URL for phishing indicators")
    p_url.add_argument("url")
    p_url.set_defaults(func=cmd_check_url)

    p_email = sub.add_parser("check-email", help="Score a .eml file for phishing indicators")
    p_email.add_argument("path")
    p_email.set_defaults(func=cmd_check_email)

    p_sim = sub.add_parser("simulate", help="Build a local, safe awareness-training campaign")
    p_sim.add_argument("--campaign-name", required=True)
    p_sim.add_argument("--users", required=True)
    p_sim.add_argument("--template", default="password-expiry",
                        choices=["password-expiry", "shared-document", "it-support"])
    p_sim.add_argument("--base-url", default="http://localhost:5000")
    p_sim.set_defaults(func=cmd_simulate)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    sys.exit(main())
