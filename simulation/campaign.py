"""
Builds an awareness-training campaign: takes a list of (name, user_id) pairs
and a template, and generates a personalized tracking link for each user
pointing at the local training server (simulation/tracker.py).

No emails are actually sent anywhere by this module — by default it just
writes the rendered messages to disk / prints them, so you can plug in your
own authorized, opt-in mail-sending mechanism (e.g. your org's approved
mailing tool) if and only if you have signed off on running a real
campaign. See docs/ETHICS.md.
"""
import csv
import json
import os
import secrets
from datetime import datetime, timezone

from . import templates as tpl

CAMPAIGNS_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "campaigns")


def load_users(csv_path):
    users = []
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            users.append({"user_id": row["user_id"], "name": row["name"]})
    return users


def build_campaign(name: str, users_csv: str, template_id: str, base_url: str = "http://localhost:5000"):
    os.makedirs(CAMPAIGNS_DIR, exist_ok=True)
    users = load_users(users_csv)

    campaign = {
        "name": name,
        "template_id": template_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "messages": [],
    }

    for user in users:
        token = secrets.token_urlsafe(12)
        tracking_link = f"{base_url}/track/{token}"
        rendered = tpl.render(template_id, name=user["name"], tracking_link=tracking_link)
        campaign["messages"].append({
            "user_id": user["user_id"],
            "name": user["name"],
            "token": token,
            "subject": rendered["subject"],
            "body": rendered["body"],
            "clicked": False,
            "clicked_at": None,
        })

    out_path = os.path.join(CAMPAIGNS_DIR, f"{name.replace(' ', '_')}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(campaign, f, indent=2)

    return out_path, campaign


def print_campaign_preview(campaign, limit=2):
    print(f"Campaign: {campaign['name']}  (template: {campaign['template_id']})")
    print(f"Recipients: {len(campaign['messages'])}")
    for msg in campaign["messages"][:limit]:
        print("-" * 60)
        print(f"To: {msg['name']} ({msg['user_id']})")
        print(f"Subject: {msg['subject']}")
        print(msg["body"])
    if len(campaign["messages"]) > limit:
        print(f"... and {len(campaign['messages']) - limit} more.")
