"""
Local Flask app that receives clicks on training-campaign links and shows a
"you just clicked a simulated phishing link" education page. It logs the
click for reporting purposes only (timestamp + which template/user token) —
it never asks for or stores a password, and never impersonates a real login
page.

Run with: python -m simulation.tracker
Then click a training link like http://localhost:5000/track/<token>
"""
import glob
import json
import os
from datetime import datetime, timezone

from flask import Flask, render_template_string

CAMPAIGNS_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "campaigns")

app = Flask(__name__)

TRAINING_PAGE = """
<!doctype html>
<html>
<head><title>Security Awareness Training</title></head>
<body style="font-family: sans-serif; max-width: 600px; margin: 60px auto;">
  <h1>🎣 This was a simulated phishing test</h1>
  <p>You just clicked a link from a security-awareness training email.
     In a real attack, this link could have led to credential theft or malware.</p>
  <h3>What to look for next time:</h3>
  <ul>
    <li>Urgent or threatening language ("act now", "account suspended")</li>
    <li>Sender display name that doesn't match the actual email address</li>
    <li>Links that don't go where the text says they go — hover before you click</li>
    <li>Requests to "verify" or "confirm" your account out of the blue</li>
  </ul>
  <p>Thanks for participating — this helps make our organization more secure.
     Questions? Contact your security team.</p>
</body>
</html>
"""


def _find_campaign_and_message(token):
    for path in glob.glob(os.path.join(CAMPAIGNS_DIR, "*.json")):
        with open(path, encoding="utf-8") as f:
            campaign = json.load(f)
        for msg in campaign["messages"]:
            if msg["token"] == token:
                return path, campaign, msg
    return None, None, None


@app.route("/track/<token>")
def track(token):
    path, campaign, msg = _find_campaign_and_message(token)
    if msg is not None and not msg["clicked"]:
        msg["clicked"] = True
        msg["clicked_at"] = datetime.now(timezone.utc).isoformat()
        with open(path, "w", encoding="utf-8") as f:
            json.dump(campaign, f, indent=2)
    return render_template_string(TRAINING_PAGE)


@app.route("/report/<campaign_name>")
def report(campaign_name):
    path = os.path.join(CAMPAIGNS_DIR, f"{campaign_name.replace(' ', '_')}.json")
    if not os.path.exists(path):
        return {"error": "campaign not found"}, 404
    with open(path, encoding="utf-8") as f:
        campaign = json.load(f)
    total = len(campaign["messages"])
    clicked = sum(1 for m in campaign["messages"] if m["clicked"])
    return {
        "campaign": campaign["name"],
        "total_recipients": total,
        "clicked": clicked,
        "click_rate": round(clicked / total, 3) if total else 0,
    }


if __name__ == "__main__":
    os.makedirs(CAMPAIGNS_DIR, exist_ok=True)
    app.run(debug=False, port=5000)
