"""
Templates for INTERNAL, AUTHORIZED phishing-awareness training campaigns.

Every template is clearly a generic training scenario — none impersonate a
real company, real login page, or real individual. Each one contains the
{tracking_link} placeholder that campaign.py fills in with a per-user link
pointing at the local training/tracking server (never a credential form).
"""

TEMPLATES = [
    {
        "id": "password-expiry",
        "subject": "[Training] Action Required: Password Expiring Soon",
        "body": (
            "Hi {name},\n\n"
            "This is a security awareness exercise. In a real attack, an email like this "
            "would claim your password is about to expire and ask you to click a link to "
            "reset it.\n\n"
            "Would you have clicked this link? {tracking_link}\n\n"
            "(This is a simulated training message from your organization's security team.)"
        ),
    },
    {
        "id": "shared-document",
        "subject": "[Training] A document has been shared with you",
        "body": (
            "Hi {name},\n\n"
            "This is a security awareness exercise. Real attackers often send fake "
            "'shared document' notifications to get you to click a link.\n\n"
            "Would you have clicked this link? {tracking_link}\n\n"
            "(This is a simulated training message from your organization's security team.)"
        ),
    },
    {
        "id": "it-support",
        "subject": "[Training] IT Support: Mailbox Storage Almost Full",
        "body": (
            "Hi {name},\n\n"
            "This is a security awareness exercise. A common phishing pretext is a fake "
            "'IT support' message asking you to click a link to fix a mailbox/storage "
            "issue.\n\n"
            "Would you have clicked this link? {tracking_link}\n\n"
            "(This is a simulated training message from your organization's security team.)"
        ),
    },
]


def get_template(template_id: str):
    for t in TEMPLATES:
        if t["id"] == template_id:
            return t
    raise KeyError(f"No such template: {template_id}")


def render(template_id: str, name: str, tracking_link: str):
    t = get_template(template_id)
    return {
        "subject": t["subject"],
        "body": t["body"].format(name=name, tracking_link=tracking_link),
    }
