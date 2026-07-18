# Simulation internals

**Read `docs/ETHICS.md` before using this for anything beyond your own local demo.**

## How it works

1. `templates.py` holds generic, watermarked training-email templates. They describe the
   scenario ("this is a training exercise about password-expiry phishing") rather than
   impersonating a real company or person.
2. `campaign.py` takes a CSV of `(user_id, name)` and a template, and generates a unique
   tracking token + link per recipient. It writes the whole campaign (including rendered
   message text) to `data/campaigns/<name>.json`. **It does not send anything** — wiring up
   actual delivery to real recipients is left to you, and should only happen after you've
   gone through the authorization checklist in `docs/ETHICS.md`.
3. `tracker.py` is a small local Flask app. When a tracking link is opened, it marks that
   recipient as "clicked" in the campaign JSON and shows a page explaining it was a
   training exercise, with tips on spotting real phishing. It never asks for a password or
   any credential.
4. `/report/<campaign_name>` returns click-rate stats for a campaign as JSON, useful for a
   post-campaign debrief.

## Extending this safely

If you want to actually deliver these to real employees:
- Use your organization's already-approved mail-sending mechanism (not raw SMTP spoofing).
- Send from an address that's clearly internal/IT-security-owned — do not spoof a
  colleague's or vendor's real address.
- Get the sign-offs in `docs/ETHICS.md` first.

If you need enterprise features (scheduling, richer templates, SSO-aware reporting,
compliance-ready audit trails), an established platform like GoPhish or a vendor tool
(KnowBe4, Microsoft Defender Attack Simulator) will save you a lot of this plumbing and
comes with more mature consent/reporting workflows than this educational project.
