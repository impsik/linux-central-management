from email.message import EmailMessage
import smtplib
import ssl
from urllib.parse import urlsplit

import httpx

from ..config import settings
from .teams import post_teams_message


def configured():
    return [k for k, v in {
        "email": settings.policy_digest_recipient and settings.policy_digest_smtp,
        "slack": settings.policy_digest_slack,
        "teams": settings.policy_digest_teams and settings.teams_webhook_url,
    }.items() if v]


def deliver(channels, cve, counts):
    # Never send hostnames, raw agent output or repository credentials.
    text = "Linux Guardian · " + cve + " · " + ", ".join(f"{n} {state}" for state, n in counts.items())
    for channel in channels:
        if channel not in configured():
            raise ValueError("Channel not configured")
        if channel == "email":
            msg = EmailMessage()
            msg["Subject"], msg["From"] = "Linux Guardian watch " + cve, "linux-guardian@localhost"
            msg["To"] = settings.policy_digest_recipient
            msg.set_content(text)
            with smtplib.SMTP(settings.policy_digest_smtp, timeout=10) as smtp:
                if settings.policy_digest_smtp not in {"localhost", "127.0.0.1"}:
                    smtp.starttls(context=ssl.create_default_context())
                smtp.send_message(msg)
        elif channel == "slack":
            url = settings.policy_digest_slack.get_secret_value()
            if urlsplit(url).scheme != "https":
                raise ValueError("HTTPS required")
            httpx.post(url, json={"text": text}, timeout=10, follow_redirects=False).raise_for_status()
        elif channel == "teams":
            if urlsplit(settings.teams_webhook_url).scheme != "https":
                raise ValueError("HTTPS required")
            post_teams_message(settings.teams_webhook_url, cve, [text])
