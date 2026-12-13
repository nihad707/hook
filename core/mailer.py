"""Optional e-mail (stdlib smtplib). With no HOOK_SMTP_HOST nothing leaves the process: the message is logged so a
self-hosted install without SMTP can still copy a reset link from the log. Sending never raises into a request."""
from __future__ import annotations

import logging
import smtplib
import ssl
import threading
from email.message import EmailMessage

from core.config import settings

log = logging.getLogger("hook.mail")
SENT: list[dict] = []          # test hook: last messages handed to send() when no SMTP is configured (bounded)


def _api_mode() -> bool:
    return settings.MAIL_API in ("brevo", "resend") and bool(settings.MAIL_API_KEY and settings.SMTP_FROM)


def enabled() -> bool:
    return _api_mode() or bool(settings.SMTP_HOST and settings.SMTP_FROM)


def _deliver_api(to: str, subject: str, body: str) -> bool:
    import json
    import urllib.request
    try:
        if settings.MAIL_API == "brevo":
            url, headers = "https://api.brevo.com/v3/smtp/email", {"api-key": settings.MAIL_API_KEY}
            data = {"sender": {"email": settings.SMTP_FROM}, "to": [{"email": to}], "subject": subject, "textContent": body}
        else:
            url, headers = "https://api.resend.com/emails", {"Authorization": "Bearer " + settings.MAIL_API_KEY}
            data = {"from": settings.SMTP_FROM, "to": [to], "subject": subject, "text": body}
        req = urllib.request.Request(url, data=json.dumps(data).encode(), method="POST",
                                     headers={**headers, "Content-Type": "application/json", "Accept": "application/json",
                                              "User-Agent": "hook-cloud/7"})
        with urllib.request.urlopen(req, timeout=10) as r:      # noqa: S310 (fixed https URL)
            return 200 <= r.status < 300
    except Exception as exc:
        detail = getattr(exc, "code", "") or type(exc).__name__
        log.warning("mail API delivery failed: %s", detail)
        return False


def _deliver(msg: EmailMessage) -> bool:
    try:
        ctx = ssl.create_default_context()
        if settings.SMTP_SSL:
            srv = smtplib.SMTP_SSL(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10, context=ctx)
        else:
            srv = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10)
            srv.starttls(context=ctx)
        with srv:
            if settings.SMTP_USER:
                srv.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            srv.send_message(msg)
        return True
    except Exception as exc:
        log.warning("mail delivery failed: %s", type(exc).__name__)
        return False


def send(to: str, subject: str, body: str, *, background: bool = True) -> bool:
    """True = handed to SMTP (or logged when SMTP is not configured)."""
    if "\n" in to or "\r" in to or "\n" in subject or "\r" in subject:
        return False                       # header injection guard
    if not enabled():
        log.warning("mail (SMTP not configured) to=%s subject=%s\n%s", to, subject, body)
        SENT.append({"to": to, "subject": subject, "body": body})
        del SENT[:-20]
        return True
    if _api_mode():
        if background:
            threading.Thread(target=_deliver_api, args=(to, subject, body), daemon=True).start()
            return True
        return _deliver_api(to, subject, body)
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.SMTP_FROM, to, subject
    msg.set_content(body)
    if background:
        threading.Thread(target=_deliver, args=(msg,), daemon=True).start()
        return True
    return _deliver(msg)
