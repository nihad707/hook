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


def enabled() -> bool:
    return bool(settings.SMTP_HOST and settings.SMTP_FROM)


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
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.SMTP_FROM, to, subject
    msg.set_content(body)
    if background:
        threading.Thread(target=_deliver, args=(msg,), daemon=True).start()
        return True
    return _deliver(msg)
