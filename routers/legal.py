"""Privacy notice, terms and RFC 9116 security.txt, generated from the operator's environment (HOOK_COMPANY_NAME,
HOOK_CONTACT_EMAIL, HOOK_PUBLIC_URL, HOOK_SUBPROCESSORS). Nothing about the operator is invented: while those are unset
the pages say so. These are templates that describe how the software handles data; the operator's lawyer must review them."""
from __future__ import annotations

import html
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter
from fastapi.responses import HTMLResponse, PlainTextResponse

from core.config import settings

router = APIRouter()

_STYLE = ("body{font:16px/1.6 system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;color:#1a1a1a;background:#fff}"
          "h1,h2{line-height:1.25}a{color:#0b5fff}.note{background:#fff7e0;border:1px solid #f0d68a;padding:10px 14px;border-radius:8px}"
          "@media(prefers-color-scheme:dark){body{background:#111;color:#e8e8e8}.note{background:#2a2410;border-color:#6b5a1f}a{color:#7aa7ff}}")


def _e(v: str) -> str:
    return html.escape(v, quote=True)


def _page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
                        f'<title>{_e(title)} · HOOK</title><style>{_STYLE}</style></head><body><p><a href="/">← HOOK</a></p>{body}</body></html>',
                        headers={"Cache-Control": "public, max-age=3600"})


def _operator() -> str:
    return _e(settings.COMPANY_NAME) if settings.COMPANY_NAME else "the operator of this service"


def _contact() -> str:
    if settings.CONTACT_EMAIL:
        return f'<a href="mailto:{_e(settings.CONTACT_EMAIL)}">{_e(settings.CONTACT_EMAIL)}</a>'
    return "the contact address the operator publishes for this service"


def _draft_note() -> str:
    if settings.COMPANY_NAME and settings.CONTACT_EMAIL:
        return ""
    return ('<p class="note"><b>Draft.</b> The operator has not yet set HOOK_COMPANY_NAME and HOOK_CONTACT_EMAIL, so this page '
            "cannot name who is responsible for your data.</p>")


@router.get("/privacy", response_class=HTMLResponse, include_in_schema=False)
def privacy():
    subs = "".join(f"<li>{_e(s.strip())}</li>" for s in settings.SUBPROCESSORS.split(",") if s.strip())
    if settings.GEOIP == "ipwho":
        subs += "<li>ipwho.is — receives the attacker IP address (only addresses that touched a trap) to look up its country, city and network</li>"
    return _page("Privacy notice", f"""<h1>Privacy notice</h1>{_draft_note()}
<p>This service is run by {_operator()}. Questions and requests: {_contact()}.</p>
<h2>Two kinds of people, two kinds of data</h2>
<p><b>Account holders</b> (people who sign up to protect a website): e-mail address, a salted scrypt hash of the password
(we never store the password), project names, and the settings you save (alert webhook, alert e-mail, retention).
API keys are stored only as hashes.</p>
<p><b>Visitors to a protected website who request a trap path</b> (for example <code>/.env</code> or <code>/.git/config</code>,
paths no real visitor needs): the IP address, User-Agent, requested path, HTTP method, which request headers were present,
the query string with secret-looking values (tokens, passwords, keys) removed and replaced by a one-way fingerprint, and what the
fake world answered. Ordinary visitors to the customer's website are never sent to this service. Real customer data, cookies and
request bodies are never sent.</p>
<h2>Why</h2>
<p>To detect and study hostile automated activity against the account holder's website and to alert them (legitimate interest of
the account holder in the security of their systems). Account data is used to run your account and to send security messages you ask for.</p>
<h2>How long</h2>
<p>Attacker records are deleted automatically after {settings.SESSION_RETENTION_DAYS} days by default; account holders can shorten that
per project, export everything and erase any record or all records at any time in the Control Center. Deleting a project or account
removes its data.</p>
<h2>Who else sees it</h2><ul>{subs or '<li>None listed</li>'}</ul>
<p>Data is not sold. Alert webhooks and e-mails go only to the destinations you configure.</p>
<h2>Your rights</h2>
<p>Export, correction and erasure are available in the Control Center; for anything else write to {_contact()}.</p>""")


@router.get("/terms", response_class=HTMLResponse, include_in_schema=False)
def terms():
    return _page("Terms of service", f"""<h1>Terms of service</h1>{_draft_note()}
<p>These terms are between you and {_operator()} ("we"). Contact: {_contact()}.</p>
<h2>What the service is</h2>
<p>A deception service: when a client requests a trap path on a website you protect, it is served an invented, harmless world instead of
your real application. It is a detection layer and does not replace patching, authentication or a firewall.</p>
<h2>Your responsibilities</h2>
<ul><li>Use it only on websites you own or are authorised to protect.</li>
<li>Keep your API keys secret; rotate them if they leak.</li>
<li>Tell your own visitors what you need to tell them under the laws that apply to you.</li>
<li>Do not use the service to attack, harass or deceive people other than hostile automated clients.</li></ul>
<h2>Availability and liability</h2>
<p>The SDKs fail open: if this service is unavailable your website continues to work normally. The service is provided "as is"; to the
extent the law allows we are not liable for indirect loss, and no detection system catches everything.</p>
<h2>Changes and ending</h2>
<p>You can delete your account at any time. We may update these terms and will say so in the Control Center.</p>""")


@router.get("/.well-known/security.txt", include_in_schema=False)
def security_txt():
    """404 until HOOK_CONTACT_EMAIL is set: we never publish a placeholder contact."""
    if not settings.CONTACT_EMAIL:
        return PlainTextResponse("not found", status_code=404)
    exp = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [f"Contact: mailto:{settings.CONTACT_EMAIL}", f"Expires: {exp}", "Preferred-Languages: en, ru"]
    if settings.PUBLIC_URL:
        lines.append(f"Canonical: {settings.PUBLIC_URL}/.well-known/security.txt")
    return PlainTextResponse("\n".join(lines) + "\n")
