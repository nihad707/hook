# Security policy

Report vulnerabilities privately to the address published at `/.well-known/security.txt` of the running service (it is served once the operator sets `HOOK_CONTACT_EMAIL`; operators: put that same address here before going public). Please do not open public issues.

## What HOOK guarantees
- SDKs are fail-open: a cloud problem never breaks the protected site.
- Quarantine is bound to (IP, User-Agent), never applies to private addresses, is disabled behind an untrusted proxy,
  has a storm breaker, and can be switched to `observe` (log only).
- Bodies and cookies are never sent. Secret-looking query values are masked; only their sha256 is sent.
- Webhooks: https only, SSRF guard re-checked on every send with the connection pinned to the validated address, HMAC-signed.
- Control Center tokens are revocable (logout / password change), API keys are stored hashed.

## Known limits
- Only HTTP is simulated. Detection of "AI agents" is heuristic (signatures, header consistency, speed); a risk score is not proof.
  The only proof signal is `cred_reuse` (a planted secret was replayed).
- Quarantine state is per process in the SDKs (a restart releases everybody).
- E-mail verification and password reset need SMTP (`HOOK_SMTP_*`); without it, reset links are only written to the server log.
- Blocklists can hit shared addresses (NAT, VPN, mobile carriers): review before enforcing.
