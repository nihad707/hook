# Data handling

Collected per trap request: IP, User-Agent (<=512), path, method, header-presence flags, query string with secret-looking values masked (sha256 kept),
what the fake world answered. Never: bodies, cookies, header values (except hashed credential headers for replay detection).
Account: e-mail, scrypt password hash, hashed API keys. Retention: sessions 30 days by default (1..365 per project), export and erase in the Control Center.
Sub-processors: whatever you list in `HOOK_SUBPROCESSORS`. The generated `/privacy` page reflects this; have it reviewed by counsel.
