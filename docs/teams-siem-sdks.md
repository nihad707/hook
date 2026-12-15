# Teams, roles, SIEM, IP intelligence and SDKs (v8)

## Roles
| Role | Can |
|---|---|
| owner | everything, incl. deleting the organization and creating owners |
| admin | everything except deleting the organization; manages developer/analyst/viewer |
| developer | create/edit projects, tokens, alerts; read data |
| analyst | read data, export, SIEM feeds |
| viewer | read data |
A person can only assign or manage roles strictly below their own. The last owner cannot be demoted or removed. Strangers get 404, missing permission 403. Every change is in the audit log (`GET /v1/orgs/{id}/audit`).

## Invitations
Owner/admin: Team & roles → invite by e-mail + role. Link is signed, single-use, valid 7 days; without configured mail the link is shown for manual sharing.

## Tokens
`POST /v1/projects/{id}/keys {name, scope: ingest|read}` returns the token once. Revoking a token never deletes the project or logs.

## SIEM
`GET /v1/projects/{id}/siem?format=jsonl|cef|leef|ecs|splunk|syslog|stix|csv&min_risk=&limit=&after_id=`
Auth: read-only token (`hookr_…`) or a user with `data.export`. Poll with `after_id` = `X-Hook-Next-Id` of the previous reply. `scripts/siem_forwarder.py` pushes to syslog, Splunk HEC, Elasticsearch or a file.

## IP intelligence
`HOOK_GEOIP=ipwho` (default; only addresses that hit a trap are sent to ipwho.is, cached 30 days), `mmdb` (offline MaxMind, `HOOK_GEOIP_DB`, `HOOK_GEOIP_ASN_DB`) or `off`. Private addresses are never looked up.

## SDKs
Python, Node, Edge (Worker/Next.js), Go, Ruby, Java, PHP. Go/Ruby/Java/PHP do not implement quarantine (they log and divert trap hits only). All pass `sdk/shared/conformance.json`; regenerate it with `python sdk/shared/generate.py`.
