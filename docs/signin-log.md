# Sign-in log

The console is a restricted surface, so every successful sign-in is appended to
a small server-side log. It answers two questions an operator actually asks —
*who has access?* and *is anyone using this?* — without putting a third-party
analytics script in the browser.

## What is stored

One JSON record per sign-in:

```json
{
  "email": "analyst@tenet.ai",
  "provider": "google",
  "role": "SOC Analyst",
  "org_domain": null,
  "at": "2026-11-27T09:14:02.114+00:00",
  "day": "2026-11-27"
}
```

**Nothing else.** No IP address, no user agent, no prompt or event content, no
cookies, no device fingerprint.

The rate limiter keeps its own counters, keyed by an **HMAC-SHA256** of the
caller's address with a server-side secret (`RATELIMIT_SECRET`, 32+ random
characters — `openssl rand -hex 32`). A plain hash of an IPv4 address is
reversible by enumeration; a keyed one is not.

The secret must be the **same on every worker**. Unset, each process mints its
own key: the hash is still not reversible, but workers no longer agree on who a
caller is, so the budget is applied once *per worker* and resets on restart. For
a multi-worker deployment the secret is not optional.

Redis keys, when Redis is available:

| Key | Type | Purpose |
| --- | --- | --- |
| `tenet:signins:log` | list | Newest first, capped at 5,000 entries |
| `tenet:signins:accounts` | set | Distinct emails, for the unique count |
| `tenet:signins:day:YYYY-MM-DD` | counter | Daily totals, 400-day expiry |
| `tenet:signins:provider:<name>` | counter | Google vs password |

Without Redis the service keeps the same data in process memory (bounded,
lost on restart) so dev and tests behave the same way.

## Endpoints

```http
POST /v1/signins
X-API-Key: <key with ingest permission>
{"email": "analyst@tenet.ai", "provider": "google", "role": "SOC Analyst"}
→ {"recorded": true, "storage": "redis"}
```

```http
GET /v1/signins/stats?days=7
X-API-Key: <key with read permission>
→ { "window_days": 7, "total": 42, "unique_accounts": 11,
    "by_day": [...], "by_provider": {"google": 38, "password": 4},
    "last_signin": {...} }
```

The console calls both. Recording is fire-and-forget: if the write fails, the
analyst still gets in. The System health view shows the seven-day total, the
accounts, the split by provider and the last sign-in.

## Abuse protection

`POST /v1/signins` needs only the deployment's shared API key — it identifies the
console, not the analyst — so a script holding that key could fill the log. The
write therefore carries a per-caller budget: 30 records an hour by default
(`SIGNIN_RATE_LIMIT`, `SIGNIN_RATE_WINDOW_SECONDS`, both validated at startup).
Over budget it answers `429` with `Retry-After`.

- The caller is the **socket address**, HMAC'd with `RATELIMIT_SECRET` before it
  becomes a key — the limiter never stores anything that leads back to an address.
- `X-Forwarded-For` is ignored by default, because it is attacker-controlled
  unless a proxy you run sets it. Behind a proxy, set
  `RATELIMIT_TRUST_FORWARDED_FOR=true` and `RATELIMIT_FORWARDED_HOPS` to the
  number of proxies in front; otherwise every caller shares one bucket.
- **Redis trouble fails open**: a timeout, an error or an open circuit breaker
  lets the sign-in through. Running without Redis is not trouble — the
  in-process limiter still enforces the same budget, it just does not share it
  across workers.
- The event endpoints are deliberately not limited here. They are the product's
  hot path, and a bad limit would break real traffic; volumetric protection
  belongs at the gateway.

## Turning it off

```bash
SIGNIN_LOG_ENABLED=false   # on the ingest service
```

The endpoints stay, they just answer `{"recorded": false, "storage": "none"}`,
and the console panel says the log is switched off.

## Before you use it for marketing

The log exists for access auditing. Using it to email people who signed in is a
different purpose, and in most jurisdictions a different lawful basis:

- **India (DPDP Act 2023)** — consent is required for processing that is not
  necessary for the security purpose; a sign-in log kept for security does not
  automatically cover outreach.
- **EU/UK (GDPR)** — legitimate interest can cover security logging; direct
  marketing to a business email usually needs an opt-out and, in some member
  states, prior consent.
- **Retention** — keep the log as long as you need the audit trail (90 days is a
  common default), then let it go. The daily counters expire after 400 days; the
  log list is capped, not dated, so trim it on a schedule.

Practical middle ground: keep the audit log for security, and add a separate,
clearly labelled opt-in if you want a marketing list.

## Privacy notice on the screen

The sign-in card says it plainly: *"Signing in records your email and the time,
for access auditing."* If you change what you store, change that line too.
