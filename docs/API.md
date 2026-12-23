# Maillet API

Authenticate with `Authorization: Bearer <key>`. Errors are `{"error": "..."}`.

- **Admin key** (`mla_…`): domains, addresses, keys.
- **Project key** (`ml_…`): templates, sending, inboxes. Limited to its domains/addresses.

## Admin

| Method | Path | Body |
|---|---|---|
| POST / GET | `/api/v1/domains` | `{"name":"example.com"}` |
| GET | `/api/v1/domains/:id/dns` | |
| DELETE | `/api/v1/domains/:id` | also deletes its addresses and mail |
| POST / GET | `/api/v1/addresses` | `{"email":"a@example.com","alias_of":1,"catch_all":false}` |
| DELETE | `/api/v1/addresses/:id` | also deletes its aliases and mail |
| POST / GET | `/api/v1/keys` | see below |
| DELETE | `/api/v1/keys/:id` | revokes; queued messages of the key fail |

```json
{ "name": "my-app", "domains": ["example.com"], "addresses": [],
  "permissions": ["send", "read", "delete"], "rate_per_minute": 60, "daily_quota": 1000 }
```

The rate limit counts every request made with the key, including status checks.

## Sending

`POST /api/v1/emails/send` returns `202 {"id":"…","status":"queued"}`.

| Field | Notes |
|---|---|
| `from` | a registered address the key is allowed to use |
| `to` | one recipient |
| `subject`, `text`, `html` | or `template` + `variables` |
| `from_name`, `reply_to` | optional |
| `sensitive` | purge content after the final delivery result |
| `expires_in_seconds` | give up after this long |
| `retention_seconds` | keep the body this long after completion |

`GET /api/v1/emails/:id/status` returns `queued`, `sent`, `deferred` or `failed`, with
`attempts`, `smtp_code` and a general `error`. `delivery_confirmed` is always `false`.

## Templates and OTPs

Your application generates and verifies codes. Maillet only delivers them.

`POST /api/v1/templates` creates or replaces a template for this key:

```json
{ "name": "otp", "subject": "Your login code",
  "text": "Your code is {{code}}. It expires in 5 minutes.", "sensitive": true }
```

```json
{ "from": "login@example.com", "to": "user@example.org", "template": "otp",
  "variables": { "code": "481516" }, "expires_in_seconds": 300 }
```

Values are HTML-escaped in `html`. Also `GET /api/v1/templates`, `DELETE /api/v1/templates/:name`.

## Inbox

| Method | Path |
|---|---|
| GET | `/api/v1/inboxes/:address/messages?limit=50&offset=0` |
| GET | `/api/v1/messages/:id` (text, html, attachment list) |
| GET | `/api/v1/messages/:id/raw` (the `.eml`) |
| DELETE | `/api/v1/messages/:id` |

Mail for an alias or caught by the catch-all is listed under the target mailbox.
`html` is returned as received: sanitize it before showing it in a browser.

## Health

`GET /healthz` (process is up) and `GET /readyz` (database and workers are up).
