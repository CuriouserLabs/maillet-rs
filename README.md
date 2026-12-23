# Maillet

A small self-hosted email API in Rust: send OTPs and notifications, and receive mail on
your own domains. One static Linux binary, one SQLite file.

Maillet is a private developer tool. It is not a public mail host or a Gmail replacement:
there is no webmail, IMAP or POP3.

Website: <https://maillet-eta.vercel.app>

## Features

- Multiple domains, addresses, aliases and catch-all, with generated DNS records
- Direct MX delivery or an SMTP relay, DKIM signing, persistent queue, exponential backoff
- Built-in SMTP receiver with STARTTLS, size limits and retention
- Scoped API keys per project, rate limits, daily quotas
- Templates for OTPs, with sensitive content purged as soon as delivery finishes
- HTTPS, health and readiness endpoints, structured JSON logs, graceful shutdown

## Footprint

Measured with `scripts/smoke.py` on a 2-core x86-64 Linux machine (glibc release build):

| | |
|---|---|
| Binary size | 9 MiB |
| Idle resident memory | 11–12 MiB |
| Resident memory after sending and receiving 500 messages each | 31–34 MiB |

These are measurements, not limits. Each release records the same figures for the static
binaries in its notes. Worst-case memory grows with `smtp.max_connections` ×
`smtp.max_message_bytes`, so lower those on very small hosts.

## Quick start (local)

```sh
cargo build --release
./target/release/maillet admin-key          # prints the admin key and its hash
cat > maillet.toml <<'CONF'
[admin]
key_hash = "PASTE_THE_HASH"
CONF
./target/release/maillet --config maillet.toml
```

This listens on `127.0.0.1:8080` (API) and `127.0.0.1:2525` (SMTP).

```sh
ADMIN=mla_...
curl -s -X POST localhost:8080/api/v1/domains -H "authorization: Bearer $ADMIN" \
  -H 'content-type: application/json' -d '{"name":"example.com"}'
curl -s -X POST localhost:8080/api/v1/addresses -H "authorization: Bearer $ADMIN" \
  -H 'content-type: application/json' -d '{"email":"login@example.com"}'
curl -s -X POST localhost:8080/api/v1/keys -H "authorization: Bearer $ADMIN" \
  -H 'content-type: application/json' -d '{"name":"my-app","domains":["example.com"]}'

KEY=ml_...
curl -s -X POST localhost:8080/api/v1/emails/send -H "authorization: Bearer $KEY" \
  -H 'content-type: application/json' \
  -d '{"from":"login@example.com","to":"you@example.org","subject":"Hello","text":"It works"}'
```

Full reference: [docs/API.md](docs/API.md).

## Deploy on a Linux server

You need a public IP with inbound port 25 open and reverse DNS you can set. Many cloud
providers block outbound port 25; if yours does, use a relay.

```sh
tar -xzf maillet-linux-x86_64.tar.gz && cd maillet
sudo install -m755 maillet /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin maillet
sudo install -d -m750 -g maillet /etc/maillet
sudo install -m640 -g maillet maillet.example.toml /etc/maillet/maillet.toml
maillet admin-key                                  # paste the hash into the config
sudoedit /etc/maillet/maillet.toml
sudo install -m644 maillet.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now maillet
```

Then publish the records in [docs/DNS.md](docs/DNS.md). For HTTPS, set `api.tls_cert` and
`api.tls_key`, or keep the API on loopback behind a reverse proxy. Certificates must be
readable by the `maillet` user; restart the service after renewing them.

Environment overrides: `MAILLET_CONFIG`, `MAILLET_HOSTNAME`, `MAILLET_DATABASE`,
`MAILLET_API_LISTEN`, `MAILLET_SMTP_LISTEN`, `MAILLET_ADMIN_KEY_HASH`,
`MAILLET_RELAY_USERNAME`, `MAILLET_RELAY_PASSWORD`, `MAILLET_LOG`.

## What "sent" means

`sent` means the next SMTP server accepted the message. It does **not** mean it reached an
inbox, so `delivery_confirmed` is always `false`. Bounces arrive as ordinary mail at the
sender address. Delivery is at-least-once: a crash during a send can produce a duplicate.

## Security notes

- The receiver offers no AUTH and accepts only local recipients, so it cannot relay.
- API keys are stored as hashes; bodies, variables and keys are never logged.
- The database holds mail and DKIM private keys. It is created owner-only; protect backups.
- Sensitive content is removed after the final delivery result. It is in the database while
  the message is queued, so set `expires_in_seconds` for OTPs.
- Direct delivery refuses private and loopback destinations.

## Known limits

- No spam filtering and no SPF, DKIM or DMARC verification of inbound mail.
- No attachments on send, no bounce correlation, no per-IP SMTP limits.
- Mailbox size caps are enforced by the cleanup task, not at the moment of arrival.
- Certificates are not obtained or reloaded automatically.
- Direct MX delivery has not yet been exercised against public mail providers; the
  automated tests use a local relay. Verify it with your own domain before relying on it.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
pip install dkimpy && python3 scripts/smoke.py target/release/maillet
```

Design notes: [PLAN.md](PLAN.md). License: MIT.
