# Maillet implementation plan

## Shape
One process, one SQLite file. Modular monolith:

```
src/
  main.rs        CLI and signal handling
  lib.rs         wiring, startup, graceful shutdown
  config.rs      TOML + environment overrides, safety checks
  db.rs          pool, migrations, queue recovery
  auth.rs        API keys, admin key, scopes, rate limits
  error.rs       API error type
  util.rs        time, ids, address parsing
  dns.rs         per-domain DNS instructions
  tls.rs         Rustls config and HTTPS listener
  cleanup.rs     retention worker
  api/           admin.rs, emails.rs, inbox.rs
  delivery/      queue worker (mod.rs), SMTP transport (transport.rs)
  smtp/          inbound listener (mod.rs), protocol (session.rs)
migrations/      SQL schema
tests/           end-to-end tests against real sockets
web/             public project site (Next.js)
```

## Stages
Each stage compiles and is testable on its own.

1. Config, database, errors, health endpoints.
2. Domains, addresses, aliases, catch-all, scoped API keys.
3. Outbound queue, templates, retries, DKIM, relay and direct delivery.
4. SMTP receiver, inbox API, retention.
5. TLS, graceful shutdown, crash recovery.
6. Tests, packaging, documentation, release workflow, site.

## Decisions
- Project keys are 256-bit random values stored as SHA-256. A slow hash adds nothing
  for secrets of that entropy and costs memory on every request. The admin key, which
  an operator may choose by hand, is stored as an Argon2id hash.
- One recipient per queued message, so status and retries are unambiguous.
- Delivery is at-least-once: a crash mid-send can cause a duplicate, never a silent loss.
- The receiver has no SMTP AUTH and accepts only local recipients, so it cannot relay.
- Maillet sends OTPs but never generates or verifies them.

## Out of scope for the MVP
IMAP/POP3, webmail, attachments on send, spam filtering, inbound SPF/DKIM/DMARC
verification, automatic bounce correlation, automatic certificate issuance, clustering.
