CREATE TABLE domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  catch_all_address_id INTEGER REFERENCES addresses(id) ON DELETE SET NULL,
  dkim_selector TEXT NOT NULL,
  dkim_private_pem TEXT NOT NULL,
  dkim_public_b64 TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE addresses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  alias_of INTEGER REFERENCES addresses(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);

CREATE TABLE api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  hash BLOB NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  domains TEXT NOT NULL,
  addresses TEXT NOT NULL,
  permissions TEXT NOT NULL,
  rate_per_minute INTEGER NOT NULL,
  daily_quota INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);

CREATE TABLE usage (
  key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  day INTEGER NOT NULL,
  sent INTEGER NOT NULL,
  PRIMARY KEY (key_id, day)
);

CREATE TABLE templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  subject TEXT NOT NULL,
  text_body TEXT,
  html_body TEXT,
  sensitive INTEGER NOT NULL,
  retention_seconds INTEGER,
  UNIQUE (key_id, name)
);

CREATE TABLE outbound (
  id TEXT PRIMARY KEY,
  key_id INTEGER NOT NULL REFERENCES api_keys(id),
  from_addr TEXT NOT NULL,
  from_name TEXT,
  to_addr TEXT NOT NULL,
  reply_to TEXT,
  subject TEXT,
  text_body TEXT,
  html_body TEXT,
  message_id TEXT NOT NULL,
  sensitive INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued','sending','sent','deferred','failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  retention_seconds INTEGER NOT NULL,
  last_code INTEGER,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  completed_at INTEGER
);
CREATE INDEX outbound_due ON outbound (status, next_attempt_at);

CREATE TABLE inbound (
  id TEXT PRIMARY KEY,
  mailbox TEXT NOT NULL,
  rcpt_to TEXT NOT NULL,
  mail_from TEXT NOT NULL,
  header_from TEXT,
  subject TEXT,
  raw BLOB NOT NULL,
  size INTEGER NOT NULL,
  received_at INTEGER NOT NULL
);
CREATE INDEX inbound_mailbox ON inbound (mailbox, received_at);
