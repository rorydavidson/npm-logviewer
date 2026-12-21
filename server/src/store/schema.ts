export const SCHEMA = `
CREATE TABLE IF NOT EXISTS access_log (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  host_id         INTEGER,
  source          TEXT NOT NULL,
  ts              INTEGER NOT NULL,
  status          INTEGER NOT NULL,
  upstream_status INTEGER,
  cache_status    TEXT,
  method          TEXT NOT NULL,
  scheme          TEXT NOT NULL,
  host            TEXT NOT NULL,
  uri             TEXT NOT NULL,
  client          TEXT NOT NULL,
  -- The "actor" behind the client address: the enclosing /64 for IPv6 (one
  -- household/server, whatever privacy address it rotates to), the address
  -- itself for IPv4. Computed at ingest; threat detectors group by this.
  client_net      TEXT,
  bytes           INTEGER NOT NULL DEFAULT 0,
  gzip            REAL,
  sent_to         TEXT,
  user_agent      TEXT NOT NULL DEFAULT '',
  referer         TEXT NOT NULL DEFAULT '',
  country         TEXT,
  region          TEXT,
  city            TEXT,
  lat             REAL,
  lon             REAL
);

CREATE INDEX IF NOT EXISTS idx_access_ts       ON access_log (ts);
CREATE INDEX IF NOT EXISTS idx_access_host_ts  ON access_log (host_id, ts);
CREATE INDEX IF NOT EXISTS idx_access_status   ON access_log (status);
CREATE INDEX IF NOT EXISTS idx_access_client   ON access_log (client);
CREATE INDEX IF NOT EXISTS idx_access_country  ON access_log (country);

CREATE TABLE IF NOT EXISTS error_log (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  host_id   INTEGER,
  source    TEXT NOT NULL,
  ts        INTEGER NOT NULL,
  level     TEXT NOT NULL,
  message   TEXT NOT NULL,
  client    TEXT,
  server    TEXT,
  request   TEXT,
  upstream  TEXT
);

CREATE INDEX IF NOT EXISTS idx_error_ts      ON error_log (ts);
CREATE INDEX IF NOT EXISTS idx_error_host_ts ON error_log (host_id, ts);
CREATE INDEX IF NOT EXISTS idx_error_level   ON error_log (level);

-- One row per log file, tracking how far we have ingested so restarts and
-- log rotation are handled without re-reading or dropping lines.
--
-- Keyed on inode, not filename: logrotate renames the live log (same inode,
-- new name) and nginx creates a fresh one (same name, new inode), so the inode
-- is the only stable identity for "the file we have already read this far".
CREATE TABLE IF NOT EXISTS ingest_offset (
  inode  INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  offset INTEGER NOT NULL,
  mtime  INTEGER NOT NULL
);

-- Simple key/value store for app settings (threat-rule config, alert cooldowns).
CREATE TABLE IF NOT EXISTS app_settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Per-user "sessions issued before this are void" timestamp (epoch ms), set on
-- logout. Session tokens are stateless, so this is what makes logout stick.
CREATE TABLE IF NOT EXISTS session_revocation (
  email          TEXT PRIMARY KEY,
  revoked_before INTEGER NOT NULL
);

-- Threat findings raised by the detection engine. One row per (rule, subject),
-- with the count and last-seen bumped each time the rule re-fires.
CREATE TABLE IF NOT EXISTS threat_finding (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  rule         TEXT NOT NULL,
  subject      TEXT NOT NULL,
  severity     TEXT NOT NULL,
  title        TEXT NOT NULL,
  detail       TEXT NOT NULL,
  host_label   TEXT,
  sample       TEXT,
  count        INTEGER NOT NULL DEFAULT 0,
  first_ts     INTEGER NOT NULL,
  last_ts      INTEGER NOT NULL,
  acknowledged INTEGER NOT NULL DEFAULT 0,
  UNIQUE(rule, subject)
);

CREATE INDEX IF NOT EXISTS idx_threat_last ON threat_finding (last_ts);
CREATE INDEX IF NOT EXISTS idx_threat_sev  ON threat_finding (severity);

-- Banned client IPs/CIDRs, written out as an nginx deny snippet. A ban with
-- an expires_ts is lifted once that time passes; NULL means permanent.
CREATE TABLE IF NOT EXISTS banned_ip (
  ip         TEXT PRIMARY KEY,
  reason     TEXT NOT NULL DEFAULT '',
  rule       TEXT,
  auto       INTEGER NOT NULL DEFAULT 0,
  created_ts INTEGER NOT NULL,
  expires_ts INTEGER,
  strikes    INTEGER NOT NULL DEFAULT 1
);

-- Detection patterns proposed by the daily suggestion job, waiting for the
-- operator to accept or dismiss them. Nothing here is applied until accepted.
CREATE TABLE IF NOT EXISTS rule_suggestion (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  target      TEXT NOT NULL,
  pattern     TEXT NOT NULL,
  source      TEXT NOT NULL,
  reason      TEXT NOT NULL,
  evidence    TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'pending',
  notified    INTEGER NOT NULL DEFAULT 0,
  created_ts  INTEGER NOT NULL,
  updated_ts  INTEGER NOT NULL,
  UNIQUE(target, pattern)
);

-- How many times each target has been auto-banned, kept after a ban expires
-- so a repeat offender gets a longer ban next time.
CREATE TABLE IF NOT EXISTS ban_strike (
  ip      TEXT PRIMARY KEY,
  strikes INTEGER NOT NULL,
  last_ts INTEGER NOT NULL
);

-- When an operator last lifted a ban on each target. Auto-ban ignores
-- evidence logged before this, so an unbanned client is not banned again
-- on the next detection cycle for traffic it sent while it was banned.
CREATE TABLE IF NOT EXISTS ban_lift (
  ip        TEXT PRIMARY KEY,
  lifted_ts INTEGER NOT NULL
);
`;
