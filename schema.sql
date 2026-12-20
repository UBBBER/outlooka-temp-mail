-- Outlooka Temp Mail v2 schema.
-- The worker also auto-migrates on startup (creates these tables and adds
-- owner_id to pre-v2 addresses/messages), so running this file is optional
-- for existing databases; it documents the full current shape.

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  iterations INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',        -- 'admin' | 'user'
  quota INTEGER NOT NULL DEFAULT 50,        -- max addresses; -1 for admin
  disabled INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS addresses (
  address TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  owner_id INTEGER                          -- NULL = unassigned (legacy/unknown)
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  recipient TEXT NOT NULL,
  sender TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  body_text TEXT NOT NULL DEFAULT '',
  body_html TEXT NOT NULL DEFAULT '',
  code TEXT NOT NULL DEFAULT '',
  translated_text TEXT NOT NULL DEFAULT '',
  received_at INTEGER NOT NULL,
  owner_id INTEGER                          -- NULL = unassigned
);

CREATE INDEX IF NOT EXISTS idx_messages_recipient_time
  ON messages(recipient, received_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS saved_numbers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  number TEXT NOT NULL,
  country_slug TEXT NOT NULL,
  country_name TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'saved',     -- 'saved' | 'used' | 'blocked'
  block_reason TEXT NOT NULL DEFAULT '',
  last_seen_count INTEGER NOT NULL DEFAULT 0,
  last_message_at_text TEXT NOT NULL DEFAULT '',
  latest_code TEXT NOT NULL DEFAULT '',
  last_hash TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(owner_id, country_slug, number)
);

CREATE INDEX IF NOT EXISTS idx_saved_numbers_owner_status
  ON saved_numbers(owner_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS number_checks (
  cache_key TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
