CREATE TABLE IF NOT EXISTS feed_items (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  external_id TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  published_at TEXT NOT NULL,
  url TEXT NOT NULL,
  raw_json TEXT NOT NULL,
  fetched_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_feed_items_date ON feed_items(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_feed_items_source_date ON feed_items(source, published_at DESC);

CREATE TABLE IF NOT EXISTS feed_sources (
  source TEXT PRIMARY KEY,
  url TEXT NOT NULL,
  status TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT,
  error TEXT
);

CREATE TABLE IF NOT EXISTS refresh_state (
  name TEXT PRIMARY KEY,
  last_started_at TEXT NOT NULL
);
