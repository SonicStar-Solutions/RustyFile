-- Starred paths and the recent-files feed. Recent is derived from the
-- `changes` journal; favorites live here so they sync across devices.
CREATE TABLE IF NOT EXISTS favorites (
    path       TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_favorites_created ON favorites(created_at);
