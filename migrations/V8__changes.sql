-- Delta-sync journal for mobile clients: every filesystem change gets a
-- monotonically increasing id, which clients use as a cursor. Rows are
-- pruned after `changes_retention_days`; a client whose cursor falls behind
-- the oldest row is told to do a full resync.
CREATE TABLE IF NOT EXISTS changes (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    path     TEXT NOT NULL,
    kind     TEXT NOT NULL CHECK (kind IN ('created', 'modified', 'deleted', 'renamed')),
    old_path TEXT,
    ts       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_changes_ts ON changes(ts);
