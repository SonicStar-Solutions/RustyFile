-- Soft-deleted files. Entries live in <data_dir>/trash until restored or
-- purged (permanently deleted, or by the retention task).
CREATE TABLE IF NOT EXISTS trash (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    original_path TEXT NOT NULL,
    trashed_name  TEXT NOT NULL UNIQUE,
    is_dir        INTEGER NOT NULL,
    size_bytes    INTEGER,
    trashed_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trash_trashed_at ON trash(trashed_at);
