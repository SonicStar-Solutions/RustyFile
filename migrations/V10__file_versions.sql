-- Version history: a snapshot of a file's previous content is stored
-- (content-addressed on disk under <data_dir>/versions) before it is
-- overwritten. Pruned by count per file and by age.
CREATE TABLE IF NOT EXISTS file_versions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    path         TEXT NOT NULL,
    version      INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    size_bytes   INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    UNIQUE(path, version)
);

CREATE INDEX IF NOT EXISTS idx_versions_path ON file_versions(path);
CREATE INDEX IF NOT EXISTS idx_versions_created ON file_versions(created_at);
