//! Persisted journal of filesystem changes, used by mobile clients to sync
//! incrementally (`GET /api/changes?since=<cursor>`).
//!
//! Rows are appended by API mutations and by the filesystem watcher, so a
//! client that was offline can catch up without re-listing the whole tree.
//! Clients must treat entries idempotently: the watcher may record the same
//! path again after an API mutation already did.

use deadpool_sqlite::Pool;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::{db, error::AppError};

const CHANGE_COLUMNS: &str = "id, path, kind, old_path, ts";

/// Daily interval for pruning old journal rows.
const CLEANUP_INTERVAL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Created,
    Modified,
    Deleted,
    Renamed,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
        }
    }
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Change {
    pub id: i64,
    /// Root-relative path (forward slashes).
    pub path: String,
    /// One of `created`, `modified`, `deleted`, `renamed`.
    pub kind: String,
    /// Previous path for `renamed` entries.
    pub old_path: Option<String>,
    pub ts: i64,
}

fn row_to_change(row: &rusqlite::Row<'_>) -> rusqlite::Result<Change> {
    Ok(Change {
        id: row.get(0)?,
        path: row.get(1)?,
        kind: row.get(2)?,
        old_path: row.get(3)?,
        ts: row.get(4)?,
    })
}

pub async fn record(
    pool: &Pool,
    path: &str,
    kind: ChangeKind,
    old_path: Option<&str>,
) -> Result<i64, AppError> {
    let path = path.to_string();
    let old_path = old_path.map(str::to_string);
    let kind = kind.as_str().to_string();
    let ts = chrono::Utc::now().timestamp();

    db::interact(pool, move |conn| {
        conn.execute(
            "INSERT INTO changes (path, kind, old_path, ts) VALUES (?1, ?2, ?3, ?4)",
            params![path, kind, old_path, ts],
        )?;
        Ok(conn.last_insert_rowid())
    })
    .await
}

/// Records a change without failing the caller: the mutation already
/// succeeded on disk, and the watcher will usually journal it anyway.
pub async fn record_best_effort(pool: &Pool, path: &str, kind: ChangeKind, old_path: Option<&str>) {
    if let Err(e) = record(pool, path, kind, old_path).await {
        tracing::warn!(path, "Failed to record change in journal: {e}");
    }
}

/// Returns up to `limit` changes with `id > since`, oldest first, plus
/// whether more rows remain.
pub async fn list_since(
    pool: &Pool,
    since: i64,
    limit: u32,
) -> Result<(Vec<Change>, bool), AppError> {
    db::interact(pool, move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {CHANGE_COLUMNS} FROM changes WHERE id > ?1 ORDER BY id ASC LIMIT ?2"
        ))?;
        let mut rows = stmt
            .query_map(params![since, i64::from(limit) + 1], row_to_change)?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let has_more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        Ok((rows, has_more))
    })
    .await
}

pub async fn min_id(pool: &Pool) -> Result<Option<i64>, AppError> {
    db::interact(pool, |conn| {
        conn.query_row("SELECT MIN(id) FROM changes", [], |row| {
            row.get::<_, Option<i64>>(0)
        })
    })
    .await
}

pub async fn max_id(pool: &Pool) -> Result<Option<i64>, AppError> {
    db::interact(pool, |conn| {
        conn.query_row("SELECT MAX(id) FROM changes", [], |row| {
            row.get::<_, Option<i64>>(0)
        })
    })
    .await
}

/// Deletes rows older than `cutoff_ts`, always keeping the newest row so
/// the cursor space stays meaningful. `retention_days = 0` keeps everything.
pub async fn prune_older_than(pool: &Pool, cutoff_ts: i64) -> Result<usize, AppError> {
    db::interact(pool, move |conn| {
        conn.execute(
            "DELETE FROM changes WHERE ts < ?1 AND id < (SELECT MAX(id) FROM changes)",
            params![cutoff_ts],
        )
    })
    .await
}

/// Spawns the daily pruning task. `retention_days = 0` disables pruning.
pub fn spawn_cleanup_task(db: Pool, retention_days: u64, shutdown: CancellationToken) {
    if retention_days == 0 {
        return;
    }

    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(CLEANUP_INTERVAL_SECS));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("Change journal cleanup task shutting down");
                    break;
                }
                _ = interval.tick() => {
                    let cutoff = chrono::Utc::now().timestamp()
                        - (retention_days * 86_400) as i64;
                    match prune_older_than(&db, cutoff).await {
                        Ok(0) => {}
                        Ok(count) => tracing::info!(count, "Pruned old change journal rows"),
                        Err(e) => tracing::warn!("Change journal cleanup error: {e}"),
                    }
                }
            }
        }
    });
}
