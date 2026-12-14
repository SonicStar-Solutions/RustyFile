//! Repository for the trash (soft-deleted files and directories).

use deadpool_sqlite::Pool;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

use crate::db;
use crate::error::AppError;

const TRASH_COLUMNS: &str = "id, original_path, trashed_name, is_dir, size_bytes, trashed_at";

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct TrashEntry {
    pub id: i64,
    /// Root-relative path the item had before deletion.
    pub original_path: String,
    /// Name inside `<data_dir>/trash`.
    #[serde(skip)]
    pub trashed_name: String,
    pub is_dir: bool,
    pub size_bytes: Option<i64>,
    pub trashed_at: i64,
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrashEntry> {
    Ok(TrashEntry {
        id: row.get(0)?,
        original_path: row.get(1)?,
        trashed_name: row.get(2)?,
        is_dir: row.get(3)?,
        size_bytes: row.get(4)?,
        trashed_at: row.get(5)?,
    })
}

pub async fn insert(
    pool: &Pool,
    original_path: &str,
    trashed_name: &str,
    is_dir: bool,
    size_bytes: Option<i64>,
) -> Result<TrashEntry, AppError> {
    let original_path = original_path.to_string();
    let trashed_name = trashed_name.to_string();
    let now = chrono::Utc::now().timestamp();

    db::interact(pool, move |conn| {
        conn.execute(
            "INSERT INTO trash (original_path, trashed_name, is_dir, size_bytes, trashed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![original_path, trashed_name, is_dir, size_bytes, now],
        )?;
        let id = conn.last_insert_rowid();
        conn.query_row(
            &format!("SELECT {TRASH_COLUMNS} FROM trash WHERE id = ?1"),
            params![id],
            row_to_entry,
        )
    })
    .await
}

pub async fn list(pool: &Pool) -> Result<Vec<TrashEntry>, AppError> {
    db::interact(pool, |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {TRASH_COLUMNS} FROM trash ORDER BY trashed_at DESC"
        ))?;
        let entries = stmt
            .query_map([], row_to_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(entries)
    })
    .await
}

pub async fn find(pool: &Pool, id: i64) -> Result<Option<TrashEntry>, AppError> {
    db::interact(pool, move |conn| {
        conn.query_row(
            &format!("SELECT {TRASH_COLUMNS} FROM trash WHERE id = ?1"),
            params![id],
            row_to_entry,
        )
        .optional()
    })
    .await
}

pub async fn delete(pool: &Pool, id: i64) -> Result<bool, AppError> {
    let removed = db::interact(pool, move |conn| {
        conn.execute("DELETE FROM trash WHERE id = ?1", params![id])
    })
    .await?;
    Ok(removed > 0)
}

/// Entries older than the cutoff, used by the retention task.
pub async fn list_older_than(pool: &Pool, cutoff_ts: i64) -> Result<Vec<TrashEntry>, AppError> {
    db::interact(pool, move |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {TRASH_COLUMNS} FROM trash WHERE trashed_at < ?1"
        ))?;
        let entries = stmt
            .query_map(params![cutoff_ts], row_to_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(entries)
    })
    .await
}
