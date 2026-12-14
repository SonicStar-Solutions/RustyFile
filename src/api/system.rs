//! System information: storage usage across the served root and the internal
//! data/cache directories.

use std::path::Path;

use axum::extract::State;
use axum::middleware;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::api::middleware::auth::require_auth;
use crate::db;
use crate::error::AppError;
use crate::state::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct SystemStats {
    /// Files under the served root.
    files: u64,
    directories: u64,
    total_bytes: u64,
    trash_entries: u64,
    trash_bytes: u64,
    version_entries: u64,
    versions_bytes: u64,
    thumbnails_bytes: u64,
    db_bytes: u64,
}

#[derive(Debug, Default)]
struct TreeStats {
    files: u64,
    directories: u64,
    bytes: u64,
}

/// Recursively sums a directory tree. Unreadable entries are skipped.
fn walk_tree(root: &Path) -> TreeStats {
    let mut stats = TreeStats::default();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                stats.directories += 1;
                stack.push(entry.path());
            } else if metadata.is_file() {
                stats.files += 1;
                stats.bytes += metadata.len();
            }
        }
    }

    stats
}

#[utoipa::path(
    get,
    path = "/api/system/stats",
    tag = "system",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = SystemStats),
        (status = 401, body = crate::api::openapi::ErrorBody),
    )
)]
pub(crate) async fn system_stats(
    State(state): State<AppState>,
) -> Result<Json<SystemStats>, AppError> {
    let trash_entries = db::interact(&state.db, |conn| {
        conn.query_row("SELECT COUNT(*) FROM trash", [], |row| row.get::<_, i64>(0))
    })
    .await?;
    let version_entries = db::interact(&state.db, |conn| {
        conn.query_row("SELECT COUNT(*) FROM file_versions", [], |row| {
            row.get::<_, i64>(0)
        })
    })
    .await?;

    let root = state.canonical_root.clone();
    let data_dir = std::path::PathBuf::from(&state.config.data_dir);
    let cache_dir = std::path::PathBuf::from(&state.config.cache_dir);
    let db_path = state.config.db_path();

    let (root_stats, trash_stats, versions_stats, thumbs_stats, db_bytes) =
        tokio::task::spawn_blocking(move || {
            (
                walk_tree(&root),
                walk_tree(&data_dir.join("trash")),
                walk_tree(&data_dir.join("versions")),
                walk_tree(&cache_dir.join("thumbs")),
                std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0),
            )
        })
        .await
        .map_err(|e| AppError::Internal(format!("stats task failed: {e}")))?;

    Ok(Json(SystemStats {
        files: root_stats.files,
        directories: root_stats.directories,
        total_bytes: root_stats.bytes,
        trash_entries: trash_entries as u64,
        trash_bytes: trash_stats.bytes,
        version_entries: version_entries as u64,
        versions_bytes: versions_stats.bytes,
        thumbnails_bytes: thumbs_stats.bytes,
        db_bytes,
    }))
}

pub fn routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/stats", get(system_stats))
        .route_layer(middleware::from_fn_with_state(state, require_auth))
}
