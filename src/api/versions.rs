//! Version history endpoints: list versions of a path, download a version,
//! restore one. Version ids are global row ids (path-based routes would
//! conflict with Axum's wildcard matching).

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::middleware;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio_util::io::ReaderStream;

use crate::api::middleware::auth::require_auth;
use crate::db::version_repo::{self, VersionEntry};
use crate::error::AppError;
use crate::services::change_log::{self, ChangeKind};
use crate::services::search_index::SearchIndex;
use crate::services::{file_ops, versions};
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ListVersionsQuery {
    /// Root-relative path (versions of deleted files are kept).
    path: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct VersionListResponse {
    versions: Vec<VersionEntry>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct RestoreVersionResponse {
    path: String,
    message: String,
}

#[utoipa::path(
    get,
    path = "/api/versions",
    tag = "files",
    security(("bearer_auth" = [])),
    params(ListVersionsQuery),
    responses(
        (status = 200, body = VersionListResponse, description = "Newest version first"),
        (status = 400, body = crate::api::openapi::ErrorBody),
        (status = 401, body = crate::api::openapi::ErrorBody),
    )
)]
pub(crate) async fn list_versions(
    State(state): State<AppState>,
    Query(query): Query<ListVersionsQuery>,
) -> Result<Json<VersionListResponse>, AppError> {
    // Validate the path shape even though the file may no longer exist:
    // versions outlive deletions.
    let _ = file_ops::safe_resolve(&state.canonical_root, &query.path)?;

    let versions = version_repo::list(&state.db, &query.path).await?;
    Ok(Json(VersionListResponse { versions }))
}

#[utoipa::path(
    get,
    path = "/api/versions/{id}/download",
    tag = "files",
    security(("bearer_auth" = [])),
    params(("id" = i64, Path, description = "Version row id")),
    responses(
        (status = 200, description = "Version content", content_type = "application/octet-stream"),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 404, body = crate::api::openapi::ErrorBody),
    )
)]
pub(crate) async fn download_version(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let entry = version_repo::find(&state.db, id)
        .await?
        .ok_or_else(|| AppError::NotFound("Version not found".into()))?;

    let payload = versions::versions_dir(&state.config.data_dir).join(&entry.content_hash);
    let file = tokio::fs::File::open(&payload)
        .await
        .map_err(|_| AppError::NotFound("Version payload is missing".into()))?;
    let metadata = file.metadata().await.map_err(AppError::Io)?;

    let mime = mime_guess::from_path(&entry.path).first_or_octet_stream();
    let filename = std::path::Path::new(&entry.path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "version".into());

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime.to_string())
        .header(header::CONTENT_LENGTH, metadata.len())
        .header(
            header::CONTENT_DISPOSITION,
            crate::api::download::content_disposition(&filename, false),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .header("Content-Security-Policy", "script-src 'none';")
        .header("X-Content-Type-Options", "nosniff")
        .body(Body::from_stream(ReaderStream::new(file)))?)
}

#[utoipa::path(
    post,
    path = "/api/versions/{id}/restore",
    tag = "files",
    security(("bearer_auth" = [])),
    params(("id" = i64, Path, description = "Version row id")),
    responses(
        (status = 200, body = RestoreVersionResponse, description = "Version restored; the replaced content becomes a new version"),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 404, body = crate::api::openapi::ErrorBody),
    )
)]
pub(crate) async fn restore_version(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<RestoreVersionResponse>, AppError> {
    let path = versions::restore(
        &state.db,
        &state.config.data_dir,
        &state.canonical_root,
        id,
        &state.blocked_extensions,
    )
    .await?;

    if let Ok(resolved) = file_ops::safe_resolve(&state.canonical_root, &path) {
        if let Some(parent) = resolved.parent() {
            state.dir_cache.invalidate(&parent.to_string_lossy()).await;
        }
    }

    let indexer = state.search_indexer.clone();
    let idx_path = path.clone();
    tokio::spawn(async move {
        let _ = indexer.upsert(&idx_path).await;
    });

    change_log::record_best_effort(&state.db, &path, ChangeKind::Modified, None).await;

    Ok(Json(RestoreVersionResponse {
        message: format!("Restored version to {path}"),
        path,
    }))
}

pub fn routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(list_versions))
        .route("/{id}/download", get(download_version))
        .route("/{id}/restore", post(restore_version))
        .route_layer(middleware::from_fn_with_state(state, require_auth))
}
