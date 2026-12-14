//! Delta sync: the incremental change feed mobile clients replay after being
//! offline. Each entry has a monotonic id that doubles as the cursor.

use axum::extract::{Query, State};
use axum::middleware;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::api::middleware::auth::require_auth;
use crate::error::AppError;
use crate::services::change_log::{self, Change};
use crate::state::AppState;

const DEFAULT_LIMIT: u32 = 500;
const MAX_LIMIT: u32 = 1000;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ChangesQuery {
    /// Return entries with id greater than this cursor (0 = from the beginning).
    since: Option<i64>,
    /// Maximum entries to return (1-1000, default 500).
    limit: Option<u32>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ChangesResponse {
    /// Oldest first. Apply in order; entries are idempotent.
    changes: Vec<Change>,
    /// Cursor to pass as `since` on the next request.
    next_cursor: i64,
    has_more: bool,
    /// The cursor is too old (journal rows were pruned) or ahead of the
    /// journal. Discard the local cache and do a full resync from the
    /// filesystem API, then continue from `next_cursor`.
    reset: bool,
}

#[utoipa::path(
    get,
    path = "/api/changes",
    tag = "files",
    security(("bearer_auth" = [])),
    params(ChangesQuery),
    responses(
        (status = 200, body = ChangesResponse),
        (status = 401, body = crate::api::openapi::ErrorBody),
    )
)]
pub(crate) async fn list_changes(
    State(state): State<AppState>,
    Query(query): Query<ChangesQuery>,
) -> Result<Json<ChangesResponse>, AppError> {
    let since = query.since.unwrap_or(0).max(0);
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    let min_id = change_log::min_id(&state.db).await?;
    let max_id = change_log::max_id(&state.db).await?.unwrap_or(0);

    // Cursor behind the pruned floor (or ahead of the journal) can't be
    // replayed; tell the client to resync.
    let reset = since > max_id || min_id.is_some_and(|min| since + 1 < min);

    if reset {
        return Ok(Json(ChangesResponse {
            changes: Vec::new(),
            next_cursor: max_id,
            has_more: false,
            reset: true,
        }));
    }

    let (changes, has_more) = change_log::list_since(&state.db, since, limit).await?;
    let next_cursor = changes.last().map(|c| c.id).unwrap_or(since);

    Ok(Json(ChangesResponse {
        changes,
        next_cursor,
        has_more,
        reset: false,
    }))
}

pub fn routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(list_changes))
        .route_layer(middleware::from_fn_with_state(state, require_auth))
}
