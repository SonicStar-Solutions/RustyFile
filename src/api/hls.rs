use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, Response, StatusCode};
use axum::routing::get;
use axum::{body::Body, Router};
use serde::Deserialize;
use tokio_util::io::ReaderStream;

use crate::api::middleware::auth::{authorize_media_request, MediaAuth, SignedMediaParams};
use crate::error::AppError;
use crate::services::file_ops;
use crate::services::media_sign::{normalize_media_path, rewrite_playlist_segments};
use crate::services::transcoder::VideoTranscoder;
use crate::state::AppState;

/// Segments are immutable for a given source, so clients may cache for a day.
const SEGMENT_CACHE_CONTROL: &str = "public, max-age=86400, immutable";

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct HlsMediaQuery {
    /// Root-relative source path covered by the signed URL.
    path: Option<String>,
    /// Expiry timestamp of a signed media URL.
    exp: Option<u64>,
    /// Hex signature of a signed media URL.
    sig: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/hls/playlist/{path}",
    tag = "media",
    security(("bearer_auth" = [])),
    params(
        ("path" = String, Path, description = "Video path relative to the storage root"),
        HlsMediaQuery
    ),
    responses(
        (status = 200, description = "HLS playlist (M3U8)", content_type = "application/vnd.apple.mpegurl"),
        (status = 400, body = crate::api::openapi::ErrorBody),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 404, body = crate::api::openapi::ErrorBody),
    )
)]
pub(crate) async fn playlist(
    State(state): State<AppState>,
    Path(user_path): Path<String>,
    Query(query): Query<HlsMediaQuery>,
    headers: HeaderMap,
) -> Result<Response<Body>, AppError> {
    let source_path = normalize_media_path(&user_path);
    let signed = match (query.exp, query.sig.as_deref()) {
        (Some(exp), Some(sig)) => {
            let claimed = normalize_media_path(query.path.as_deref().unwrap_or(source_path));
            (claimed == source_path).then_some(SignedMediaParams {
                path: claimed,
                exp,
                sig,
            })
        }
        _ => None,
    };
    let auth = authorize_media_request(&state, &headers, signed.as_ref()).await?;

    let resolved = file_ops::safe_resolve(&state.canonical_root, source_path)?;

    let meta = tokio::fs::metadata(&resolved)
        .await
        .map_err(|_| AppError::NotFound("File not found".into()))?;

    if meta.is_dir() {
        return Err(AppError::BadRequest("Cannot transcode a directory".into()));
    }

    let transcoder = state.transcoder.clone();
    let resolved_for_key = resolved.clone();
    let source_key = tokio::task::spawn_blocking(move || transcoder.source_key(&resolved_for_key))
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking join error: {e}")))??;

    state
        .hls_sources
        .insert(source_key.clone(), resolved.clone())
        .await;

    let m3u8 = state.transcoder.playlist(&resolved, &source_key).await?;
    let m3u8 = match (auth, signed) {
        (MediaAuth::SignedUrl, Some(signed)) => {
            rewrite_playlist_segments(&m3u8, source_path, signed.exp, signed.sig)
        }
        _ => m3u8,
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(m3u8))?)
}

#[utoipa::path(
    get,
    path = "/api/hls/segment/{source_key}/{index}",
    tag = "media",
    security(("bearer_auth" = [])),
    params(
        ("source_key" = String, Path, description = "Source key from the playlist URL"),
        ("index" = u64, Path, description = "Segment index"),
        HlsMediaQuery
    ),
    responses(
        (status = 200, description = "MPEG-TS segment", content_type = "video/mp2t"),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 404, body = crate::api::openapi::ErrorBody),
    )
)]
pub(crate) async fn segment(
    State(state): State<AppState>,
    Path((source_key, index_raw)): Path<(String, String)>,
    Query(query): Query<HlsMediaQuery>,
    headers: HeaderMap,
) -> Result<Response<Body>, AppError> {
    let signed_path = query.path.as_deref().map(normalize_media_path);
    let signed = match (signed_path, query.exp, query.sig.as_deref()) {
        (Some(path), Some(exp), Some(sig)) => Some(SignedMediaParams { path, exp, sig }),
        _ => None,
    };
    authorize_media_request(&state, &headers, signed.as_ref()).await?;

    let index_str = index_raw.strip_suffix(".ts").unwrap_or(&index_raw);

    let segment_index: u32 = index_str
        .parse()
        .map_err(|_| AppError::BadRequest("Invalid segment index".into()))?;

    let source_path = state
        .hls_sources
        .get(&source_key)
        .await
        .ok_or_else(|| AppError::NotFound("Unknown HLS source".into()))?;

    let segment_path = state
        .transcoder
        .segment(&source_path, &source_key, segment_index)
        .await?;

    let file = tokio::fs::File::open(&segment_path)
        .await
        .map_err(AppError::Io)?;
    let meta = file.metadata().await.map_err(AppError::Io)?;
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "video/mp2t")
        .header(header::CONTENT_LENGTH, meta.len())
        .header(header::CACHE_CONTROL, SEGMENT_CACHE_CONTROL)
        .body(body)?)
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/playlist/{*path}", get(playlist))
        .route("/segment/{source_key}/{index}", get(segment))
}
