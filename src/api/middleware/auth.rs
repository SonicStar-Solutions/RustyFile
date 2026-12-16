use axum::extract::State;
use axum::http::{HeaderMap, Request};
use axum::middleware::Next;
use axum::response::Response;

use crate::api::auth::extract_token;
use crate::db::{session_repo, token_repo, user_repo};
use crate::error::AppError;
use crate::services::media_sign::{now_unix, verify_media_signature};
use crate::state::AppState;

/// How the current request authenticated.
#[derive(Debug, Clone)]
pub(crate) enum Principal {
    /// Short-lived session JWT (web UI); carries the session family id.
    Jwt { sid: String },
    /// Personal API token (mobile clients); carries the token row id.
    ApiToken { id: i64 },
}

impl Principal {
    pub(crate) fn is_jwt(&self) -> bool {
        matches!(self, Self::Jwt { .. })
    }
}

/// Query parameters from a short-lived signed media URL.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SignedMediaParams<'a> {
    pub path: &'a str,
    pub exp: u64,
    pub sig: &'a str,
}

/// How a download/HLS GET was authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MediaAuth {
    SignedUrl,
    Session,
}

pub(crate) async fn authenticate_headers(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(user_repo::User, Principal), AppError> {
    let token = extract_token(headers)?;

    // API tokens are opaque random strings; session tokens are JWTs. The
    // prefix tells them apart without attempting both validations.
    let (user, principal) = if token.starts_with(token_repo::TOKEN_PREFIX) {
        let now = chrono::Utc::now().timestamp();
        let hash = token_repo::hash_token(&token);
        let api_token = token_repo::find_valid_by_hash(&state.db, &hash, now)
            .await?
            .ok_or_else(|| AppError::Unauthorized("Invalid or expired API token".into()))?;

        token_repo::touch_last_used(&state.db, api_token.id, now).await?;

        let user = user_repo::find_by_id(&state.db, api_token.user_id)
            .await?
            .ok_or_else(|| AppError::Unauthorized("User not found".into()))?;

        (user, Principal::ApiToken { id: api_token.id })
    } else {
        let (claims, user) = crate::api::auth::validate_session_token(state, &token).await?;

        (user, Principal::Jwt { sid: claims.sid })
    };

    Ok((user, principal))
}

/// Re-checks that the credential behind an established request (e.g. a
/// long-lived SSE stream) is still valid.
pub(crate) async fn principal_is_active(state: &AppState, principal: &Principal) -> bool {
    let now = chrono::Utc::now().timestamp();
    match principal {
        Principal::Jwt { sid } => session_repo::is_active(&state.db, sid, now)
            .await
            .unwrap_or(false),
        Principal::ApiToken { id } => token_repo::is_active_by_id(&state.db, *id, now)
            .await
            .unwrap_or(false),
    }
}

/// Authorizes read-only media GETs with either a valid signed URL or normal
/// bearer/cookie authentication. Invalid or expired signatures fall through to
/// normal auth.
pub(crate) async fn authorize_media_request(
    state: &AppState,
    headers: &HeaderMap,
    signed: Option<&SignedMediaParams<'_>>,
) -> Result<MediaAuth, AppError> {
    if let Some(params) = signed {
        let path = crate::services::media_sign::normalize_media_path(params.path);
        let secret = state.media_secret_bytes();
        if verify_media_signature(&secret, path, params.exp, params.sig, now_unix()) {
            return Ok(MediaAuth::SignedUrl);
        }
    }

    authenticate_headers(state, headers).await?;
    Ok(MediaAuth::Session)
}

pub async fn require_auth(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, AppError> {
    let (user, principal) = authenticate_headers(&state, request.headers()).await?;

    request.extensions_mut().insert(principal);
    request.extensions_mut().insert(user);

    Ok(next.run(request).await)
}
