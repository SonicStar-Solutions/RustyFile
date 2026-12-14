use axum::extract::State;
use axum::http::{HeaderMap, Request};
use axum::middleware::Next;
use axum::response::Response;

use crate::api::auth::{extract_token, validate_token};
use crate::db::{token_repo, user_repo};
use crate::error::AppError;
use crate::services::media_sign::{now_unix, verify_media_signature};
use crate::state::AppState;

/// How the current request authenticated.
#[derive(Debug, Clone)]
pub(crate) enum Principal {
    /// Short-lived session JWT (web UI).
    Jwt,
    /// Personal API token (mobile clients).
    ApiToken,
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

        (user, Principal::ApiToken)
    } else {
        let claims = validate_token(&token, &state.jwt_secret, Some(&state.token_blocklist))?;

        let user = user_repo::find_by_id(&state.db, claims.sub)
            .await?
            .ok_or_else(|| AppError::Unauthorized("User not found".into()))?;

        (user, Principal::Jwt)
    };

    Ok((user, principal))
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
        if verify_media_signature(&state.jwt_secret, path, params.exp, params.sig, now_unix()) {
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
