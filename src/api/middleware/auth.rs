use axum::extract::State;
use axum::http::Request;
use axum::middleware::Next;
use axum::response::Response;

use crate::api::auth::{extract_token, validate_token, Claims};
use crate::db::{token_repo, user_repo};
use crate::error::AppError;
use crate::state::AppState;

/// How the current request authenticated.
#[derive(Debug, Clone)]
pub(crate) enum Principal {
    /// Short-lived session JWT (web UI).
    Jwt(Claims),
    /// Personal API token (mobile clients).
    ApiToken { id: i64 },
}

pub async fn require_auth(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, AppError> {
    let token = extract_token(request.headers())?;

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
        let claims = validate_token(&token, &state.jwt_secret, Some(&state.token_blocklist))?;

        let user = user_repo::find_by_id(&state.db, claims.sub)
            .await?
            .ok_or_else(|| AppError::Unauthorized("User not found".into()))?;

        (user, Principal::Jwt(claims))
    };

    request.extensions_mut().insert(principal);
    request.extensions_mut().insert(user);

    Ok(next.run(request).await)
}
