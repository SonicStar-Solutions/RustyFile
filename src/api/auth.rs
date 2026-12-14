use std::net::SocketAddr;

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{middleware, Json, Router};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Secret, TOTP};

use crate::api::middleware::auth::{require_auth, Principal};
use crate::db::{token_repo, user_repo};
use crate::error::AppError;
use crate::state::AppState;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct Claims {
    pub sub: i64,
    pub role: String,
    pub exp: u64,
    pub iat: u64,
    pub iss: String,
    pub aud: String,
}

pub(crate) fn create_token(
    user_id: i64,
    role: &str,
    secret: &[u8],
    expiry_hours: u64,
) -> Result<String, AppError> {
    let now = chrono::Utc::now().timestamp() as u64;
    let exp = now + expiry_hours * 3600;

    let claims = Claims {
        sub: user_id,
        role: role.to_string(),
        exp,
        iat: now,
        iss: "rustyfile".to_string(),
        aud: "rustyfile".to_string(),
    };

    let header = Header::new(jsonwebtoken::Algorithm::HS256);
    let token = encode(&header, &claims, &EncodingKey::from_secret(secret))
        .map_err(|e| AppError::Internal(format!("Token creation error: {e}")))?;

    Ok(token)
}

pub(crate) fn validate_token(
    token: &str,
    secret: &[u8],
    blocklist: Option<&crate::state::TokenBlocklist>,
) -> Result<Claims, AppError> {
    if let Some(bl) = blocklist {
        if bl.contains_key(token) {
            return Err(AppError::Unauthorized("Token has been revoked".into()));
        }
    }

    let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_issuer(&["rustyfile"]);
    validation.set_audience(&["rustyfile"]);

    let token_data = decode::<Claims>(token, &DecodingKey::from_secret(secret), &validation)
        .map_err(|_| AppError::Unauthorized("Invalid or expired token".into()))?;

    Ok(token_data.claims)
}

pub(crate) fn extract_token(headers: &HeaderMap) -> Result<String, AppError> {
    if let Some(auth_header) = headers.get("authorization") {
        let auth_str = auth_header
            .to_str()
            .map_err(|_| AppError::Unauthorized("Invalid Authorization header".into()))?;

        if let Some(token) = auth_str.strip_prefix("Bearer ") {
            let token = token.trim();
            if !token.is_empty() {
                return Ok(token.to_string());
            }
        }
    }

    if let Some(cookie_header) = headers.get("cookie") {
        let cookie_str = cookie_header
            .to_str()
            .map_err(|_| AppError::Unauthorized("Invalid Cookie header".into()))?;

        for cookie in cookie_str.split(';') {
            let cookie = cookie.trim();
            if let Some(value) = cookie.strip_prefix("rustyfile_token=") {
                let value = value.trim();
                if !value.is_empty() {
                    return Ok(value.to_string());
                }
            }
        }
    }

    Err(AppError::Unauthorized(
        "No authentication token provided".into(),
    ))
}

pub(crate) fn build_auth_cookie(token: &str, jwt_expiry_hours: u64, secure: bool) -> String {
    let mut cookie = format!(
        "rustyfile_token={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        token,
        jwt_expiry_hours * 3600
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct LoginRequest {
    username: String,
    password: String,
    /// TOTP code, required when two-factor authentication is enabled.
    otp: Option<String>,
    /// One-time recovery code, an alternative to `otp`.
    recovery_code: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct AuthResponse {
    user: user_repo::User,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct RefreshResponse {
    user: user_repo::User,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct LogoutResponse {
    message: String,
}

#[utoipa::path(
    post,
    path = "/api/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, body = AuthResponse, description = "Sets the session cookie"),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 429, body = crate::api::openapi::ErrorBody),
    )
)]
async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<impl axum::response::IntoResponse, AppError> {
    let client_ip =
        crate::api::extract_client_ip(&headers, Some(peer_addr), &state.config.trusted_proxies);

    if state.login_limiter.check_key(&client_ip).is_err() {
        tracing::warn!(client_ip = %client_ip, "Login rate limit exceeded");
        return Err(AppError::TooManyRequests(
            "Too many login attempts. Please try again later.".into(),
        ));
    }

    let maybe_user = user_repo::find_by_username(&state.db, &body.username).await?;

    match maybe_user {
        Some(user) => {
            let parsed_hash = PasswordHash::new(&user.password_hash)
                .map_err(|e| AppError::Internal(format!("Password hash parse error: {e}")))?;

            if Argon2::default()
                .verify_password(body.password.as_bytes(), &parsed_hash)
                .is_err()
            {
                return Err(AppError::Unauthorized(
                    "Invalid username or password".into(),
                ));
            }

            if let Some(two_factor) = user_repo::get_2fa(&state.db, user.id).await? {
                if two_factor.enabled {
                    let verified = match (&body.otp, &body.recovery_code) {
                        (Some(otp), _) => {
                            verify_totp(&two_factor.secret, &user.username, otp)?
                        }
                        (None, Some(code)) => {
                            verify_recovery_code(&state, user.id, code).await?
                        }
                        _ => false,
                    };
                    if !verified {
                        return Err(AppError::Unauthorized(
                            "Two-factor code required or invalid".into(),
                        ));
                    }
                }
            }

            let token = create_token(
                user.id,
                &user.role,
                &state.jwt_secret,
                state.config.jwt_expiry_hours,
            )?;

            let cookie = build_auth_cookie(
                &token,
                state.config.jwt_expiry_hours,
                state.config.secure_cookie,
            );

            Ok((
                StatusCode::OK,
                [(axum::http::header::SET_COOKIE, cookie)],
                Json(AuthResponse { user }),
            ))
        }
        None => {
            // Constant-time failure: verify against pre-hashed dummy.
            let parsed = PasswordHash::new(&state.dummy_hash).expect("Dummy hash is valid PHC");
            let _ = Argon2::default().verify_password(body.password.as_bytes(), &parsed);

            Err(AppError::Unauthorized(
                "Invalid username or password".into(),
            ))
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/auth/logout",
    tag = "auth",
    responses((status = 200, body = LogoutResponse, description = "Clears the session cookie"))
)]
async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl axum::response::IntoResponse {
    if let Ok(token) = extract_token(&headers) {
        // Only JWTs are blocklisted; API tokens are revoked through
        // DELETE /api/tokens/{id}.
        if !token.starts_with(crate::db::token_repo::TOKEN_PREFIX) {
            state.token_blocklist.insert(token, ()).await;
        }
    }

    let mut clear_cookie =
        "rustyfile_token=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string();
    if state.config.secure_cookie {
        clear_cookie.push_str("; Secure");
    }
    (
        [(axum::http::header::SET_COOKIE, clear_cookie)],
        Json(LogoutResponse {
            message: "Logged out".into(),
        }),
    )
}

#[utoipa::path(
    post,
    path = "/api/auth/refresh",
    tag = "auth",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = RefreshResponse, description = "Rotates the session cookie"),
        (status = 401, body = crate::api::openapi::ErrorBody),
    )
)]
async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, AppError> {
    let token = extract_token(&headers)?;
    let claims = validate_token(&token, &state.jwt_secret, Some(&state.token_blocklist))?;

    let user = user_repo::find_by_id(&state.db, claims.sub)
        .await?
        .ok_or_else(|| AppError::Unauthorized("User no longer exists".into()))?;

    let new_token = create_token(
        user.id,
        &user.role,
        &state.jwt_secret,
        state.config.jwt_expiry_hours,
    )?;

    state.token_blocklist.insert(token, ()).await;

    let cookie = build_auth_cookie(
        &new_token,
        state.config.jwt_expiry_hours,
        state.config.secure_cookie,
    );

    Ok((
        [(axum::http::header::SET_COOKIE, cookie)],
        Json(RefreshResponse { user }),
    ))
}

// ── Password and two-factor authentication ────────────────────────────────

const TOTP_ISSUER: &str = "RustyFile";
const RECOVERY_CODE_COUNT: usize = 8;

fn require_jwt(principal: &Principal) -> Result<(), AppError> {
    if matches!(principal, Principal::Jwt) {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "This operation requires a web session".into(),
        ))
    }
}

fn totp_for(secret: &str, account: &str) -> Result<TOTP, AppError> {
    let bytes = Secret::Encoded(secret.to_string())
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("Invalid TOTP secret: {e}")))?;

    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        bytes,
        Some(TOTP_ISSUER.to_string()),
        account.to_string(),
    )
    .map_err(|e| AppError::Internal(format!("TOTP setup error: {e}")))
}

/// Checks a TOTP code with a one-step skew in each direction.
fn verify_totp(secret: &str, account: &str, code: &str) -> Result<bool, AppError> {
    let totp = totp_for(secret, account)?;
    Ok(totp.check_current(code.trim()).unwrap_or(false))
}

async fn verify_recovery_code(
    state: &AppState,
    user_id: i64,
    code: &str,
) -> Result<bool, AppError> {
    let code = code.trim();
    let candidates = user_repo::unused_recovery_codes(&state.db, user_id).await?;

    for (id, hash) in candidates {
        let Ok(parsed) = PasswordHash::new(&hash) else {
            continue;
        };
        if Argon2::default()
            .verify_password(code.as_bytes(), &parsed)
            .is_ok()
        {
            user_repo::mark_recovery_code_used(&state.db, id).await?;
            return Ok(true);
        }
    }

    Ok(false)
}

fn verify_user_password(user: &user_repo::User, password: &str) -> Result<bool, AppError> {
    let parsed = PasswordHash::new(&user.password_hash)
        .map_err(|e| AppError::Internal(format!("Password hash parse error: {e}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

fn generate_recovery_code() -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    format!("{}-{}", &raw[..5], &raw[5..10])
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
    /// Also revoke all API tokens (signs the mobile app out).
    #[serde(default)]
    revoke_tokens: bool,
}

#[utoipa::path(
    post,
    path = "/api/auth/password",
    tag = "auth",
    security(("bearer_auth" = [])),
    request_body = ChangePasswordRequest,
    responses(
        (status = 204, description = "Password changed"),
        (status = 400, body = crate::api::openapi::ErrorBody),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 403, body = crate::api::openapi::ErrorBody, description = "Requires a web session"),
    )
)]
async fn change_password(
    State(state): State<AppState>,
    Extension(user): Extension<user_repo::User>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<StatusCode, AppError> {
    require_jwt(&principal)?;

    if !verify_user_password(&user, &body.current_password)? {
        return Err(AppError::Unauthorized(
            "Current password is incorrect".into(),
        ));
    }
    if body.new_password.len() < state.config.min_password_length {
        return Err(AppError::BadRequest(format!(
            "Password must be at least {} characters",
            state.config.min_password_length
        )));
    }
    if body.new_password.len() > state.config.max_password_length {
        return Err(AppError::BadRequest(format!(
            "Password must not exceed {} characters",
            state.config.max_password_length
        )));
    }

    let hash = user_repo::hash_password(&body.new_password)?;
    user_repo::update_password(&state.db, user.id, &hash).await?;

    if body.revoke_tokens {
        token_repo::revoke_all(&state.db, user.id).await?;
    }

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct TwoFactorSetupResponse {
    /// Base32 TOTP secret (also embedded in `otpauth_uri`).
    secret: String,
    otpauth_uri: String,
}

#[utoipa::path(
    post,
    path = "/api/auth/2fa/setup",
    tag = "auth",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = TwoFactorSetupResponse, description = "Scan the URI with an authenticator app, then confirm with /2fa/enable"),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 403, body = crate::api::openapi::ErrorBody, description = "Requires a web session"),
        (status = 409, body = crate::api::openapi::ErrorBody, description = "2FA already enabled"),
    )
)]
async fn setup_2fa(
    State(state): State<AppState>,
    Extension(user): Extension<user_repo::User>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<TwoFactorSetupResponse>, AppError> {
    require_jwt(&principal)?;

    if let Some(existing) = user_repo::get_2fa(&state.db, user.id).await? {
        if existing.enabled {
            return Err(AppError::Conflict(
                "Two-factor authentication is already enabled".into(),
            ));
        }
    }

    let secret = Secret::generate_secret().to_encoded().to_string();
    user_repo::upsert_2fa_secret(&state.db, user.id, &secret).await?;

    let totp = totp_for(&secret, &user.username)?;

    Ok(Json(TwoFactorSetupResponse {
        otpauth_uri: totp.get_url(),
        secret,
    }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct EnableTwoFactorRequest {
    code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct EnableTwoFactorResponse {
    /// Shown exactly once; each code works once instead of a TOTP code.
    recovery_codes: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/api/auth/2fa/enable",
    tag = "auth",
    security(("bearer_auth" = [])),
    request_body = EnableTwoFactorRequest,
    responses(
        (status = 200, body = EnableTwoFactorResponse),
        (status = 400, body = crate::api::openapi::ErrorBody),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 403, body = crate::api::openapi::ErrorBody),
    )
)]
async fn enable_2fa(
    State(state): State<AppState>,
    Extension(user): Extension<user_repo::User>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<EnableTwoFactorRequest>,
) -> Result<Json<EnableTwoFactorResponse>, AppError> {
    require_jwt(&principal)?;

    let two_factor = user_repo::get_2fa(&state.db, user.id)
        .await?
        .ok_or_else(|| AppError::BadRequest("Start two-factor setup first".into()))?;

    if two_factor.enabled {
        return Err(AppError::Conflict(
            "Two-factor authentication is already enabled".into(),
        ));
    }

    if !verify_totp(&two_factor.secret, &user.username, &body.code)? {
        return Err(AppError::Unauthorized("Invalid two-factor code".into()));
    }

    user_repo::set_2fa_enabled(&state.db, user.id, true).await?;

    let recovery_codes: Vec<String> = (0..RECOVERY_CODE_COUNT)
        .map(|_| generate_recovery_code())
        .collect();
    let mut hashes = Vec::with_capacity(recovery_codes.len());
    for code in &recovery_codes {
        hashes.push(user_repo::hash_password(code)?);
    }
    user_repo::replace_recovery_codes(&state.db, user.id, hashes).await?;

    Ok(Json(EnableTwoFactorResponse { recovery_codes }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct DisableTwoFactorRequest {
    password: String,
    otp: Option<String>,
    recovery_code: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/auth/2fa/disable",
    tag = "auth",
    security(("bearer_auth" = [])),
    request_body = DisableTwoFactorRequest,
    responses(
        (status = 204, description = "Two-factor authentication disabled"),
        (status = 400, body = crate::api::openapi::ErrorBody),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 403, body = crate::api::openapi::ErrorBody),
    )
)]
async fn disable_2fa(
    State(state): State<AppState>,
    Extension(user): Extension<user_repo::User>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<DisableTwoFactorRequest>,
) -> Result<StatusCode, AppError> {
    require_jwt(&principal)?;

    if !verify_user_password(&user, &body.password)? {
        return Err(AppError::Unauthorized("Password is incorrect".into()));
    }

    let two_factor = user_repo::get_2fa(&state.db, user.id)
        .await?
        .filter(|two_factor| two_factor.enabled)
        .ok_or_else(|| {
            AppError::BadRequest("Two-factor authentication is not enabled".into())
        })?;

    let verified = match (&body.otp, &body.recovery_code) {
        (Some(otp), _) => verify_totp(&two_factor.secret, &user.username, otp)?,
        (None, Some(code)) => verify_recovery_code(&state, user.id, code).await?,
        _ => false,
    };
    if !verified {
        return Err(AppError::Unauthorized(
            "Two-factor code required or invalid".into(),
        ));
    }

    user_repo::delete_2fa(&state.db, user.id).await?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct TwoFactorStatusResponse {
    enabled: bool,
}

#[utoipa::path(
    get,
    path = "/api/auth/2fa/status",
    tag = "auth",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = TwoFactorStatusResponse),
        (status = 401, body = crate::api::openapi::ErrorBody),
        (status = 403, body = crate::api::openapi::ErrorBody),
    )
)]
async fn two_factor_status(
    State(state): State<AppState>,
    Extension(user): Extension<user_repo::User>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<TwoFactorStatusResponse>, AppError> {
    require_jwt(&principal)?;

    let enabled = user_repo::get_2fa(&state.db, user.id)
        .await?
        .map(|two_factor| two_factor.enabled)
        .unwrap_or(false);

    Ok(Json(TwoFactorStatusResponse { enabled }))
}

pub fn routes(state: AppState) -> Router<AppState> {
    let protected = Router::new()
        .route("/password", post(change_password))
        .route("/2fa/status", get(two_factor_status))
        .route("/2fa/setup", post(setup_2fa))
        .route("/2fa/enable", post(enable_2fa))
        .route("/2fa/disable", post(disable_2fa))
        .route_layer(middleware::from_fn_with_state(state, require_auth));

    Router::new()
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/refresh", post(refresh))
        .merge(protected)
}
