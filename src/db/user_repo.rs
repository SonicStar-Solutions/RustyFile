use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHasher};
use deadpool_sqlite::Pool;
use rusqlite::OptionalExtension;
use serde::Serialize;

use crate::db;
use crate::error::AppError;

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct User {
    pub id: i64,
    pub username: String,
    #[serde(skip)]
    pub password_hash: String,
    pub role: String,
    pub created_at: String,
    pub updated_at: String,
}

fn row_to_user(row: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        role: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

pub async fn admin_exists(pool: &Pool) -> Result<bool, AppError> {
    db::interact(pool, |conn| {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'",
            [],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    })
    .await
}

pub(crate) fn hash_password(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(format!("Password hashing error: {e}")))?;
    Ok(hash.to_string())
}

pub(crate) async fn create_user(
    pool: &Pool,
    username: &str,
    password_hash: &str,
    role: &str,
) -> Result<User, AppError> {
    let username = username.to_string();
    let password_hash = password_hash.to_string();
    let role = role.to_string();

    db::interact(pool, move |conn| {
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?1, ?2, ?3)",
            rusqlite::params![username, password_hash, role],
        )?;

        let id = conn.last_insert_rowid();

        conn.query_row(
            "SELECT id, username, password_hash, role, created_at, updated_at \
             FROM users WHERE id = ?1",
            rusqlite::params![id],
            row_to_user,
        )
    })
    .await
}

pub(crate) async fn find_by_username(
    pool: &Pool,
    username: &str,
) -> Result<Option<User>, AppError> {
    let username = username.to_string();

    db::interact(pool, move |conn| {
        let result = conn.query_row(
            "SELECT id, username, password_hash, role, created_at, updated_at \
             FROM users WHERE username = ?1",
            rusqlite::params![username],
            row_to_user,
        );

        match result {
            Ok(user) => Ok(Some(user)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    })
    .await
}

pub(crate) async fn find_by_id(pool: &Pool, user_id: i64) -> Result<Option<User>, AppError> {
    db::interact(pool, move |conn| {
        let result = conn.query_row(
            "SELECT id, username, password_hash, role, created_at, updated_at \
             FROM users WHERE id = ?1",
            rusqlite::params![user_id],
            row_to_user,
        );

        match result {
            Ok(user) => Ok(Some(user)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    })
    .await
}

// ── Password and two-factor authentication state ──────────────────────────

/// TOTP state for a user (base32 secret + whether 2FA is active).
#[derive(Debug, Clone)]
pub struct TwoFactor {
    pub secret: String,
    pub enabled: bool,
}

pub(crate) async fn get_2fa(pool: &Pool, user_id: i64) -> Result<Option<TwoFactor>, AppError> {
    db::interact(pool, move |conn| {
        conn.query_row(
            "SELECT totp_secret, enabled FROM user_2fa WHERE user_id = ?1",
            rusqlite::params![user_id],
            |row| {
                Ok(TwoFactor {
                    secret: row.get(0)?,
                    enabled: row.get::<_, i64>(1)? != 0,
                })
            },
        )
        .optional()
    })
    .await
}

/// Stores a pending (not yet enabled) TOTP secret. Re-running setup replaces
/// it and disables 2FA until the code is confirmed.
pub(crate) async fn upsert_2fa_secret(
    pool: &Pool,
    user_id: i64,
    secret: &str,
) -> Result<(), AppError> {
    let secret = secret.to_string();
    let now = chrono::Utc::now().timestamp();
    db::interact(pool, move |conn| {
        conn.execute(
            "INSERT INTO user_2fa (user_id, totp_secret, enabled, updated_at) \
             VALUES (?1, ?2, 0, ?3) \
             ON CONFLICT(user_id) DO UPDATE SET \
               totp_secret = excluded.totp_secret, enabled = 0, updated_at = excluded.updated_at",
            rusqlite::params![user_id, secret, now],
        )?;
        Ok(())
    })
    .await
}

pub(crate) async fn set_2fa_enabled(
    pool: &Pool,
    user_id: i64,
    enabled: bool,
) -> Result<(), AppError> {
    let now = chrono::Utc::now().timestamp();
    db::interact(pool, move |conn| {
        conn.execute(
            "UPDATE user_2fa SET enabled = ?1, updated_at = ?2 WHERE user_id = ?3",
            rusqlite::params![i64::from(enabled), now, user_id],
        )?;
        Ok(())
    })
    .await
}

/// Removes the TOTP secret and all recovery codes.
pub(crate) async fn delete_2fa(pool: &Pool, user_id: i64) -> Result<(), AppError> {
    db::interact(pool, move |conn| {
        conn.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1",
            rusqlite::params![user_id],
        )?;
        conn.execute(
            "DELETE FROM user_2fa WHERE user_id = ?1",
            rusqlite::params![user_id],
        )?;
        Ok(())
    })
    .await
}

/// Replaces all recovery codes with `hashes` (one per code).
pub(crate) async fn replace_recovery_codes(
    pool: &Pool,
    user_id: i64,
    hashes: Vec<String>,
) -> Result<(), AppError> {
    db::interact(pool, move |conn| {
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1",
            rusqlite::params![user_id],
        )?;
        for hash in hashes {
            tx.execute(
                "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
                rusqlite::params![user_id, hash],
            )?;
        }
        tx.commit()?;
        Ok(())
    })
    .await
}

/// Unused recovery codes as `(id, hash)` pairs.
pub(crate) async fn unused_recovery_codes(
    pool: &Pool,
    user_id: i64,
) -> Result<Vec<(i64, String)>, AppError> {
    db::interact(pool, move |conn| {
        let mut stmt = conn.prepare(
            "SELECT id, code_hash FROM recovery_codes \
             WHERE user_id = ?1 AND used_at IS NULL",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![user_id], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
    .await
}

/// Consumes a recovery code only if it has not been used yet.
pub(crate) async fn mark_recovery_code_used(pool: &Pool, id: i64) -> Result<bool, AppError> {
    let now = chrono::Utc::now().timestamp();
    let changed = db::interact(pool, move |conn| {
        conn.execute(
            "UPDATE recovery_codes SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL",
            rusqlite::params![now, id],
        )
    })
    .await?;
    Ok(changed == 1)
}

pub(crate) async fn update_password(
    pool: &Pool,
    user_id: i64,
    password_hash: &str,
) -> Result<(), AppError> {
    let password_hash = password_hash.to_string();
    db::interact(pool, move |conn| {
        conn.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            rusqlite::params![password_hash, user_id],
        )?;
        Ok(())
    })
    .await
}
