//! Persistent server-side session records backing JWTs.
//!
//! The JWT carries the session `sid` and the current key id `jti`. Rotation
//! (refresh) atomically swaps `jti`; logout/password change/2FA enable revoke
//! the session row. This keeps revocation across restarts, makes refresh
//! replay-safe, and lets logout revoke all descendants of one session.

use deadpool_sqlite::Pool;
use rusqlite::{params, OptionalExtension};

use crate::db;
use crate::error::AppError;

pub struct Session {
    pub id: String,
    pub jti: String,
}

pub async fn create(
    pool: &Pool,
    user_id: i64,
    expires_at: i64,
    now: i64,
) -> Result<Session, AppError> {
    let id = uuid::Uuid::new_v4().to_string();
    let jti = uuid::Uuid::new_v4().to_string();
    let id_for_db = id.clone();
    let jti_for_db = jti.clone();

    db::interact(pool, move |conn| {
        conn.execute(
            "INSERT INTO sessions (id, user_id, jti, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id_for_db, user_id, jti_for_db, now, expires_at],
        )?;
        Ok(())
    })
    .await?;

    Ok(Session { id, jti })
}

/// Whether `sid`/`jti` names the current, unrevoked, unexpired session key.
pub async fn is_current(pool: &Pool, sid: &str, jti: &str, now: i64) -> Result<bool, AppError> {
    let sid = sid.to_string();
    let jti = jti.to_string();
    db::interact(pool, move |conn| {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions \
             WHERE id = ?1 AND jti = ?2 AND revoked_at IS NULL AND expires_at > ?3",
            params![sid, jti, now],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    })
    .await
}

/// Whether a session family is still active (regardless of rotated key id).
pub async fn is_active(pool: &Pool, sid: &str, now: i64) -> Result<bool, AppError> {
    let sid = sid.to_string();
    db::interact(pool, move |conn| {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions \
             WHERE id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
            params![sid, now],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    })
    .await
}

/// Atomically rotates the current key id to `new_jti`. Returns false when the
/// session was revoked, expired, or already rotated by a concurrent refresh.
pub async fn rotate(
    pool: &Pool,
    sid: &str,
    old_jti: &str,
    new_jti: &str,
    new_expires_at: i64,
    now: i64,
) -> Result<bool, AppError> {
    let sid = sid.to_string();
    let old_jti = old_jti.to_string();
    let new_jti = new_jti.to_string();
    let changed = db::interact(pool, move |conn| {
        conn.execute(
            "UPDATE sessions SET jti = ?1, expires_at = ?2 \
             WHERE id = ?3 AND jti = ?4 AND revoked_at IS NULL AND expires_at > ?5",
            params![new_jti, new_expires_at, sid, old_jti, now],
        )
    })
    .await?;
    Ok(changed == 1)
}

/// Revokes one session family (logout).
pub async fn revoke(pool: &Pool, sid: &str, user_id: i64, now: i64) -> Result<bool, AppError> {
    let sid = sid.to_string();
    let changed = db::interact(pool, move |conn| {
        conn.execute(
            "UPDATE sessions SET revoked_at = ?1 \
             WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
            params![now, sid, user_id],
        )
    })
    .await?;
    Ok(changed > 0)
}

/// Revokes every active session for a user (password change, 2FA change).
pub async fn revoke_all_for_user(pool: &Pool, user_id: i64, now: i64) -> Result<usize, AppError> {
    db::interact(pool, move |conn| {
        conn.execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
            params![now, user_id],
        )
    })
    .await
}

/// Consumes a TOTP time step, rejecting reused or older steps atomically.
pub async fn consume_totp_step(pool: &Pool, user_id: i64, step: i64) -> Result<bool, AppError> {
    db::interact(pool, move |conn| {
        let tx = conn.transaction()?;
        let last: Option<i64> = tx
            .query_row(
                "SELECT last_step FROM totp_state WHERE user_id = ?1",
                params![user_id],
                |row| row.get(0),
            )
            .optional()?;
        if last.is_some_and(|last| step <= last) {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO totp_state (user_id, last_step) VALUES (?1, ?2) \
             ON CONFLICT(user_id) DO UPDATE SET last_step = excluded.last_step",
            params![user_id, step],
        )?;
        tx.commit()?;
        Ok(true)
    })
    .await
}
