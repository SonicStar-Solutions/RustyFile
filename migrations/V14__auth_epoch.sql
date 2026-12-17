-- Monotonic credential/security generation. Bumped atomically with password and
-- 2FA changes so in-flight logins cannot insert sessions for a stale credential.
ALTER TABLE users ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0;
