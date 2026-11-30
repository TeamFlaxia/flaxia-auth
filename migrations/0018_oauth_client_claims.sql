-- Per-client allowlist for UserInfo claims.
--
-- New clients default to an empty allowlist: unless a claim is explicitly
-- permitted, UserInfo returns only `sub`. Clients that existed before this
-- migration are backfilled with every claim the previous implementation
-- returned, so upgrading does not silently break existing integrations.
-- Scopes remain the primary gate; the allowlist can only narrow what a scope
-- would otherwise disclose.
ALTER TABLE oauth_clients ADD COLUMN allowed_claims TEXT NOT NULL DEFAULT '[]';
UPDATE oauth_clients SET allowed_claims = '["preferred_username","name","email","email_verified"]';
