CREATE TABLE IF NOT EXISTS refresh_tokens (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_sha256    varchar(64) NOT NULL,
    ura_number      varchar(10) NOT NULL,
    mtls_x5t_s256   text NOT NULL,
    target_audience text NOT NULL DEFAULT '',
    scopes          text NOT NULL DEFAULT '',
    expires_at      timestamptz NOT NULL,
    revoked         boolean NOT NULL DEFAULT false,
    revoked_at      timestamptz NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_refresh_tokens_token_sha256
    ON refresh_tokens (token_sha256);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_ura_number
    ON refresh_tokens (ura_number);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at
    ON refresh_tokens (expires_at);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_active
    ON refresh_tokens (ura_number, expires_at)
    WHERE revoked = false;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_mtls_x5t_s256
    ON refresh_tokens (mtls_x5t_s256);
