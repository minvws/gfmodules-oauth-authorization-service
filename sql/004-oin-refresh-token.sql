ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS extra_claims jsonb NOT NULL DEFAULT '{}'::jsonb;
