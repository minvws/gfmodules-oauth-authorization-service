ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS extra_claims jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE refresh_tokens DROP COLUMN IF EXISTS oin_number;
ALTER TABLE refresh_tokens DROP COLUMN IF EXISTS source_id;
