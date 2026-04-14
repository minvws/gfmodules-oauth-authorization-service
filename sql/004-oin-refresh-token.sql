ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS oin_number varchar(20);
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS source_id  varchar(255);
