-- Gateway / online LLM: auth style + extra headers
ALTER TABLE ai_provider_config
    ADD COLUMN IF NOT EXISTS auth_type VARCHAR(32) NOT NULL DEFAULT 'BEARER';
ALTER TABLE ai_provider_config
    ADD COLUMN IF NOT EXISTS extra_headers TEXT NOT NULL DEFAULT '';
