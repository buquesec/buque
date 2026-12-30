-- Per source-type overlay for AI interpret prompts. NULL-less: default stays on ai_prompt.
CREATE TABLE IF NOT EXISTS ai_prompt_override (
    id              BIGSERIAL PRIMARY KEY,
    purpose_code    VARCHAR(32) NOT NULL,
    source_type_id  BIGINT NOT NULL REFERENCES source_type(id) ON DELETE CASCADE,
    system_prompt   TEXT NOT NULL DEFAULT '',
    user_template   TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (purpose_code, source_type_id)
);

CREATE INDEX IF NOT EXISTS idx_ai_prompt_override_purpose ON ai_prompt_override(purpose_code);
