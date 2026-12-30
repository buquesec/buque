-- Per-purpose AI prompts (system + user template). Rows are seeded on first API access if empty.
CREATE TABLE IF NOT EXISTS ai_prompt (
    code            VARCHAR(32)  PRIMARY KEY,
    name            VARCHAR(128) NOT NULL,
    description     TEXT         NOT NULL DEFAULT '',
    system_prompt   TEXT         NOT NULL DEFAULT '',
    user_template   TEXT         NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
