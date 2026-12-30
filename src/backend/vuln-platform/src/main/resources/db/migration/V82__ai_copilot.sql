-- AI copilot: provider settings + human-confirmed suggestions
CREATE TABLE IF NOT EXISTS ai_provider_config (
    id          BIGINT PRIMARY KEY,
    enabled     BOOLEAN      NOT NULL DEFAULT FALSE,
    base_url    VARCHAR(512) NOT NULL DEFAULT '',
    api_key     TEXT         NOT NULL DEFAULT '',
    model       VARCHAR(128) NOT NULL DEFAULT 'gpt-4o-mini',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO ai_provider_config (id, enabled, base_url, api_key, model, created_at, updated_at)
VALUES (1, FALSE, '', '', 'gpt-4o-mini', NOW(), NOW())
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS ai_suggestion (
    id               BIGSERIAL PRIMARY KEY,
    feature          VARCHAR(32)  NOT NULL,
    status           VARCHAR(16)  NOT NULL DEFAULT 'PENDING',
    target_type      VARCHAR(32)  NOT NULL,
    target_id        BIGINT,
    source_name      VARCHAR(256),
    model            VARCHAR(128),
    fallback         BOOLEAN      NOT NULL DEFAULT FALSE,
    result_json      JSONB        NOT NULL DEFAULT '{}'::jsonb,
    accepted_fields  TEXT,
    created_by       BIGINT,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    resolved_at      TIMESTAMPTZ,
    resolved_by      BIGINT
);

CREATE INDEX IF NOT EXISTS idx_ai_suggestion_target
    ON ai_suggestion (feature, target_type, target_id, created_at DESC);
