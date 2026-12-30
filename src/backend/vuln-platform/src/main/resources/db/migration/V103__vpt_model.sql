CREATE TABLE IF NOT EXISTS vpt_model (
    id                        SMALLINT PRIMARY KEY,
    cvss_multiplier           INT NOT NULL DEFAULT 5,
    cvss_cap                  INT NOT NULL DEFAULT 50,
    severity_critical         INT NOT NULL DEFAULT 50,
    severity_high             INT NOT NULL DEFAULT 38,
    severity_medium           INT NOT NULL DEFAULT 25,
    severity_low              INT NOT NULL DEFAULT 12,
    exposure_public           INT NOT NULL DEFAULT 20,
    exposure_internal         INT NOT NULL DEFAULT 8,
    cert_level4               INT NOT NULL DEFAULT 15,
    cert_level3               INT NOT NULL DEFAULT 12,
    cert_level2               INT NOT NULL DEFAULT 9,
    cert_level1               INT NOT NULL DEFAULT 6,
    cert_other                INT NOT NULL DEFAULT 3,
    regulatory_hit            INT NOT NULL DEFAULT 10,
    epss_multiplier           INT NOT NULL DEFAULT 15,
    epss_cap                  INT NOT NULL DEFAULT 15,
    score_cap                 INT NOT NULL DEFAULT 100,
    level_p0                  INT NOT NULL DEFAULT 85,
    level_p1                  INT NOT NULL DEFAULT 65,
    level_p2                  INT NOT NULL DEFAULT 40,
    kev_floor_score           INT NOT NULL DEFAULT 65,
    kev_exposed_floor_score   INT NOT NULL DEFAULT 85,
    epss_file_name            VARCHAR(255),
    epss_imported_at          TIMESTAMPTZ,
    epss_updated_count        INT,
    kev_file_name             VARCHAR(255),
    kev_imported_at           TIMESTAMPTZ,
    kev_count                 INT,
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO vpt_model (id)
VALUES (1)
ON CONFLICT (id) DO NOTHING;
