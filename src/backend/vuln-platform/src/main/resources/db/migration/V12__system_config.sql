-- Singleton system settings + admin menu permissions
CREATE TABLE system_config (
    id                  BIGINT PRIMARY KEY,
    product_name        VARCHAR(128) NOT NULL,
    product_version     VARCHAR(64) NOT NULL,
    product_intro       TEXT,
    logo_file_name      VARCHAR(255),
    license_key         TEXT,
    license_org         VARCHAR(256),
    license_expire_at   DATE,
    license_status      VARCHAR(32) NOT NULL DEFAULT 'NONE',
    license_updated_at  TIMESTAMPTZ,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO system_config (
    id, product_name, product_version, product_intro, license_status, updated_at
) VALUES (
    1,
    '漏洞管理系统',
    '0.1.0',
    '统一汇聚多源漏洞发现数据，支撑清洗、分析与处置跟踪的企业安全运营平台。',
    'NONE',
    NOW()
);

INSERT INTO role_menu (role_id, menu_code)
SELECT 1, code
FROM (VALUES
    ('system.config'),
    ('system.config.save'),
    ('system.config.uploadLogo'),
    ('system.config.license')
) AS t(code)
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = t.code
);
