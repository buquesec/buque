-- 漏洞扩展字段目录：声明式 key，值写入 vulnerability.custom_fields
CREATE TABLE IF NOT EXISTS vuln_field_def (
    id            BIGSERIAL PRIMARY KEY,
    field_key     VARCHAR(64)  NOT NULL UNIQUE,
    label         VARCHAR(128) NOT NULL,
    field_type    VARCHAR(32)  NOT NULL,
    options       JSONB,
    applies_to    JSONB        NOT NULL DEFAULT '["*"]'::jsonb,
    required      BOOLEAN      NOT NULL DEFAULT FALSE,
    list_visible  BOOLEAN      NOT NULL DEFAULT FALSE,
    filterable    BOOLEAN      NOT NULL DEFAULT FALSE,
    enabled       BOOLEAN      NOT NULL DEFAULT TRUE,
    builtin       BOOLEAN      NOT NULL DEFAULT FALSE,
    sort_order    INT          NOT NULL DEFAULT 100,
    description   TEXT,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO vuln_field_def (
    field_key, label, field_type, options, applies_to, required, list_visible, filterable,
    enabled, builtin, sort_order, description
) VALUES
    ('filePath', '文件路径', 'TEXT', NULL, '["SAST"]'::jsonb, FALSE, TRUE, TRUE, TRUE, TRUE, 10, 'SAST 源文件路径'),
    ('lineNumber', '行号', 'NUMBER', NULL, '["SAST"]'::jsonb, FALSE, TRUE, FALSE, TRUE, TRUE, 20, 'SAST 问题行号'),
    ('ruleId', '规则编号', 'TEXT', NULL, '["SAST"]'::jsonb, FALSE, TRUE, TRUE, TRUE, TRUE, 30, 'SAST 规则 / 检查项编号'),
    ('codeSnippet', '代码片段', 'TEXTAREA', NULL, '["SAST"]'::jsonb, FALSE, FALSE, FALSE, TRUE, TRUE, 40, '相关源代码摘录'),
    ('purl', 'PURL', 'TEXT', NULL, '["SCA"]'::jsonb, FALSE, TRUE, TRUE, TRUE, TRUE, 50, '软件包 URL'),
    ('license', '许可证', 'TEXT', NULL, '["SCA"]'::jsonb, FALSE, TRUE, TRUE, TRUE, TRUE, 60, '开源许可证'),
    ('dependencyPath', '依赖路径', 'TEXTAREA', NULL, '["SCA"]'::jsonb, FALSE, FALSE, FALSE, TRUE, TRUE, 70, '组件依赖链路'),
    ('requestUrl', '请求 URL', 'URL', NULL, '["IAST","DAST","PENTEST"]'::jsonb, FALSE, TRUE, TRUE, TRUE, TRUE, 80, '受影响 URL'),
    ('requestSample', '请求报文', 'TEXTAREA', NULL, '["IAST","DAST","PENTEST"]'::jsonb, FALSE, FALSE, FALSE, TRUE, TRUE, 90, 'HTTP 请求样例'),
    ('responseSample', '响应报文', 'TEXTAREA', NULL, '["IAST","DAST","PENTEST"]'::jsonb, FALSE, FALSE, FALSE, TRUE, TRUE, 100, 'HTTP 响应样例'),
    ('poc', 'PoC / 利用证明', 'TEXTAREA', NULL, '["IAST","DAST","PENTEST"]'::jsonb, FALSE, FALSE, FALSE, TRUE, TRUE, 110, '利用证明或攻击步骤摘要'),
    ('reproduceSteps', '复现步骤', 'TEXTAREA', NULL, '["PENTEST"]'::jsonb, FALSE, FALSE, FALSE, TRUE, TRUE, 120, '人工渗透复现步骤')
ON CONFLICT (field_key) DO NOTHING;

INSERT INTO role_menu (role_id, menu_code)
SELECT r.id, t.code
FROM role r
CROSS JOIN (VALUES
    ('system.field-catalog'),
    ('system.field-catalog.edit')
) AS t(code)
WHERE r.code = 'PLATFORM_ADMIN'
  AND NOT EXISTS (
      SELECT 1 FROM role_menu rm
      WHERE rm.role_id = r.id AND rm.menu_code = t.code
  );

INSERT INTO role_menu (role_id, menu_code)
SELECT DISTINCT rm.role_id, 'system.field-catalog'
FROM role_menu rm
WHERE rm.menu_code IN ('system.config', 'system.vuln-config')
  AND NOT EXISTS (
      SELECT 1 FROM role_menu x
      WHERE x.role_id = rm.role_id AND x.menu_code = 'system.field-catalog'
  );
