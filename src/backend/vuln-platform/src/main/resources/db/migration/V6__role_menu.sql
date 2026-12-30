-- Role menu scope: which frontend modules/menus a role can access
CREATE TABLE role_menu (
    id              BIGSERIAL PRIMARY KEY,
    role_id         BIGINT NOT NULL REFERENCES role(id) ON DELETE CASCADE,
    menu_code       VARCHAR(64) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_role_menu UNIQUE (role_id, menu_code)
);

CREATE INDEX idx_role_menu_role ON role_menu(role_id);

-- Seed menus for existing roles
-- PLATFORM_ADMIN: all
INSERT INTO role_menu (role_id, menu_code) VALUES
(1, 'vuln'),
(1, 'asset.projects'),
(1, 'asset.app-systems'),
(1, 'asset.app-subsystems'),
(1, 'discovery'),
(1, 'profile'),
(1, 'system');

-- APP_OWNER / SUBSYSTEM_OWNER: business menus only
INSERT INTO role_menu (role_id, menu_code) VALUES
(2, 'vuln'),
(2, 'asset.projects'),
(2, 'asset.app-systems'),
(2, 'asset.app-subsystems'),
(2, 'discovery'),
(2, 'profile'),
(3, 'vuln'),
(3, 'asset.projects'),
(3, 'asset.app-systems'),
(3, 'asset.app-subsystems'),
(3, 'discovery'),
(3, 'profile');
