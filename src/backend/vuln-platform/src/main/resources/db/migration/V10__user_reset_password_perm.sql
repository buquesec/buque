-- Admin can reset other users' passwords
INSERT INTO role_menu (role_id, menu_code)
SELECT 1, 'system.users.resetPassword'
WHERE NOT EXISTS (
    SELECT 1 FROM role_menu rm WHERE rm.role_id = 1 AND rm.menu_code = 'system.users.resetPassword'
);
