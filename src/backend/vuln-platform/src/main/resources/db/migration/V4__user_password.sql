-- Local account password (BCrypt); LDAP users may leave null until first set
ALTER TABLE sys_user ADD COLUMN IF NOT EXISTS password_hash VARCHAR(100);
