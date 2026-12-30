-- SCA 外部标识含项目 UUID 和包坐标，加上匹配前缀后会超过 128。
ALTER TABLE scan_finding ALTER COLUMN match_key TYPE VARCHAR(1024);
ALTER TABLE scan_finding ALTER COLUMN fingerprint TYPE VARCHAR(1024);
ALTER TABLE vulnerability ALTER COLUMN external_id TYPE VARCHAR(1024);
ALTER TABLE vulnerability ALTER COLUMN fingerprint TYPE VARCHAR(1024);
ALTER TABLE raw_finding ALTER COLUMN external_id TYPE VARCHAR(1024);
