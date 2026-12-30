-- 基线取消「已归档」：历史 ARCHIVED 视为生效中
UPDATE vuln_baseline SET status = 'ACTIVE' WHERE status = 'ARCHIVED';
