-- 漏洞列表默认按更新时间倒序翻页。缺这列时要给全表排序，数据到百万级会超过页面 30 秒。
CREATE INDEX IF NOT EXISTS idx_vuln_open_updated
    ON vulnerability (updated_at DESC, id DESC)
    WHERE deleted_at IS NULL;
