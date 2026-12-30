-- 没筛选、能看全部数据时，第 2 页起按这里的起点取 20 行。第 0 页不记，打开时实时取。
CREATE TABLE IF NOT EXISTS vuln_list_page_start (
    page_no INTEGER PRIMARY KEY,
    updated_at TIMESTAMPTZ NOT NULL,
    vuln_id BIGINT NOT NULL
);
