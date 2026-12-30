-- 漏洞来源代码仓库/分支：用于按代码线（仓库+分支）区分防重复与自动关闭
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS source_repo_url VARCHAR(1024);
ALTER TABLE vulnerability ADD COLUMN IF NOT EXISTS source_repo_branch VARCHAR(256);

-- 回填：按漏洞所属扫描任务（经 scan_finding 最新一条）补齐来源仓库/分支
UPDATE vulnerability v
SET source_repo_url = t.repo_url,
    source_repo_branch = t.repo_branch
FROM scan_task t
WHERE t.id = (
      SELECT sf.scan_task_id
      FROM scan_finding sf
      WHERE sf.vulnerability_id = v.id
      ORDER BY sf.id DESC
      LIMIT 1
  )
  AND (v.source_repo_url IS NULL OR v.source_repo_url = '');

CREATE INDEX IF NOT EXISTS idx_vuln_repo_branch
    ON vulnerability(app_subsystem_id, source_repo_url, source_repo_branch)
    WHERE source_repo_url IS NOT NULL;
