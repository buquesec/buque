-- 插数中断也要执行：打开编号触发器，按原定义建回二级索引。
\set ON_ERROR_STOP on
\timing on
SET maintenance_work_mem = '512MB';
SET statement_timeout = 0;

ALTER TABLE vulnerability ENABLE TRIGGER trg_vulnerability_vuln_no;

CREATE INDEX IF NOT EXISTS idx_vuln_app_system ON public.vulnerability USING btree (app_system_id);
CREATE INDEX IF NOT EXISTS idx_vuln_component_name ON public.vulnerability USING btree (component_name) WHERE ((component_name IS NOT NULL) AND ((component_name)::text <> ''::text));
CREATE INDEX IF NOT EXISTS idx_vuln_created_at ON public.vulnerability USING btree (created_at);
CREATE INDEX IF NOT EXISTS idx_vuln_deleted_at ON public.vulnerability USING btree (deleted_at) WHERE (deleted_at IS NULL);
CREATE INDEX IF NOT EXISTS idx_vuln_open_updated ON public.vulnerability USING btree (updated_at DESC, id DESC) WHERE (deleted_at IS NULL);
CREATE INDEX IF NOT EXISTS idx_vuln_disp_sev_updated ON public.vulnerability USING btree (disposition_status, severity_level, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_org_unit ON public.vulnerability USING btree (org_unit_id);
CREATE INDEX IF NOT EXISTS idx_vuln_pending_track ON public.vulnerability USING btree (disposition_status, in_baseline, is_whitelisted) WHERE (deleted_at IS NULL);
CREATE INDEX IF NOT EXISTS idx_vuln_proj_disp ON public.vulnerability USING btree (project_asset_id, disposition_status);
CREATE INDEX IF NOT EXISTS idx_vuln_proj_sev ON public.vulnerability USING btree (project_asset_id, severity_level);
CREATE INDEX IF NOT EXISTS idx_vuln_project ON public.vulnerability USING btree (project_asset_id);
CREATE INDEX IF NOT EXISTS idx_vuln_regulatory ON public.vulnerability USING btree (is_regulatory, regulatory_source) WHERE (deleted_at IS NULL);
CREATE INDEX IF NOT EXISTS idx_vuln_repo_branch ON public.vulnerability USING btree (app_subsystem_id, source_repo_url, source_repo_branch) WHERE (source_repo_url IS NOT NULL);
CREATE INDEX IF NOT EXISTS idx_vuln_scope_version ON public.vulnerability USING btree (app_subsystem_id, app_subsystem_version) WHERE (deleted_at IS NULL);
CREATE INDEX IF NOT EXISTS idx_vuln_sla_due ON public.vulnerability USING btree (sla_due_at) WHERE ((deleted_at IS NULL) AND (sla_todo_pushed = false) AND (sla_due_at IS NOT NULL));
CREATE INDEX IF NOT EXISTS idx_vuln_sub_disp ON public.vulnerability USING btree (app_subsystem_id, disposition_status);
CREATE INDEX IF NOT EXISTS idx_vuln_sub_sev ON public.vulnerability USING btree (app_subsystem_id, severity_level);
CREATE INDEX IF NOT EXISTS idx_vuln_subsys_vendor ON public.vulnerability USING btree (app_subsystem_id, vendor_vuln_id) WHERE ((vendor_vuln_id IS NOT NULL) AND ((vendor_vuln_id)::text <> ''::text));
CREATE INDEX IF NOT EXISTS idx_vuln_subsystem ON public.vulnerability USING btree (app_subsystem_id);
CREATE INDEX IF NOT EXISTS idx_vuln_sys_disp ON public.vulnerability USING btree (app_system_id, disposition_status);
CREATE INDEX IF NOT EXISTS idx_vuln_sys_sev ON public.vulnerability USING btree (app_system_id, severity_level);
CREATE INDEX IF NOT EXISTS idx_vuln_sys_vendor ON public.vulnerability USING btree (app_system_id, vendor_vuln_id) WHERE ((vendor_vuln_id IS NOT NULL) AND ((vendor_vuln_id)::text <> ''::text));
CREATE INDEX IF NOT EXISTS idx_vulnerability_source_type ON public.vulnerability USING btree (source_type_id);

ANALYZE vulnerability;
ANALYZE project_asset;
ANALYZE app_system;
ANALYZE app_subsystem;
ANALYZE project_app_system;

DROP PROCEDURE IF EXISTS loadtest_fill();
DROP TABLE IF EXISTS loadtest_slot;

SELECT 'LOADTEST_DONE' AS step,
       (SELECT count(*) FROM project_asset WHERE code LIKE 'LOAD-P-%') AS projects,
       (SELECT count(*) FROM app_system WHERE code LIKE 'LOAD-S-%') AS systems,
       (SELECT count(*) FROM app_subsystem WHERE code LIKE 'LOAD-M-%') AS modules,
       (SELECT count(*) FROM vulnerability WHERE tool_instance_id = 'LOADTEST') AS load_vulns,
       (SELECT count(*) FROM vulnerability WHERE tool_instance_id IS DISTINCT FROM 'LOADTEST') AS other_vulns;
