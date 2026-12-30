-- Department dimension for data scope: tag vulnerabilities with owning org unit
ALTER TABLE vulnerability
    ADD COLUMN org_unit_id BIGINT REFERENCES org_unit(id);

CREATE INDEX idx_vuln_org_unit ON vulnerability(org_unit_id);

COMMENT ON COLUMN vulnerability.org_unit_id IS 'Owning department for ORG_UNIT data scope filtering';
