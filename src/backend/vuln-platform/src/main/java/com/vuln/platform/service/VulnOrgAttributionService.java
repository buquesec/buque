package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.OrgUnitRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Resolve owning department from asset hierarchy and write a snapshot onto the vulnerability.
 * Does not keep a live FK join to org_unit for display or org-tree edits.
 */
@Service
@RequiredArgsConstructor
public class VulnOrgAttributionService {

    private final AppSystemRepository appSystemRepository;
    private final ProjectAssetRepository projectAssetRepository;
    private final OrgUnitRepository orgUnitRepository;

    /**
     * Priority: app_system.biz_dept (else dept_id) → project.owner_dept → fallbackOrgUnitId (e.g. creator dept).
     */
    public void applyOrgSnapshot(Vulnerability vuln, Long fallbackOrgUnitId) {
        if (vuln == null) {
            return;
        }
        Long orgId = null;
        if (vuln.getAppSystemId() != null) {
            orgId = appSystemRepository.findById(vuln.getAppSystemId())
                    .map(s -> s.getBizDeptId() != null ? s.getBizDeptId() : s.getDeptId())
                    .orElse(null);
        }
        if (orgId == null && vuln.getProjectAssetId() != null) {
            orgId = projectAssetRepository.findById(vuln.getProjectAssetId())
                    .map(ProjectAsset::getOwnerDeptId)
                    .orElse(null);
        }
        if (orgId == null) {
            orgId = fallbackOrgUnitId;
        }
        writeSnapshot(vuln, orgId);
    }

    public void writeSnapshot(Vulnerability vuln, Long orgUnitId) {
        if (orgUnitId == null) {
            vuln.setOrgUnitId(null);
            vuln.setOrgUnitCode(null);
            vuln.setOrgUnitName(null);
            return;
        }
        vuln.setOrgUnitId(orgUnitId);
        orgUnitRepository.findById(orgUnitId).ifPresentOrElse(ou -> {
            vuln.setOrgUnitCode(ou.getCode());
            vuln.setOrgUnitName(ou.getName());
        }, () -> {
            // orphan id: keep id, clear labels
            vuln.setOrgUnitCode(null);
            vuln.setOrgUnitName(null);
        });
    }
}
