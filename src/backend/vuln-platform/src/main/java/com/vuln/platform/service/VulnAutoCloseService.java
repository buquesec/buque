package com.vuln.platform.service;

import com.vuln.platform.domain.ScanFinding;
import com.vuln.platform.domain.ScanTask;
import com.vuln.platform.domain.VulnAutoCloseRule;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.ScanFindingRepository;
import com.vuln.platform.repository.ScanTaskRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import com.vuln.platform.util.VulnSourceIdentity;
import com.vuln.platform.web.dto.NormalizedFindingDto;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Slf4j
@Service
@RequiredArgsConstructor
public class VulnAutoCloseService {

    private final VulnAutoCloseRuleService vulnAutoCloseRuleService;
    private final ScanFindingRepository scanFindingRepository;
    private final ScanTaskRepository scanTaskRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final VulnManagementService vulnManagementService;

    /**
     * 对本扫描任务历史上关联过、且本次入库未再出现的未关闭漏洞执行自动关闭。
     * 匹配字段按配置：勾选「代码分支」后，只关闭当前仓库+分支上未再出现的漏洞；未勾选则不按仓库/分支限制。
     *
     * @return 关闭条数
     */
    @Transactional
    public int closeAbsent(Long scanTaskId, List<NormalizedFindingDto> currentFindings) {
        VulnAutoCloseRule rule = vulnAutoCloseRuleService.requireEnabledOrNull();
        if (rule == null || scanTaskId == null) {
            return 0;
        }
        ScanTask task = scanTaskRepository.findById(scanTaskId).orElse(null);
        if (task == null) {
            return 0;
        }
        List<String> matchFields = VulnAutoCloseRuleService.normalizeFields(rule.getMatchFields());
        if (matchFields.isEmpty()) {
            matchFields = List.of("external_id");
        }

        Set<String> presentKeys = new LinkedHashSet<>();
        if (currentFindings != null) {
            for (NormalizedFindingDto f : currentFindings) {
                String key = buildKeyFromFinding(matchFields, f);
                if (key != null) {
                    presentKeys.add(key);
                }
            }
        }

        Set<Long> histVulnIds = new LinkedHashSet<>();
        for (ScanFinding sf : scanFindingRepository.findByScanTaskId(scanTaskId)) {
            if (sf.getVulnerabilityId() != null) {
                histVulnIds.add(sf.getVulnerabilityId());
            }
        }
        if (histVulnIds.isEmpty()) {
            return 0;
        }

        boolean matchRepoBranch = matchFields.contains("repo_branch");
        String scanRepo = matchRepoBranch ? resolveScanRepo(task, currentFindings) : null;
        String scanBranch = matchRepoBranch ? resolveScanBranch(task, currentFindings) : null;

        int closed = 0;
        for (Vulnerability vuln : vulnerabilityRepository.findAllById(histVulnIds)) {
            if (VulnDuplicateGuard.isClosedLike(vuln)) {
                continue;
            }
            if (!sameTaskScope(task, vuln)) {
                continue;
            }
            if (matchRepoBranch && !sameRepoBranch(vuln, scanRepo, scanBranch)) {
                continue;
            }
            String key = buildKeyFromVuln(matchFields, vuln);
            if (key == null) {
                continue; // 任一字段为空则跳过，避免误关
            }
            if (presentKeys.contains(key)) {
                continue;
            }
            vulnManagementService.autoCloseOnAbsent(vuln, scanTaskId, matchFields);
            closed++;
        }
        if (closed > 0) {
            log.info("scanTask {} auto-closed {} vulns (fields={})", scanTaskId, closed, matchFields);
        }
        return closed;
    }

    static boolean sameTaskScope(ScanTask task, Vulnerability vuln) {
        if (vuln == null) {
            return false;
        }
        if (task != null && task.getAppSubsystemId() != null
                && !task.getAppSubsystemId().equals(vuln.getAppSubsystemId())) {
            return false;
        }
        if (task != null) {
            String taskVer = VulnSourceIdentity.blankToNull(task.getAppSubsystemVersion());
            String vulnVer = VulnSourceIdentity.blankToNull(vuln.getAppSubsystemVersion());
            if (taskVer != null && vulnVer != null
                    && !VulnSourceIdentity.normalizeVersion(taskVer)
                    .equals(VulnSourceIdentity.normalizeVersion(vulnVer))) {
                return false;
            }
        }
        return true;
    }

    /** 勾选「代码分支」后：漏洞必须与本次扫描仓库、分支一致，否则视为不在本次范围内，不关闭。 */
    static boolean sameRepoBranch(Vulnerability vuln, String scanRepo, String scanBranch) {
        if (vuln == null) {
            return false;
        }
        if (scanBranch != null
                && !VulnSourceIdentity.normalizeBranch(scanBranch)
                .equals(VulnSourceIdentity.normalizeBranch(vuln.getSourceRepoBranch()))) {
            return false;
        }
        if (scanRepo != null) {
            String sr = VulnSourceIdentity.normalizeRepoUrl(scanRepo);
            String vr = VulnSourceIdentity.normalizeRepoUrl(vuln.getSourceRepoUrl());
            if (!sr.isEmpty() && !vr.isEmpty() && !sr.equals(vr)) {
                return false;
            }
        }
        return true;
    }

    private static String resolveScanRepo(ScanTask task, List<NormalizedFindingDto> findings) {
        String fromTask = task == null ? null : VulnSourceIdentity.blankToNull(task.getRepoUrl());
        if (fromTask != null) {
            return fromTask;
        }
        if (findings == null) {
            return null;
        }
        for (NormalizedFindingDto f : findings) {
            if (f == null) {
                continue;
            }
            String url = VulnSourceIdentity.blankToNull(f.getSourceRepoUrl());
            if (url != null) {
                return url;
            }
        }
        return null;
    }

    private static String resolveScanBranch(ScanTask task, List<NormalizedFindingDto> findings) {
        String fromTask = task == null ? null : VulnSourceIdentity.blankToNull(task.getRepoBranch());
        if (fromTask != null) {
            return fromTask;
        }
        if (findings == null) {
            return null;
        }
        for (NormalizedFindingDto f : findings) {
            if (f == null) {
                continue;
            }
            String branch = VulnSourceIdentity.blankToNull(f.getSourceRepoBranch());
            if (branch != null) {
                return branch;
            }
        }
        return null;
    }

    static String buildKeyFromFinding(List<String> matchFields, NormalizedFindingDto f) {
        if (f == null) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        for (String field : matchFields) {
            String val = switch (field) {
                case "external_id" -> blankToNull(f.getExternalId());
                case "vendor_vuln_id" -> blankToNull(f.getVendorVulnId());
                case "cve_id" -> blankToNull(f.getCveId());
                case "title" -> blankToNull(f.getTitle());
                case "fingerprint" -> blankToNull(f.getFingerprint());
                case "repo_branch" -> repoBranchKey(f.getSourceRepoUrl(), f.getSourceRepoBranch());
                case "tool_instance_id" -> blankToNull(f.getToolInstanceId());
                default -> null;
            };
            if (val == null) {
                return null;
            }
            parts.add(field + "=" + normalizeValue(val));
        }
        return String.join("|", parts);
    }

    static String buildKeyFromVuln(List<String> matchFields, Vulnerability v) {
        if (v == null) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        for (String field : matchFields) {
            String val = switch (field) {
                case "external_id" -> blankToNull(v.getExternalId());
                case "vendor_vuln_id" -> blankToNull(v.getVendorVulnId());
                case "cve_id" -> blankToNull(v.getCveId());
                case "title" -> blankToNull(v.getTitle());
                case "fingerprint" -> blankToNull(v.getFingerprint());
                case "repo_branch" -> repoBranchKey(v.getSourceRepoUrl(), v.getSourceRepoBranch());
                case "tool_instance_id" -> blankToNull(v.getToolInstanceId());
                default -> null;
            };
            if (val == null) {
                return null;
            }
            parts.add(field + "=" + normalizeValue(val));
        }
        return String.join("|", parts);
    }

    private static String repoBranchKey(String repoUrl, String branch) {
        String b = blankToNull(branch);
        if (b == null) {
            return null;
        }
        String url = blankToNull(repoUrl);
        return (url == null ? "" : normalizeValue(url)) + "@" + normalizeValue(b);
    }

    private static String blankToNull(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    private static String normalizeValue(String v) {
        return v.trim().toLowerCase(Locale.ROOT);
    }
}
