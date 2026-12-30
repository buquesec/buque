package com.vuln.platform.service;

import com.vuln.platform.domain.AppSubsystem;
import com.vuln.platform.domain.AppSystem;
import com.vuln.platform.domain.ProjectAppSystem;
import com.vuln.platform.domain.ProjectAsset;
import com.vuln.platform.domain.ScanFinding;
import com.vuln.platform.domain.ScanTask;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.ScanFindingRepository;
import com.vuln.platform.repository.ScanTaskRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * 漏洞列表展示用的名称和扫描仓库。不改库存字段，只填返回对象上的临时属性。
 * 扫描地址、分支优先用漏洞入库时的快照；快照为空时，取最近一次关联扫描任务上的仓库。
 * 所属项目优先用漏洞上的项目；没有时，用应用系统挂接的项目。
 */
@Service
@RequiredArgsConstructor
public class VulnListLabelService {

    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final ProjectAppSystemRepository projectAppSystemRepository;
    private final ScanFindingRepository scanFindingRepository;
    private final ScanTaskRepository scanTaskRepository;
    private final VulnTagService vulnTagService;

    public void attach(List<Vulnerability> rows) {
        if (rows == null || rows.isEmpty()) {
            return;
        }
        Set<Long> subIds = new LinkedHashSet<>();
        Set<Long> sysIds = new LinkedHashSet<>();
        Set<Long> projectIds = new LinkedHashSet<>();
        for (Vulnerability v : rows) {
            if (v.getAppSubsystemId() != null) {
                subIds.add(v.getAppSubsystemId());
            }
            if (v.getAppSystemId() != null) {
                sysIds.add(v.getAppSystemId());
            }
            if (v.getProjectAssetId() != null) {
                projectIds.add(v.getProjectAssetId());
            }
        }
        Map<Long, AppSubsystem> subs = byId(appSubsystemRepository.findAllById(subIds), AppSubsystem::getId);
        for (AppSubsystem sub : subs.values()) {
            if (sub.getAppSystemId() != null) {
                sysIds.add(sub.getAppSystemId());
            }
        }
        Map<Long, AppSystem> systems = byId(appSystemRepository.findAllById(sysIds), AppSystem::getId);
        Map<Long, List<Long>> projectsBySystem = new HashMap<>();
        if (!sysIds.isEmpty()) {
            for (ProjectAppSystem link : projectAppSystemRepository.findByAppSystemIdIn(sysIds)) {
                if (link.getProjectId() == null || link.getAppSystemId() == null) {
                    continue;
                }
                projectsBySystem.computeIfAbsent(link.getAppSystemId(), k -> new ArrayList<>()).add(link.getProjectId());
                projectIds.add(link.getProjectId());
            }
        }
        Map<Long, ScanTask> taskByVuln = latestTasks(rows);
        for (ScanTask task : taskByVuln.values()) {
            if (task.getProjectAssetId() != null) {
                projectIds.add(task.getProjectAssetId());
            }
        }
        Map<Long, String> projectNames = new HashMap<>();
        for (ProjectAsset project : projectAssetRepository.findAllById(projectIds)) {
            projectNames.put(project.getId(), blankToNull(project.getName()));
        }

        for (Vulnerability v : rows) {
            AppSubsystem sub = v.getAppSubsystemId() == null ? null : subs.get(v.getAppSubsystemId());
            Long sysId = v.getAppSystemId();
            if (sysId == null && sub != null) {
                sysId = sub.getAppSystemId();
            }
            AppSystem sys = sysId == null ? null : systems.get(sysId);
            v.setAppSystemName(sys == null ? null : blankToNull(sys.getName()));
            v.setAppSubsystemName(sub == null ? null : blankToNull(sub.getName()));

            if (v.getProjectAssetId() != null) {
                v.setProjectName(projectNames.get(v.getProjectAssetId()));
            } else if (sysId != null) {
                String joined = projectsBySystem.getOrDefault(sysId, List.of()).stream()
                        .map(projectNames::get)
                        .filter(name -> name != null && !name.isBlank())
                        .distinct()
                        .sorted()
                        .collect(Collectors.joining("、"));
                v.setProjectName(joined.isEmpty() ? null : joined);
            }
            ScanTask task = taskByVuln.get(v.getId());
            if (v.getProjectName() == null && task != null && task.getProjectAssetId() != null) {
                v.setProjectName(projectNames.get(task.getProjectAssetId()));
            }
            String repoUrl = blankToNull(v.getSourceRepoUrl());
            String repoBranch = blankToNull(v.getSourceRepoBranch());
            if (repoUrl == null && task != null) {
                repoUrl = blankToNull(task.getRepoUrl());
            }
            if (repoBranch == null && task != null) {
                repoBranch = blankToNull(task.getRepoBranch());
            }
            v.setScanRepoUrl(repoUrl);
            v.setScanRepoBranch(repoBranch);
        }
        vulnTagService.attach(rows);
    }

    private Map<Long, ScanTask> latestTasks(List<Vulnerability> rows) {
        List<Long> ids = rows.stream().map(Vulnerability::getId).filter(id -> id != null).toList();
        if (ids.isEmpty()) {
            return Map.of();
        }
        List<ScanFinding> findings = scanFindingRepository.findByVulnerabilityIdIn(ids);
        if (findings.isEmpty()) {
            return Map.of();
        }
        Map<Long, ScanFinding> latest = new HashMap<>();
        for (ScanFinding finding : findings) {
            if (finding.getVulnerabilityId() == null || finding.getScanTaskId() == null) {
                continue;
            }
            ScanFinding prev = latest.get(finding.getVulnerabilityId());
            if (prev == null || finding.getId() > prev.getId()) {
                latest.put(finding.getVulnerabilityId(), finding);
            }
        }
        Set<Long> taskIds = latest.values().stream().map(ScanFinding::getScanTaskId).collect(Collectors.toSet());
        Map<Long, ScanTask> tasks = byId(scanTaskRepository.findAllById(taskIds), ScanTask::getId);
        Map<Long, ScanTask> byVuln = new HashMap<>();
        for (Map.Entry<Long, ScanFinding> e : latest.entrySet()) {
            ScanTask task = tasks.get(e.getValue().getScanTaskId());
            if (task != null) {
                byVuln.put(e.getKey(), task);
            }
        }
        return byVuln;
    }

    private static <T> Map<Long, T> byId(Iterable<T> rows, Function<T, Long> id) {
        Map<Long, T> map = new HashMap<>();
        if (rows == null) {
            return map;
        }
        for (T row : rows) {
            Long key = id.apply(row);
            if (key != null) {
                map.put(key, row);
            }
        }
        return map;
    }

    private static String blankToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
