package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.VulnCampaignItemRepository;
import com.vuln.platform.repository.VulnerabilityRepository;
import com.vuln.platform.repository.WorkOrderRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Slf4j
@Service
@RequiredArgsConstructor
public class SlaTodoService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private final VptModelService vptModelService;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final VulnCampaignItemRepository campaignItemRepository;
    private final WorkOrderRepository workOrderRepository;
    private final WorkOrderService workOrderService;
    private final WorkflowService workflowService;
    private final AppSubsystemRepository appSubsystemRepository;

    @Scheduled(cron = "0 5 * * * *", zone = "Asia/Shanghai")
    public void tick() {
        try {
            int created = pushDue();
            if (created > 0) {
                log.info("SLA todo push created {} work orders", created);
            }
        } catch (Exception e) {
            log.error("SLA todo push failed", e);
        }
    }

    @Transactional
    public int pushDue() {
        VptModel model = vptModelService.current();
        if (model == null || !model.isSlaPushEnabled()) {
            return 0;
        }
        List<Vulnerability> candidates = vulnerabilityRepository.findSlaPushCandidates();
        if (candidates.isEmpty()) {
            return 0;
        }
        LocalDate today = LocalDate.now(ZONE);
        Map<Long, LocalDate> campaignDue = campaignDeadlines(candidates);
        List<Vulnerability> due = new ArrayList<>();
        for (Vulnerability vuln : candidates) {
            LocalDate effective = vuln.getSlaDueAt();
            LocalDate campaign = campaignDue.get(vuln.getId());
            if (campaign != null && campaign.isBefore(effective)) {
                effective = campaign;
            }
            if (!effective.isAfter(today)) {
                due.add(vuln);
            }
        }
        if (due.isEmpty()) {
            return 0;
        }
        Map<Long, List<Vulnerability>> byModule = new LinkedHashMap<>();
        List<Vulnerability> solo = new ArrayList<>();
        int created = 0;
        for (Vulnerability vuln : due) {
            if (workOrderRepository.findActiveByItemVulnerabilityId(vuln.getId())
                    .filter(wo -> wo.isSuspended())
                    .isPresent()) {
                continue;
            }
            if (workOrderRepository.findActiveByItemVulnerabilityId(vuln.getId()).isPresent()) {
                markPushed(vuln);
                continue;
            }
            if (vuln.getAppSubsystemId() == null) {
                solo.add(vuln);
            } else {
                byModule.computeIfAbsent(vuln.getAppSubsystemId(), key -> new ArrayList<>()).add(vuln);
            }
        }
        for (Map.Entry<Long, List<Vulnerability>> entry : byModule.entrySet()) {
            openAndMark(entry.getValue(), moduleTitle(entry.getKey(), entry.getValue().size()));
            created++;
        }
        for (Vulnerability vuln : solo) {
            openAndMark(List.of(vuln), "时限催办 · " + (vuln.getTitle() == null ? "漏洞" : vuln.getTitle()));
            created++;
        }
        return created;
    }

    private void openAndMark(List<Vulnerability> vulns, String title) {
        Vulnerability first = vulns.get(0);
        WorkflowService.MatchedWorkflow matched = null;
        try {
            matched = workflowLookup(first);
        } catch (RuntimeException ignored) {
            matched = null;
        }
        Long workflowId = matched == null || matched.workflow() == null ? null : matched.workflow().getId();
        Long versionId = matched == null || matched.published() == null ? null : matched.published().getId();
        workOrderService.createBatch(vulns, title, workflowId, versionId, null, null);
        for (Vulnerability vuln : vulns) {
            markPushed(vuln);
        }
    }

    private void markPushed(Vulnerability vuln) {
        vuln.setSlaTodoPushed(true);
        vulnerabilityRepository.save(vuln);
    }

    private WorkflowService.MatchedWorkflow workflowLookup(Vulnerability vuln) {
        return workflowService.resolveForVulnerability(vuln);
    }

    private Map<Long, LocalDate> campaignDeadlines(List<Vulnerability> vulns) {
        List<Long> ids = vulns.stream().map(Vulnerability::getId).toList();
        Map<Long, LocalDate> out = new HashMap<>();
        if (ids.isEmpty()) {
            return out;
        }
        for (Object[] row : campaignItemRepository.findOpenCampaignDeadlines(ids)) {
            Long vulnId = (Long) row[0];
            LocalDate deadline;
            if (row[1] instanceof LocalDate date) {
                deadline = date;
            } else if (row[1] instanceof java.sql.Date sqlDate) {
                deadline = sqlDate.toLocalDate();
            } else {
                continue;
            }
            LocalDate current = out.get(vulnId);
            if (current == null || deadline.isBefore(current)) {
                out.put(vulnId, deadline);
            }
        }
        return out;
    }

    private String moduleTitle(Long subsystemId, int count) {
        String module = appSubsystemRepository.findById(subsystemId).map(AppSubsystem::getName).orElse("模块");
        return "时限催办 · " + module + " · " + count + " 条";
    }
}
