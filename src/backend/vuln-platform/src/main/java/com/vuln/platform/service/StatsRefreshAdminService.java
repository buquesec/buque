package com.vuln.platform.service;

import com.vuln.platform.domain.StatsRefreshState;
import com.vuln.platform.domain.SystemConfig;
import com.vuln.platform.repository.StatsRefreshStateRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class StatsRefreshAdminService {

    private static final DateTimeFormatter AT_FMT = DateTimeFormatter.ofPattern("MM-dd HH:mm");

    private final SystemConfigService systemConfigService;
    private final StatsRefreshStateRepository stateRepository;
    private final StatsRefreshScheduler scheduler;

    @Transactional(readOnly = true)
    public Map<String, Object> view() {
        SystemConfig cfg = systemConfigService.require();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("postureCron", cfg.getPostureSnapshotCron());
        body.put("listCountCron", cfg.getVulnListCountCron());
        body.put("posture", stateView(StatsRefreshState.POSTURE));
        body.put("listCount", stateView(StatsRefreshState.LIST_COUNT));
        return body;
    }

    @Transactional
    public Map<String, Object> save(String postureCron, String listCountCron) {
        String posture = StatsCron.check(postureCron, "态势整包");
        String list = StatsCron.check(listCountCron, "列表全库条数");
        SystemConfig cfg = systemConfigService.require();
        String oldPosture = cfg.getPostureSnapshotCron();
        String oldList = cfg.getVulnListCountCron();
        cfg.setPostureSnapshotCron(posture);
        cfg.setVulnListCountCron(list);
        systemConfigService.save(cfg);
        scheduler.reschedulePosture(posture);
        scheduler.rescheduleList(list);
        Map<String, Object> body = view();
        body.put("postureChanged", !posture.equals(oldPosture));
        body.put("listChanged", !list.equals(oldList));
        body.put("oldPosture", oldPosture);
        body.put("oldList", oldList);
        return body;
    }

    private Map<String, Object> stateView(String planCode) {
        Map<String, Object> m = new LinkedHashMap<>();
        StatsRefreshState state = stateRepository.findById(planCode).orElse(null);
        if (state == null) {
            m.put("lastSuccessAt", "");
            m.put("lastSuccessCron", "");
            m.put("lastError", "");
            return m;
        }
        m.put("lastSuccessAt", state.getLastSuccessAt() == null
                ? ""
                : state.getLastSuccessAt().atZoneSameInstant(StatsCron.ZONE).format(AT_FMT));
        m.put("lastSuccessCron", state.getLastSuccessCron() == null ? "" : state.getLastSuccessCron());
        String error = state.getLastError() == null ? "" : state.getLastError();
        m.put("lastError", StatsPageError.forPage(error));
        return m;
    }
}
