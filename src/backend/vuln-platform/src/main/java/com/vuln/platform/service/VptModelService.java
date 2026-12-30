package com.vuln.platform.service;

import com.vuln.platform.domain.VptModel;
import com.vuln.platform.repository.VptModelRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class VptModelService {

    private static final short ROW_ID = 1;

    private final VptModelRepository vptModelRepository;

    @Transactional(readOnly = true)
    public VptModel current() {
        return vptModelRepository.findById(ROW_ID)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "处置优先级配置缺失"));
    }

    @Transactional(readOnly = true)
    public OffsetDateTime whitelistSoonUntil() {
        int days = Math.max(0, current().getWhitelistSoonDays());
        return OffsetDateTime.now(java.time.ZoneId.of("Asia/Shanghai")).plusDays(days);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> view() {
        return toView(current());
    }

    @Transactional
    public Map<String, Object> update(Map<String, Object> body) {
        VptModel model = current();
        model.setCvssMultiplier(read(body, "cvssMultiplier", 0, 100));
        model.setCvssCap(read(body, "cvssCap", 0, 100));
        model.setSeverityCritical(read(body, "severityCritical", 0, 100));
        model.setSeverityHigh(read(body, "severityHigh", 0, 100));
        model.setSeverityMedium(read(body, "severityMedium", 0, 100));
        model.setSeverityLow(read(body, "severityLow", 0, 100));
        model.setExposurePublic(read(body, "exposurePublic", 0, 100));
        model.setExposureInternal(read(body, "exposureInternal", 0, 100));
        model.setCertLevel4(read(body, "certLevel4", 0, 100));
        model.setCertLevel3(read(body, "certLevel3", 0, 100));
        model.setCertLevel2(read(body, "certLevel2", 0, 100));
        model.setCertLevel1(read(body, "certLevel1", 0, 100));
        model.setCertOther(read(body, "certOther", 0, 100));
        model.setRegulatoryHit(read(body, "regulatoryHit", 0, 100));
        model.setEpssMultiplier(read(body, "epssMultiplier", 0, 100));
        model.setEpssCap(read(body, "epssCap", 0, 100));
        model.setScoreCap(read(body, "scoreCap", 1, 100));
        model.setLevelP0(read(body, "levelP0", 1, 100));
        model.setLevelP1(read(body, "levelP1", 1, 100));
        model.setLevelP2(read(body, "levelP2", 1, 100));
        model.setKevFloorScore(read(body, "kevFloorScore", 0, model.getScoreCap()));
        model.setKevExposedFloorScore(read(body, "kevExposedFloorScore", 0, model.getScoreCap()));
        model.setScheduleEnabled(bool(body.get("scheduleEnabled")));
        model.setScheduleCycle(cycle(body.get("scheduleCycle")));
        model.setScheduleHour(read(body, "scheduleHour", 0, 23));
        model.setScheduleMinute(read(body, "scheduleMinute", 0, 59));
        model.setScheduleWeekday(read(body, "scheduleWeekday", 1, 7));
        model.setWhitelistSoonDays(read(body, "whitelistSoonDays", 0, 90));
        model.setWhitelistSoonPoints(read(body, "whitelistSoonPoints", 0, 100));
        model.setSlaPushEnabled(bool(body.get("slaPushEnabled")));
        model.setSlaP0Days(read(body, "slaP0Days", 1, 365));
        model.setSlaP1Days(read(body, "slaP1Days", 1, 365));
        model.setSlaP2Days(read(body, "slaP2Days", 1, 365));
        model.setSlaP3Days(read(body, "slaP3Days", 1, 365));
        model.setEpssUrl(optionalUrl(body.get("epssUrl"), "EPSS 网址"));
        model.setKevUrl(optionalUrl(body.get("kevUrl"), "在野利用网址"));
        if (!(model.getLevelP0() > model.getLevelP1() && model.getLevelP1() > model.getLevelP2())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "等级分数线须满足 P0 高于 P1，P1 高于 P2");
        }
        model.setUpdatedAt(OffsetDateTime.now());
        return toView(vptModelRepository.save(model));
    }

    @Transactional
    public void noteEpss(String filename, int updated) {
        VptModel model = current();
        model.setEpssFileName(filename);
        model.setEpssImportedAt(OffsetDateTime.now());
        model.setEpssUpdatedCount(updated);
        model.setUpdatedAt(OffsetDateTime.now());
        vptModelRepository.save(model);
    }

    @Transactional
    public void noteKev(String filename, int count) {
        VptModel model = current();
        model.setKevFileName(filename);
        model.setKevImportedAt(OffsetDateTime.now());
        model.setKevCount(count);
        model.setUpdatedAt(OffsetDateTime.now());
        vptModelRepository.save(model);
    }

    @Transactional
    public void noteFeedUrl(String kind, String url) {
        VptModel model = current();
        if ("epss".equals(kind)) {
            model.setEpssUrl(url);
        } else {
            model.setKevUrl(url);
        }
        model.setUpdatedAt(OffsetDateTime.now());
        vptModelRepository.save(model);
    }

    private static String optionalUrl(Object raw, String label) {
        if (raw == null || String.valueOf(raw).isBlank()) {
            return null;
        }
        String url = String.valueOf(raw).trim();
        if (url.length() > 512 || !(url.startsWith("http://") || url.startsWith("https://"))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label + " 须是 http 或 https 地址");
        }
        return url;
    }

    private static boolean bool(Object raw) {
        if (raw instanceof Boolean value) {
            return value;
        }
        return raw != null && Boolean.parseBoolean(String.valueOf(raw));
    }

    private static String cycle(Object raw) {
        String value = raw == null ? "" : String.valueOf(raw).trim().toUpperCase();
        if (!"DAILY".equals(value) && !"WEEKLY".equals(value)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "周期只能选每天或每周");
        }
        return value;
    }

    private static int read(Map<String, Object> body, String key, int min, int max) {
        Object raw = body.get(key);
        if (raw == null || String.valueOf(raw).isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写" + label(key));
        }
        int value;
        try {
            value = raw instanceof Number number ? number.intValue() : Integer.parseInt(String.valueOf(raw).trim());
        } catch (NumberFormatException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label(key) + " 不是整数");
        }
        if (value < min || value > max) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, label(key) + " 须在 " + min + " 到 " + max + " 之间");
        }
        return value;
    }

    private static String label(String key) {
        return switch (key) {
            case "cvssMultiplier" -> "CVSS 倍数";
            case "cvssCap" -> "CVSS 上限";
            case "severityCritical" -> "严重分值";
            case "severityHigh" -> "高危分值";
            case "severityMedium" -> "中危分值";
            case "severityLow" -> "低危分值";
            case "exposurePublic" -> "外网分值";
            case "exposureInternal" -> "内网分值";
            case "certLevel4" -> "等保四级分值";
            case "certLevel3" -> "等保三级分值";
            case "certLevel2" -> "等保二级分值";
            case "certLevel1" -> "等保一级分值";
            case "certOther" -> "未定级分值";
            case "regulatoryHit" -> "监管命中分值";
            case "epssMultiplier" -> "EPSS 倍数";
            case "epssCap" -> "EPSS 上限";
            case "scoreCap" -> "总分上限";
            case "levelP0" -> "P0 分数线";
            case "levelP1" -> "P1 分数线";
            case "levelP2" -> "P2 分数线";
            case "kevFloorScore" -> "在野利用最低分";
            case "kevExposedFloorScore" -> "在野利用且外网最低分";
            case "scheduleHour" -> "更新小时";
            case "scheduleMinute" -> "更新分钟";
            case "scheduleWeekday" -> "星期";
            case "whitelistSoonDays" -> "白名单临期天数";
            case "whitelistSoonPoints" -> "白名单临期加分";
            case "slaP0Days" -> "P0 关闭天数";
            case "slaP1Days" -> "P1 关闭天数";
            case "slaP2Days" -> "P2 关闭天数";
            case "slaP3Days" -> "P3 关闭天数";
            default -> key;
        };
    }

    private static Map<String, Object> toView(VptModel model) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("cvssMultiplier", model.getCvssMultiplier());
        view.put("cvssCap", model.getCvssCap());
        view.put("severityCritical", model.getSeverityCritical());
        view.put("severityHigh", model.getSeverityHigh());
        view.put("severityMedium", model.getSeverityMedium());
        view.put("severityLow", model.getSeverityLow());
        view.put("exposurePublic", model.getExposurePublic());
        view.put("exposureInternal", model.getExposureInternal());
        view.put("certLevel4", model.getCertLevel4());
        view.put("certLevel3", model.getCertLevel3());
        view.put("certLevel2", model.getCertLevel2());
        view.put("certLevel1", model.getCertLevel1());
        view.put("certOther", model.getCertOther());
        view.put("regulatoryHit", model.getRegulatoryHit());
        view.put("epssMultiplier", model.getEpssMultiplier());
        view.put("epssCap", model.getEpssCap());
        view.put("scoreCap", model.getScoreCap());
        view.put("levelP0", model.getLevelP0());
        view.put("levelP1", model.getLevelP1());
        view.put("levelP2", model.getLevelP2());
        view.put("kevFloorScore", model.getKevFloorScore());
        view.put("kevExposedFloorScore", model.getKevExposedFloorScore());
        view.put("scheduleEnabled", model.isScheduleEnabled());
        view.put("scheduleCycle", model.getScheduleCycle());
        view.put("scheduleHour", model.getScheduleHour());
        view.put("scheduleMinute", model.getScheduleMinute());
        view.put("scheduleWeekday", model.getScheduleWeekday());
        view.put("whitelistSoonDays", model.getWhitelistSoonDays());
        view.put("whitelistSoonPoints", model.getWhitelistSoonPoints());
        view.put("slaPushEnabled", model.isSlaPushEnabled());
        view.put("slaP0Days", model.getSlaP0Days());
        view.put("slaP1Days", model.getSlaP1Days());
        view.put("slaP2Days", model.getSlaP2Days());
        view.put("slaP3Days", model.getSlaP3Days());
        view.put("epssUrl", model.getEpssUrl());
        view.put("kevUrl", model.getKevUrl());
        view.put("epssFileName", model.getEpssFileName());
        view.put("epssImportedAt", model.getEpssImportedAt());
        view.put("epssUpdatedCount", model.getEpssUpdatedCount());
        view.put("kevFileName", model.getKevFileName());
        view.put("kevImportedAt", model.getKevImportedAt());
        view.put("kevCount", model.getKevCount());
        view.put("updatedAt", model.getUpdatedAt());
        return view;
    }
}
