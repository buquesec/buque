package com.vuln.platform.service;

import com.vuln.platform.domain.CleansingProfile;
import com.vuln.platform.domain.MappingRule;
import com.vuln.platform.repository.CleansingProfileRepository;
import com.vuln.platform.repository.MappingRuleRepository;
import com.vuln.platform.repository.ToolInstanceRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class CleansingProfileService {

    private static final Set<String> CORE_TARGETS = VulnFieldDefService.CORE_TARGETS;

    private static final Set<String> TRANSFORMS = Set.of(
            "", "SEVERITY_UPPER", "TO_LONG", "TRIM", "VALUE_MAP", "ARRAY_MAP"
    );

    /** 未接入工具的内置清洗配置不出现在列表；库中保留以免旧实例外键失效。 */
    private static final Set<String> HIDDEN_BUILTIN_CODES = Set.of(
            "SARIF_DEFAULT", "FORTIFY_DEFAULT", "CHECKMARX_DEFAULT", "IAST_DEFAULT", "SCA_DEFAULT"
    );

    private static final String SONAR_DEFAULT_CODE = "SONAR_DEFAULT";

    private final CleansingProfileRepository cleansingProfileRepository;
    private final MappingRuleRepository mappingRuleRepository;
    private final ToolInstanceRepository toolInstanceRepository;
    private final VulnFieldDefService vulnFieldDefService;

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listViews() {
        return cleansingProfileRepository.findAll().stream()
                .filter(CleansingProfileService::isListed)
                .map(this::toView)
                .toList();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getView(Long id) {
        CleansingProfile p = require(id);
        Map<String, Object> m = toView(p);
        m.put("rules", listRuleViews(id));
        return m;
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listRuleViews(Long profileId) {
        require(profileId);
        return mappingRuleRepository.findByProfileIdOrderBySortOrderAsc(profileId).stream()
                .map(this::toRuleView)
                .toList();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> meta() {
        Map<String, Object> m = new LinkedHashMap<>();
        List<Map<String, Object>> targets = new ArrayList<>(VulnFieldDefService.coreFieldViews());
        for (var def : vulnFieldDefService.enabledDefs()) {
            String applies = def.getAppliesTo() == null || def.getAppliesTo().isEmpty()
                    ? "*"
                    : String.join(",", def.getAppliesTo());
            targets.add(field(def.getFieldKey(), def.getLabel(),
                    "扩展字段，写入 custom_fields." + def.getFieldKey() + "（适用：" + applies + "）",
                    "扩展"));
        }
        m.put("targetFields", targets);
        m.put("transforms", List.of(
                Map.of("code", "", "label", "无（原样拷贝）", "hint", "不做转换，直接写入目标字段"),
                Map.of("code", "TRIM", "label", "去空白", "hint", "去掉首尾空格"),
                Map.of("code", "SEVERITY_UPPER", "label", "严重级别转大写", "hint", "仅大小写转换，不做枚举对照"),
                Map.of("code", "TO_LONG", "label", "转长整型", "hint", "字符串数字转为 Long"),
                Map.of("code", "VALUE_MAP", "label", "枚举对照（单值）",
                        "hint", "源枚举值 → 平台枚举值，需配置对照表"),
                Map.of("code", "ARRAY_MAP", "label", "数组对照（逐元素）",
                        "hint", "源数组每个元素映射后得到平台数组，可配 elementPath")
        ));
        m.put("sourceHints", List.of(
                field("key", "工具原始 Key", "Sonar Issue/Hotspot key"),
                field("message", "问题描述", "Sonar message"),
                field("severity", "工具严重级别", "Sonar BLOCKER/CRITICAL/MAJOR…"),
                field("rule", "规则编码", "Sonar rule"),
                field("component", "组件/文件位置", "常含路径与行号"),
                field("type", "问题类型", "VULNERABILITY / BUG / CODE_SMELL / SECURITY_HOTSPOT"),
                field("sonarProjectKey", "Sonar 项目 Key", "归一化后的项目标识"),
                field("project", "Sonar project 字段", "原始 project"),
                field("tags", "标签数组", "字符串数组，可用 ARRAY_MAP"),
                field("tags[]", "标签数组展开", "与 tags 类似，显式数组语法"),
                field("impacts[].softwareQuality", "影响质量属性数组", "示例：嵌套数组路径 + ARRAY_MAP")
        ));
        m.put("transformConfigSchema", Map.of(
                "VALUE_MAP", Map.of(
                        "map", "对象：源枚举 → 平台枚举",
                        "default", "找不到对照时的默认平台枚举（可选）",
                        "caseInsensitive", "是否忽略大小写，默认 true"
                ),
                "ARRAY_MAP", Map.of(
                        "map", "对象：源元素枚举 → 平台枚举",
                        "elementPath", "元素为对象时，取其字段路径（如 softwareQuality）",
                        "default", "找不到对照时的默认值（可选）",
                        "keepUnmapped", "未匹配时是否保留原值，默认 true",
                        "caseInsensitive", "是否忽略大小写，默认 true"
                )
        ));
        return m;
    }

    private static Map<String, Object> field(String code, String label, String hint) {
        return field(code, label, hint, null);
    }

    private static Map<String, Object> field(String code, String label, String hint, String group) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("label", label);
        m.put("hint", hint);
        if (group != null) {
            m.put("group", group);
        }
        return m;
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body) {
        String code = str(body.get("code"));
        String name = str(body.get("name"));
        if (code == null || name == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "code/name required");
        }
        if (cleansingProfileRepository.findByCode(code).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "清洗配置编码已存在");
        }
        OffsetDateTime now = OffsetDateTime.now();
        CleansingProfile p = new CleansingProfile();
        p.setCode(code);
        p.setName(name);
        p.setDescription(str(body.get("description")));
        p.setCreatedAt(now);
        p.setUpdatedAt(now);
        p = cleansingProfileRepository.save(p);
        if (body.get("rules") instanceof List<?> rules) {
            replaceRules(p.getId(), rules);
        }
        return getView(p.getId());
    }

    @Transactional
    public Map<String, Object> update(Long id, Map<String, Object> body) {
        CleansingProfile p = require(id);
        if (body.containsKey("name") && str(body.get("name")) != null) {
            p.setName(str(body.get("name")));
        }
        if (body.containsKey("description")) {
            p.setDescription(str(body.get("description")));
        }
        p.setUpdatedAt(OffsetDateTime.now());
        cleansingProfileRepository.save(p);
        if (body.containsKey("rules") && body.get("rules") instanceof List<?> rules) {
            replaceRules(id, rules);
        }
        return getView(id);
    }

    @Transactional
    public void delete(Long id) {
        CleansingProfile p = require(id);
        if (SONAR_DEFAULT_CODE.equalsIgnoreCase(p.getCode())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "内置 Sonar 清洗配置不可删除");
        }
        boolean used = toolInstanceRepository.findAll().stream()
                .anyMatch(ti -> id.equals(ti.getCleansingProfileId()));
        if (used) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "仍有工具实例绑定该清洗配置，无法删除");
        }
        mappingRuleRepository.deleteByProfileId(id);
        cleansingProfileRepository.deleteById(id);
    }

    @Transactional
    public List<Map<String, Object>> replaceRules(Long profileId, List<?> rawRules) {
        require(profileId);
        mappingRuleRepository.deleteByProfileId(profileId);
        mappingRuleRepository.flush();
        List<MappingRule> saved = new ArrayList<>();
        int i = 0;
        for (Object o : rawRules) {
            if (!(o instanceof Map<?, ?> map)) {
                continue;
            }
            String source = str(map.get("sourcePath"));
            String target = str(map.get("targetField"));
            if (source == null || target == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "sourcePath/targetField required");
            }
            if (!CORE_TARGETS.contains(target) && !vulnFieldDefService.isAllowedTarget(target)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unsupported targetField: " + target);
            }
            String transform = str(map.get("transform"));
            if (transform == null || transform.isEmpty()) {
                transform = null;
            } else {
                String up = transform.toUpperCase(Locale.ROOT);
                if (!TRANSFORMS.contains(up)) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unsupported transform: " + transform);
                }
                transform = up;
            }
            MappingRule rule = new MappingRule();
            rule.setProfileId(profileId);
            rule.setSourcePath(source);
            rule.setTargetField(target);
            rule.setTransform(transform);
            if (map.get("transformConfig") instanceof Map<?, ?> cfg) {
                Map<String, Object> tc = new LinkedHashMap<>();
                cfg.forEach((k, v) -> tc.put(String.valueOf(k), v));
                if (("VALUE_MAP".equals(transform) || "ARRAY_MAP".equals(transform))
                        && (!(tc.get("map") instanceof Map<?, ?> mm) || mm.isEmpty())) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            transform + " 需要 transformConfig.map 对照表（至少一个键值对）");
                }
                rule.setTransformConfig(tc.isEmpty() ? null : tc);
            } else if ("VALUE_MAP".equals(transform) || "ARRAY_MAP".equals(transform)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        transform + " 需要 transformConfig.map 对照表");
            }
            Object req = map.get("requiredFlag");
            rule.setRequiredFlag(Boolean.TRUE.equals(req) || "true".equalsIgnoreCase(String.valueOf(req)));
            Object sort = map.get("sortOrder");
            if (sort instanceof Number n) {
                rule.setSortOrder(n.intValue());
            } else {
                rule.setSortOrder((i + 1) * 10);
            }
            saved.add(mappingRuleRepository.save(rule));
            i++;
        }
        return saved.stream().map(this::toRuleView).toList();
    }

    static boolean isListed(CleansingProfile p) {
        if (p == null || p.getCode() == null) {
            return false;
        }
        return !HIDDEN_BUILTIN_CODES.contains(p.getCode().toUpperCase(Locale.ROOT));
    }

    private CleansingProfile require(Long id) {
        return cleansingProfileRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "cleansing profile not found"));
    }

    private Map<String, Object> toView(CleansingProfile p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId());
        m.put("code", p.getCode());
        m.put("name", p.getName());
        m.put("description", p.getDescription());
        m.put("ruleCount", mappingRuleRepository.findByProfileIdOrderBySortOrderAsc(p.getId()).size());
        m.put("createdAt", p.getCreatedAt());
        m.put("updatedAt", p.getUpdatedAt());
        return m;
    }

    private Map<String, Object> toRuleView(MappingRule r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId());
        m.put("profileId", r.getProfileId());
        m.put("sourcePath", r.getSourcePath());
        m.put("targetField", r.getTargetField());
        m.put("transform", r.getTransform());
        m.put("transformConfig", r.getTransformConfig() == null ? Map.of() : r.getTransformConfig());
        m.put("requiredFlag", r.getRequiredFlag());
        m.put("sortOrder", r.getSortOrder());
        return m;
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }
}
