package com.vuln.platform.service;

import com.vuln.platform.domain.SourceType;
import com.vuln.platform.domain.VulnFieldDef;
import com.vuln.platform.repository.SourceTypeRepository;
import com.vuln.platform.repository.VulnFieldDefRepository;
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
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
public class VulnFieldDefService {

    public static final Set<String> CORE_TARGETS = Set.of(
            "externalId", "title", "severityLevel", "vendorVulnId", "location", "vulnType",
            "cveId", "fingerprint",
            "description", "componentName", "affectedVersionRange", "fixedVersion",
            "ghsaId", "affectedComponent", "tags", "customFields"
    );

    /** 核心列只读清单，与清洗目标「核心」分组同源。 */
    public static List<Map<String, Object>> coreFieldViews() {
        return List.of(
                core("externalId", "外部唯一编号", "工具侧发现唯一标识（含位置差异）；入库幂等键", "漏洞主表"),
                core("title", "漏洞标题", "展示名称，通常来自 message/title", "漏洞主表"),
                core("severityLevel", "严重级别", "平台枚举：CRITICAL / HIGH / MEDIUM / LOW 等", "漏洞主表"),
                core("vendorVulnId", "第三方编号", "厂商/规则类型编号，可多位置共用，不作唯一键", "漏洞主表"),
                core("location", "位置", "文件路径:行号 等", "漏洞主表"),
                core("vulnType", "漏洞类型", "如 VULNERABILITY、SECURITY_HOTSPOT", "漏洞主表"),
                core("cveId", "CVE 编号", "标准 CVE", "漏洞主表"),
                core("fingerprint", "指纹", "去重辅助指纹", "漏洞主表"),
                core("description", "描述", "漏洞说明", "漏洞主表"),
                core("componentName", "组件名称", "受影响组件名", "漏洞主表"),
                core("affectedVersionRange", "受影响版本范围", "SCA 常用", "漏洞主表"),
                core("fixedVersion", "修复版本", "SCA 常用", "漏洞主表"),
                core("ghsaId", "GHSA 编号", "GitHub Advisory", "漏洞主表"),
                core("affectedComponent", "受影响组件", "展示用组件标识", "漏洞主表"),
                core("tags", "标签数组", "数组目标，写入 custom_fields.tags", "custom_fields.tags"),
                core("customFields", "自定义字段", "对象整体合并进 custom_fields（扩展目录字段也写这里）", "custom_fields")
        );
    }

    private static Map<String, Object> core(String code, String label, String hint, String storage) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("label", label);
        m.put("hint", hint);
        m.put("storage", storage);
        m.put("group", "核心");
        return m;
    }

    private static final Set<String> FIELD_TYPES = Set.of("TEXT", "TEXTAREA", "NUMBER", "ENUM", "URL");
    /** 字母开头，可含数字和下划线：RB、requestUrl、request_url */
    private static final Pattern KEY_PATTERN = Pattern.compile("^[A-Za-z][A-Za-z0-9_]{0,63}$");

    private final VulnFieldDefRepository repository;
    private final SourceTypeRepository sourceTypeRepository;

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listAll() {
        return repository.findAllByOrderBySortOrderAscIdAsc().stream().map(this::toView).toList();
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listForForm(String sourceTypeCode) {
        return repository.findByEnabledTrueOrderBySortOrderAscIdAsc().stream()
                .filter(d -> applies(d, sourceTypeCode))
                .map(this::toView)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<VulnFieldDef> enabledDefs() {
        return repository.findByEnabledTrueOrderBySortOrderAscIdAsc();
    }

    @Transactional(readOnly = true)
    public boolean existsKey(String fieldKey) {
        return fieldKey != null && repository.existsByFieldKey(fieldKey);
    }

    @Transactional(readOnly = true)
    public boolean isAllowedTarget(String target) {
        return target != null && (CORE_TARGETS.contains(target) || existsKey(target));
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body) {
        VulnFieldDef def = new VulnFieldDef();
        applyBody(def, body, true);
        OffsetDateTime now = OffsetDateTime.now();
        def.setBuiltin(false);
        def.setCreatedAt(now);
        def.setUpdatedAt(now);
        return toView(repository.save(def));
    }

    @Transactional
    public Map<String, Object> update(Long id, Map<String, Object> body) {
        VulnFieldDef def = require(id);
        applyBody(def, body, false);
        def.setUpdatedAt(OffsetDateTime.now());
        return toView(repository.save(def));
    }

    @Transactional
    public void delete(Long id) {
        VulnFieldDef def = require(id);
        if (def.isBuiltin()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "预置字段不可删除，可停用");
        }
        repository.delete(def);
    }

    public Map<String, Object> toView(VulnFieldDef d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.getId());
        m.put("fieldKey", d.getFieldKey());
        m.put("label", d.getLabel());
        m.put("fieldType", d.getFieldType());
        m.put("options", d.getOptions() == null ? List.of() : d.getOptions());
        m.put("appliesTo", d.getAppliesTo() == null ? List.of("*") : d.getAppliesTo());
        m.put("required", d.isRequired());
        m.put("listVisible", d.isListVisible());
        m.put("filterable", d.isFilterable());
        m.put("enabled", d.isEnabled());
        m.put("builtin", d.isBuiltin());
        m.put("sortOrder", d.getSortOrder());
        m.put("description", d.getDescription());
        return m;
    }

    public static boolean applies(VulnFieldDef def, String sourceTypeCode) {
        List<String> appliesTo = def.getAppliesTo();
        if (appliesTo == null || appliesTo.isEmpty()) {
            return true;
        }
        if (appliesTo.stream().anyMatch(s -> "*".equals(s))) {
            return true;
        }
        if (sourceTypeCode == null || sourceTypeCode.isBlank()) {
            return true;
        }
        String code = sourceTypeCode.trim();
        return appliesTo.stream().anyMatch(s -> s != null && s.equalsIgnoreCase(code));
    }

    private void applyBody(VulnFieldDef def, Map<String, Object> body, boolean creating) {
        if (body == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请求体不能为空");
        }
        if (creating || !def.isBuiltin()) {
            String key = str(body.get("fieldKey"));
            if (key == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写字段标识");
            }
            if (!KEY_PATTERN.matcher(key).matches()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "字段标识须以字母开头，可含字母、数字、下划线，如 RB、requestUrl");
            }
            if (CORE_TARGETS.contains(key)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不能与平台核心字段重名：" + key);
            }
            if (creating || !key.equals(def.getFieldKey())) {
                if (repository.existsByFieldKey(key)) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "字段标识已存在");
                }
            }
            def.setFieldKey(key);
        }
        String label = str(body.get("label"));
        if (label == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写显示名");
        }
        def.setLabel(label);
        String type = str(body.get("fieldType"));
        if (type == null) {
            type = "TEXT";
        }
        type = type.toUpperCase(Locale.ROOT);
        if (!FIELD_TYPES.contains(type)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不支持的字段类型：" + type);
        }
        def.setFieldType(type);
        def.setOptions(stringList(body.get("options")));
        if ("ENUM".equals(type) && (def.getOptions() == null || def.getOptions().isEmpty())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "枚举类型须配置选项");
        }
        List<String> applies = stringList(body.get("appliesTo"));
        if (applies.isEmpty()) {
            applies = List.of("*");
        }
        Set<String> known = sourceTypeRepository.findAll().stream()
                .map(SourceType::getCode)
                .collect(java.util.stream.Collectors.toSet());
        for (String a : applies) {
            if ("*".equals(a)) {
                continue;
            }
            if (!known.contains(a)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "未知来源类型：" + a);
            }
        }
        def.setAppliesTo(applies);
        def.setRequired(bool(body.get("required"), def.isRequired()));
        def.setListVisible(bool(body.get("listVisible"), creating || def.isListVisible()));
        def.setFilterable(bool(body.get("filterable"), def.isFilterable()));
        def.setEnabled(bool(body.get("enabled"), creating || def.isEnabled()));
        if (body.get("sortOrder") instanceof Number n) {
            def.setSortOrder(n.intValue());
        } else if (creating) {
            def.setSortOrder(200);
        }
        def.setDescription(str(body.get("description")));
    }

    private VulnFieldDef require(Long id) {
        return repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "字段不存在"));
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static boolean bool(Object o, boolean fallback) {
        if (o instanceof Boolean b) {
            return b;
        }
        if (o == null) {
            return fallback;
        }
        return Boolean.parseBoolean(String.valueOf(o));
    }

    private static List<String> stringList(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List<?> list) {
            for (Object item : list) {
                if (item == null) {
                    continue;
                }
                String s = String.valueOf(item).trim();
                if (!s.isEmpty()) {
                    out.add(s);
                }
            }
        }
        return out;
    }
}
