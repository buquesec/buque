package com.vuln.platform.service.ai;

import com.vuln.platform.domain.AiPrompt;
import com.vuln.platform.domain.AiPromptOverride;
import com.vuln.platform.domain.SourceType;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.domain.VulnFieldDef;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.repository.AiPromptOverrideRepository;
import com.vuln.platform.repository.AiPromptRepository;
import com.vuln.platform.repository.SourceTypeRepository;
import com.vuln.platform.repository.VulnFieldDefRepository;
import com.vuln.platform.service.MenuPermissionService;
import com.vuln.platform.service.VulnFieldDefService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class AiPromptService {

    public record Rendered(String system, String user) {
    }

    private final AiPromptRepository promptRepository;
    private final AiPromptOverrideRepository overrideRepository;
    private final SourceTypeRepository sourceTypeRepository;
    private final VulnFieldDefRepository vulnFieldDefRepository;
    private final MenuPermissionService menuPermissionService;

    @Transactional
    public Map<String, Object> catalog() {
        ensureDefaults();
        List<Map<String, Object>> items = new ArrayList<>();
        for (AiPromptCatalog.Purpose def : AiPromptCatalog.purposes()) {
            AiPrompt row = promptRepository.findById(def.code()).orElse(null);
            items.add(itemView(def, row, null, null));
            if (!AiPromptCatalog.supportsSourceTypes(def.code())) {
                continue;
            }
            for (AiPromptOverride ov : overrideRepository.findByPurposeCode(def.code())) {
                SourceType st = sourceTypeRepository.findById(ov.getSourceTypeId()).orElse(null);
                if (st == null) {
                    continue;
                }
                items.add(itemView(def, row, st, ov));
            }
        }
        List<Map<String, Object>> purposes = new ArrayList<>();
        for (AiPromptCatalog.Purpose def : AiPromptCatalog.purposes()) {
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("code", def.code());
            p.put("name", def.name());
            p.put("description", def.description());
            p.put("supportsSourceTypes", AiPromptCatalog.supportsSourceTypes(def.code()));
            purposes.add(p);
        }
        List<Map<String, Object>> sourceTypes = new ArrayList<>();
        for (SourceType st : sourceTypeRepository.findByEnabledTrueOrderBySortOrderAscIdAsc()) {
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("id", st.getId());
            t.put("code", st.getCode());
            t.put("name", st.getName());
            t.put("recommendedSystemPrompt",
                    AiPromptCatalog.recommendedSystem(AiPromptCatalog.INTERPRET, st.getCode()));
            t.put("recommendedUserTemplate",
                    AiPromptCatalog.recommendedUser(AiPromptCatalog.INTERPRET, st.getCode()));
            t.put("placeholders", toPlaceholderViews(AiPromptCatalog.placeholdersFor(
                    AiPromptCatalog.INTERPRET, st.getCode(), customPlaceholders(st.getCode()))));
            sourceTypes.add(t);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("items", items);
        out.put("purposes", purposes);
        out.put("sourceTypes", sourceTypes);
        return out;
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, SysUser user) {
        menuPermissionService.requireAny(user, "system.ai-config.edit", "system.config.editProduct");
        String purposeCode = str(body.get("purposeCode"));
        if (isBlank(purposeCode)) {
            purposeCode = str(body.get("code"));
        }
        AiPromptCatalog.Purpose def = requirePurpose(purposeCode);
        Long sourceTypeId = toLong(body.get("sourceTypeId"));
        if (sourceTypeId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择适用的漏洞类型");
        }
        if (!AiPromptCatalog.supportsSourceTypes(def.code())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "该用途不支持按漏洞类型新增条目");
        }
        SourceType st = requireSourceType(sourceTypeId);
        if (overrideRepository.findByPurposeCodeAndSourceTypeId(def.code(), st.getId()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "该类型已有提示词条目，请直接修改");
        }
        Map<String, Object> seed = new LinkedHashMap<>();
        String recSys = firstNonBlank(str(body.get("systemPrompt")),
                AiPromptCatalog.recommendedSystem(def.code(), st.getCode()));
        String recUser = firstNonBlank(str(body.get("userTemplate")),
                AiPromptCatalog.recommendedUser(def.code(), st.getCode()));
        seed.put("systemPrompt", recSys);
        seed.put("userTemplate", recUser);
        saveOverride(def, st.getId(), seed);
        return catalog();
    }

    @Transactional
    public Map<String, Object> update(String code, Map<String, Object> body, Long sourceTypeId, SysUser user) {
        menuPermissionService.requireAny(user, "system.ai-config.edit", "system.config.editProduct");
        AiPromptCatalog.Purpose def = requirePurpose(code);
        ensureDefaults();
        if (sourceTypeId != null) {
            saveOverride(def, sourceTypeId, body);
        } else {
            AiPrompt row = promptRepository.findById(def.code())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "提示词不存在"));
            if (body.containsKey("systemPrompt")) {
                row.setSystemPrompt(limit(str(body.get("systemPrompt")), 12000));
            }
            if (body.containsKey("userTemplate")) {
                row.setUserTemplate(limit(str(body.get("userTemplate")), 12000));
            }
            if (isBlank(row.getSystemPrompt()) || isBlank(row.getUserTemplate())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统提示词和用户提示词都不能为空");
            }
            row.setUpdatedAt(OffsetDateTime.now());
            promptRepository.save(row);
        }
        return catalog();
    }

    @Transactional
    public Map<String, Object> reset(String code, Long sourceTypeId, SysUser user) {
        menuPermissionService.requireAny(user, "system.ai-config.edit", "system.config.editProduct");
        AiPromptCatalog.Purpose def = requirePurpose(code);
        ensureDefaults();
        if (sourceTypeId != null) {
            SourceType st = requireSourceType(sourceTypeId);
            AiPromptOverride ov = overrideRepository
                    .findByPurposeCodeAndSourceTypeId(def.code(), st.getId())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "提示词条目不存在"));
            ov.setSystemPrompt(AiPromptCatalog.recommendedSystem(def.code(), st.getCode()));
            ov.setUserTemplate(AiPromptCatalog.recommendedUser(def.code(), st.getCode()));
            ov.setUpdatedAt(OffsetDateTime.now());
            overrideRepository.save(ov);
        } else {
            AiPrompt row = promptRepository.findById(def.code())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "提示词不存在"));
            applyDefault(row, def);
            row.setUpdatedAt(OffsetDateTime.now());
            promptRepository.save(row);
        }
        return catalog();
    }

    @Transactional
    public Map<String, Object> delete(String code, Long sourceTypeId, SysUser user) {
        menuPermissionService.requireAny(user, "system.ai-config.edit", "system.config.editProduct");
        if (sourceTypeId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "预置提示词不能删除，可恢复默认");
        }
        AiPromptCatalog.Purpose def = requirePurpose(code);
        requireSourceType(sourceTypeId);
        overrideRepository.deleteByPurposeCodeAndSourceTypeId(def.code(), sourceTypeId);
        return catalog();
    }

    @Transactional
    public Rendered renderInterpret(Vulnerability vuln) {
        AiPrompt row = requireRow(AiPromptCatalog.INTERPRET);
        SourceType sourceType = vuln.getSourceTypeId() == null
                ? null
                : sourceTypeRepository.findById(vuln.getSourceTypeId()).orElse(null);
        String system = firstNonBlank(row.getSystemPrompt(),
                AiPromptCatalog.require(AiPromptCatalog.INTERPRET).defaultSystem());
        String tmpl = firstNonBlank(row.getUserTemplate(),
                AiPromptCatalog.require(AiPromptCatalog.INTERPRET).defaultUser());
        if (sourceType != null) {
            AiPromptOverride ov = overrideRepository
                    .findByPurposeCodeAndSourceTypeId(AiPromptCatalog.INTERPRET, sourceType.getId())
                    .orElse(null);
            if (ov != null) {
                system = firstNonBlank(ov.getSystemPrompt(), system);
                tmpl = firstNonBlank(ov.getUserTemplate(), tmpl);
            }
        }
        return new Rendered(system, AiPromptCatalog.render(tmpl, AiPromptCatalog.interpretVars(vuln, sourceType)));
    }

    @Transactional
    public Rendered renderExtract(String text) {
        AiPrompt row = requireRow(AiPromptCatalog.EXTRACT_NOTICE);
        String system = firstNonBlank(row.getSystemPrompt(),
                AiPromptCatalog.require(AiPromptCatalog.EXTRACT_NOTICE).defaultSystem());
        String tmpl = firstNonBlank(row.getUserTemplate(),
                AiPromptCatalog.require(AiPromptCatalog.EXTRACT_NOTICE).defaultUser());
        Map<String, String> vars = AiPromptCatalog.extractVars(text);
        String user = AiPromptCatalog.render(tmpl, vars);
        if (!tmpl.contains("{{text}}") && text != null && !text.isBlank() && !user.contains(text)) {
            user = user + "\n\n" + vars.get("text");
        }
        return new Rendered(system, user);
    }

    private void saveOverride(AiPromptCatalog.Purpose def, Long sourceTypeId, Map<String, Object> body) {
        if (!AiPromptCatalog.supportsSourceTypes(def.code())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "该用途不支持按漏洞类型配置");
        }
        SourceType st = requireSourceType(sourceTypeId);
        String system = limit(str(body.get("systemPrompt")), 12000);
        String user = limit(str(body.get("userTemplate")), 12000);
        if (isBlank(system) || isBlank(user)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "系统提示词和用户提示词都不能为空");
        }
        OffsetDateTime now = OffsetDateTime.now();
        AiPromptOverride ov = overrideRepository
                .findByPurposeCodeAndSourceTypeId(def.code(), st.getId())
                .orElseGet(AiPromptOverride::new);
        if (ov.getCreatedAt() == null) {
            ov.setCreatedAt(now);
            ov.setPurposeCode(def.code());
            ov.setSourceTypeId(st.getId());
        }
        ov.setSystemPrompt(system);
        ov.setUserTemplate(user);
        ov.setUpdatedAt(now);
        overrideRepository.save(ov);
    }

    private SourceType requireSourceType(Long id) {
        return sourceTypeRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "漏洞类型不存在"));
    }

    private AiPrompt requireRow(String code) {
        ensureDefaults();
        return promptRepository.findById(code)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "提示词未初始化"));
    }

    private void ensureDefaults() {
        OffsetDateTime now = OffsetDateTime.now();
        for (AiPromptCatalog.Purpose def : AiPromptCatalog.purposes()) {
            AiPrompt row = promptRepository.findById(def.code()).orElse(null);
            if (row == null) {
                row = new AiPrompt();
                row.setCode(def.code());
                row.setCreatedAt(now);
                applyDefault(row, def);
                row.setUpdatedAt(now);
                promptRepository.save(row);
            } else if (isBlank(row.getSystemPrompt()) || isBlank(row.getUserTemplate())
                    || (AiPromptCatalog.EXTRACT_NOTICE.equals(def.code())
                    && !row.getSystemPrompt().contains("\"items\""))) {
                applyDefault(row, def);
                row.setUpdatedAt(now);
                promptRepository.save(row);
            } else if (!def.name().equals(row.getName()) || !def.description().equals(row.getDescription())) {
                row.setName(def.name());
                row.setDescription(def.description());
                row.setUpdatedAt(now);
                promptRepository.save(row);
            }
        }
    }

    private static void applyDefault(AiPrompt row, AiPromptCatalog.Purpose def) {
        row.setName(def.name());
        row.setDescription(def.description());
        row.setSystemPrompt(def.defaultSystem());
        row.setUserTemplate(def.defaultUser());
    }

    private Map<String, Object> itemView(AiPromptCatalog.Purpose def, AiPrompt row, SourceType sourceType,
                                         AiPromptOverride override) {
        boolean builtin = override == null;
        String sourceCode = sourceType == null ? null : sourceType.getCode();
        String system;
        String user;
        OffsetDateTime updatedAt;
        if (override != null) {
            String baseSys = row == null ? def.defaultSystem() : row.getSystemPrompt();
            String baseUser = row == null ? def.defaultUser() : row.getUserTemplate();
            system = firstNonBlank(override.getSystemPrompt(), baseSys);
            user = firstNonBlank(override.getUserTemplate(), baseUser);
            updatedAt = override.getUpdatedAt();
        } else {
            system = row == null ? def.defaultSystem() : row.getSystemPrompt();
            user = row == null ? def.defaultUser() : row.getUserTemplate();
            updatedAt = row == null ? null : row.getUpdatedAt();
        }
        String typeName = sourceType == null ? "通用默认" : sourceType.getName();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", builtin ? def.code() : def.code() + ":" + sourceType.getId());
        m.put("purposeCode", def.code());
        m.put("purposeName", def.name());
        m.put("description", def.description());
        m.put("sourceTypeId", sourceType == null ? null : sourceType.getId());
        m.put("sourceTypeCode", sourceCode);
        m.put("sourceTypeName", typeName);
        m.put("name", builtin ? def.name() : def.name() + " · " + typeName);
        m.put("builtin", builtin);
        m.put("systemPrompt", system);
        m.put("userTemplate", user);
        m.put("recommendedSystemPrompt", AiPromptCatalog.recommendedSystem(def.code(), sourceCode));
        m.put("recommendedUserTemplate", AiPromptCatalog.recommendedUser(def.code(), sourceCode));
        m.put("customized", !eq(system, AiPromptCatalog.recommendedSystem(def.code(), sourceCode))
                || !eq(user, AiPromptCatalog.recommendedUser(def.code(), sourceCode)));
        m.put("placeholders", toPlaceholderViews(
                AiPromptCatalog.placeholdersFor(def.code(), sourceCode, customPlaceholders(sourceCode))));
        m.put("updatedAt", updatedAt);
        return m;
    }

    private static Long toLong(Object o) {
        if (o == null || String.valueOf(o).isBlank()) {
            return null;
        }
        if (o instanceof Number n) {
            return n.longValue();
        }
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private List<AiPromptCatalog.Placeholder> customPlaceholders(String sourceTypeCode) {
        List<AiPromptCatalog.Placeholder> extra = new ArrayList<>();
        for (VulnFieldDef d : vulnFieldDefRepository.findByEnabledTrueOrderBySortOrderAscIdAsc()) {
            if (!VulnFieldDefService.applies(d, sourceTypeCode == null ? "*" : sourceTypeCode)) {
                continue;
            }
            if (sourceTypeCode == null && d.getAppliesTo() != null && !d.getAppliesTo().isEmpty()
                    && d.getAppliesTo().stream().noneMatch("*"::equals)) {
                continue;
            }
            extra.add(new AiPromptCatalog.Placeholder(d.getFieldKey(), d.getLabel()));
        }
        return extra;
    }

    private static List<Map<String, String>> toPlaceholderViews(List<AiPromptCatalog.Placeholder> placeholders) {
        List<Map<String, String>> out = new ArrayList<>();
        for (AiPromptCatalog.Placeholder p : placeholders) {
            out.add(Map.of("key", p.key(), "label", p.label()));
        }
        return out;
    }

    private static AiPromptCatalog.Purpose requirePurpose(String code) {
        try {
            return AiPromptCatalog.require(code);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    private static boolean eq(String a, String b) {
        return norm(a).equals(norm(b));
    }

    private static String norm(String s) {
        return s == null ? "" : s.replace("\r\n", "\n").trim();
    }

    private static String str(Object v) {
        return v == null ? "" : String.valueOf(v);
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static String firstNonBlank(String a, String b) {
        return isBlank(a) ? b : a;
    }

    private static String limit(String s, int max) {
        String t = s == null ? "" : s;
        return t.length() <= max ? t : t.substring(0, max);
    }
}
