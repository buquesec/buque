package com.vuln.platform.service;

import com.vuln.platform.domain.*;
import com.vuln.platform.repository.AppSubsystemRepository;
import com.vuln.platform.repository.AppSystemRepository;
import com.vuln.platform.repository.ProjectAssetRepository;
import com.vuln.platform.repository.SysUserRepository;
import com.vuln.platform.util.UserLabels;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Tuple;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.text.Collator;
import java.util.*;

@Service
@RequiredArgsConstructor
public class VulnRiskService {

    private static final int MAX_HITS = 20000;
    private static final int MAX_LINES = 50;
    private static final Collator ZH = Collator.getInstance(Locale.CHINA);

    private final EntityManager entityManager;
    private final DataScopeService dataScopeService;
    private final ProjectAssetRepository projectAssetRepository;
    private final AppSystemRepository appSystemRepository;
    private final AppSubsystemRepository appSubsystemRepository;
    private final SysUserRepository sysUserRepository;
    private final ExportReportService exportReportService;

    private static final int MAX_EXPORT = 2000;

    @Transactional(readOnly = true)
    public Map<String, Object> query(Map<String, Object> body, SysUser user) {
        List<Line> lines = parseLines(body.get("lines"));
        if (lines.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写编号或组件");
        }
        String view = viewOf(body.get("view"));
        KeyFilter project = readKey(body, "projectKey");
        KeyFilter system = readKey(body, "systemKey");
        KeyFilter module = readKey(body, "moduleKey");
        int page = pageOf(body.get("page"));
        int size = 20;

        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        List<Hit> hits = loadHits(lines, scope);
        Map<String, Object> summary = summarize(hits);
        List<Hit> drilled = drill(hits, view, project, system, module);
        String level = levelOf(view, project, system, module);

        List<Map<String, Object>> rows;
        int total;
        if ("VULN".equals(level)) {
            List<Hit> ordered = new ArrayList<>(drilled);
            ordered.sort(Comparator.comparingInt((Hit hit) -> bucketOrder(hit.bucket)).thenComparingLong(hit -> hit.id));
            total = ordered.size();
            rows = ordered.subList(Math.min(page * size, total), Math.min((page + 1) * size, total)).stream()
                    .map(this::vulnRow)
                    .toList();
        } else {
            List<Group> groups = groupsOf(drilled, level);
            total = groups.size();
            int from = Math.min(page * size, total);
            int to = Math.min(from + size, total);
            rows = groups.subList(from, to).stream().map(this::groupRow).toList();
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("summary", summary);
        out.put("level", level);
        out.put("totalElements", total);
        out.put("rows", rows);
        return out;
    }

    @Transactional
    public Map<String, Object> export(Map<String, Object> body, SysUser user) {
        List<Line> lines = parseLines(body.get("lines"));
        if (lines.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写编号或组件");
        }
        String view = viewOf(body.get("view"));
        KeyFilter project = readKey(body, "projectKey");
        KeyFilter system = readKey(body, "systemKey");
        KeyFilter module = readKey(body, "moduleKey");
        boolean drilled = project.set || system.set || module.set;
        DataScopeService.EffectiveScope scope = dataScopeService.resolveForUser(user.getId());
        List<Hit> hits = loadHits(lines, scope);
        List<Hit> scoped = drilled ? drill(hits, view, project, system, module) : hits;
        if (scoped.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "没有可导出的漏洞");
        }
        if (scoped.size() > MAX_EXPORT) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单次最多导出 " + MAX_EXPORT + " 条，请下钻后再导出");
        }
        String level = levelOf(view, project, system, module);
        String scopeLabel = scopeLabel(view, project, system, module);
        Map<String, Object> counts = summarize(scoped);
        List<ReportDocumentWriter.Table> tables = new ArrayList<>();
        if (!drilled) {
            tables.add(groupTable("应用系统", "APP", groupsOf(scoped, "APP")));
            tables.add(groupTable("项目", "PROJECT", groupsOf(scoped, "PROJECT")));
        } else if (!"VULN".equals(level)) {
            tables.add(groupTable(layerTitle(level), level, groupsOf(scoped, level)));
        }
        tables.add(vulnTable(scoped));
        String title = drilled ? "风险排查-" + scopeLabel : "风险排查";
        if (title.length() > 180) {
            title = title.substring(0, 180);
        }
        String sourceRef = scopeLabel.length() > 120 ? scopeLabel.substring(0, 120) : scopeLabel;
        ReportDocumentWriter.ReportDoc doc = new ReportDocumentWriter.ReportDoc(
                title,
                scopeLabel,
                List.of(
                        new ReportDocumentWriter.Pair("查询条件", linesText(lines)),
                        new ReportDocumentWriter.Pair("范围", scopeLabel)
                ),
                List.of(
                        new ReportDocumentWriter.Pair("涉及系统", String.valueOf(counts.get("systems"))),
                        new ReportDocumentWriter.Pair("涉及项目", String.valueOf(counts.get("projects"))),
                        new ReportDocumentWriter.Pair("涉及模块", String.valueOf(counts.get("modules"))),
                        new ReportDocumentWriter.Pair("漏洞", String.valueOf(counts.get("total"))),
                        new ReportDocumentWriter.Pair("已关闭", String.valueOf(counts.get("closed"))),
                        new ReportDocumentWriter.Pair("进行中", String.valueOf(counts.get("open"))),
                        new ReportDocumentWriter.Pair("误报", String.valueOf(counts.get("falsePositive"))),
                        new ReportDocumentWriter.Pair("风险接受", String.valueOf(counts.get("accepted"))),
                        new ReportDocumentWriter.Pair("白名单", String.valueOf(counts.get("whitelist"))),
                        new ReportDocumentWriter.Pair("基线", String.valueOf(counts.get("baseline")))
                ),
                "一条漏洞只计入一个状态。误报和风险接受优先，已关闭单独计，未关闭的白名单和基线分开计。",
                tables
        );
        return exportReportService.createRiskReport(title, doc, body, scoped.size(), sourceRef, user);
    }

    private String scopeLabel(String view, KeyFilter project, KeyFilter system, KeyFilter module) {
        if (!project.set && !system.set && !module.set) {
            return "全部";
        }
        List<String> parts = new ArrayList<>();
        if ("PROJECT".equals(view) && project.set) {
            parts.add(groupName("PROJECT", project.id, namesOf("PROJECT", setOf(project.id))));
        }
        if (system.set) {
            parts.add(groupName("APP", system.id, namesOf("APP", setOf(system.id))));
        }
        if (module.set) {
            parts.add(groupName("MODULE", module.id, namesOf("MODULE", setOf(module.id))));
        }
        return parts.isEmpty() ? "全部" : String.join(" / ", parts);
    }

    private static Set<Long> setOf(Long id) {
        Set<Long> ids = new HashSet<>();
        if (id != null) {
            ids.add(id);
        }
        return ids;
    }

    private static String layerTitle(String level) {
        return switch (level) {
            case "PROJECT" -> "项目";
            case "MODULE" -> "模块";
            case "SYSTEM" -> "系统";
            default -> "应用系统";
        };
    }

    private static String linesText(List<Line> lines) {
        List<String> parts = new ArrayList<>();
        for (Line line : lines) {
            if (line.idValue != null) {
                parts.add(line.idValue);
            } else if (line.version == null) {
                parts.add(line.name);
            } else {
                parts.add(line.name + " " + line.version);
            }
        }
        String text = String.join("、", parts);
        return text.length() > 500 ? text.substring(0, 500) + "…" : text;
    }

    private ReportDocumentWriter.Table groupTable(String name, String level, List<Group> groups) {
        boolean module = "MODULE".equals(level);
        boolean project = "PROJECT".equals(level);
        List<String> headers = new ArrayList<>();
        headers.add(project ? "项目" : module ? "模块" : ("SYSTEM".equals(level) ? "系统" : "应用系统"));
        if (module) {
            headers.add("负责人");
        }
        headers.add(project ? "系统" : module ? "漏洞" : "模块");
        headers.addAll(List.of("已关闭", "进行中", "误报", "风险接受", "白名单", "基线"));
        List<String[]> rows = new ArrayList<>();
        int children = 0;
        int closed = 0;
        int open = 0;
        int falsePositive = 0;
        int accepted = 0;
        int whitelist = 0;
        int baseline = 0;
        for (Group group : groups) {
            List<String> cols = new ArrayList<>();
            cols.add(group.name);
            if (module) {
                cols.add(group.owner == null || group.owner.isBlank() ? "-" : group.owner);
            }
            cols.add(String.valueOf(group.childCount));
            cols.add(String.valueOf(group.closed));
            cols.add(String.valueOf(group.open));
            cols.add(String.valueOf(group.falsePositive));
            cols.add(String.valueOf(group.accepted));
            cols.add(String.valueOf(group.whitelist));
            cols.add(String.valueOf(group.baseline));
            rows.add(cols.toArray(String[]::new));
            children += group.childCount;
            closed += group.closed;
            open += group.open;
            falsePositive += group.falsePositive;
            accepted += group.accepted;
            whitelist += group.whitelist;
            baseline += group.baseline;
        }
        List<String> total = new ArrayList<>();
        total.add("合计");
        if (module) {
            total.add("");
        }
        total.add(String.valueOf(children));
        total.add(String.valueOf(closed));
        total.add(String.valueOf(open));
        total.add(String.valueOf(falsePositive));
        total.add(String.valueOf(accepted));
        total.add(String.valueOf(whitelist));
        total.add(String.valueOf(baseline));
        int[] widths = module
                ? new int[]{22, 14, 10, 10, 10, 10, 12, 10, 10}
                : new int[]{24, 10, 10, 10, 10, 12, 10, 10};
        return new ReportDocumentWriter.Table(
                name, "共 " + groups.size() + " 条", headers, rows, total.toArray(String[]::new), widths);
    }

    private ReportDocumentWriter.Table vulnTable(List<Hit> hits) {
        Set<Long> projectIds = new HashSet<>();
        Set<Long> systemIds = new HashSet<>();
        Set<Long> moduleIds = new HashSet<>();
        for (Hit hit : hits) {
            if (hit.projectId != null) {
                projectIds.add(hit.projectId);
            }
            if (hit.systemId != null) {
                systemIds.add(hit.systemId);
            }
            if (hit.moduleId != null) {
                moduleIds.add(hit.moduleId);
            }
        }
        Map<Long, String> projects = namesOf("PROJECT", projectIds);
        Map<Long, String> systems = namesOf("APP", systemIds);
        Map<Long, String> modules = namesOf("MODULE", moduleIds);
        List<Hit> ordered = new ArrayList<>(hits);
        ordered.sort(Comparator.comparingInt((Hit hit) -> bucketOrder(hit.bucket)).thenComparingLong(hit -> hit.id));
        List<String[]> rows = new ArrayList<>();
        for (Hit hit : ordered) {
            rows.add(new String[]{
                    hit.title == null ? "漏洞" : hit.title,
                    hit.ref,
                    groupName("PROJECT", hit.projectId, projects),
                    groupName("APP", hit.systemId, systems),
                    groupName("MODULE", hit.moduleId, modules),
                    hit.asideLabel == null || hit.asideLabel.isBlank() ? "-" : hit.asideLabel
            });
        }
        return new ReportDocumentWriter.Table(
                "漏洞明细", "共 " + rows.size() + " 条",
                List.of("漏洞", "编号 / 组件", "项目", "系统", "模块", "状态"),
                rows, null, new int[]{28, 22, 16, 16, 16, 12});
    }

    private List<Hit> loadHits(List<Line> lines, DataScopeService.EffectiveScope scope) {
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Tuple> cq = cb.createTupleQuery();
        Root<Vulnerability> root = cq.from(Vulnerability.class);
        cq.multiselect(
                root.get("id").alias("id"),
                root.get("projectAssetId").alias("projectId"),
                root.get("appSystemId").alias("systemId"),
                root.get("appSubsystemId").alias("moduleId"),
                root.get("dispositionStatus").alias("status"),
                root.get("falsePositiveMark").alias("fp"),
                root.get("riskAcceptedMark").alias("accepted"),
                root.get("whitelisted").alias("white"),
                root.get("inBaseline").alias("baseline"),
                root.get("title").alias("title"),
                root.get("cveId").alias("cveId"),
                root.get("cnvdId").alias("cnvdId"),
                root.get("cnnvdId").alias("cnnvdId"),
                root.get("ghsaId").alias("ghsaId"),
                root.get("vendorVulnId").alias("vendorVulnId"),
                root.get("componentName").alias("componentName"),
                root.get("affectedVersionRange").alias("version")
        );
        List<Predicate> parts = new ArrayList<>();
        parts.add(cb.isNull(root.get("deletedAt")));
        parts.add(scopePredicate(scope, root, cb));
        List<Predicate> ors = new ArrayList<>();
        for (Line line : lines) {
            ors.add(linePredicate(line, root, cb));
        }
        parts.add(cb.or(ors.toArray(Predicate[]::new)));
        cq.where(parts.toArray(Predicate[]::new));
        List<Tuple> tuples = entityManager.createQuery(cq).setMaxResults(MAX_HITS + 1).getResultList();
        if (tuples.size() > MAX_HITS) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "命中过多，请把编号或组件写得更具体");
        }
        List<Hit> hits = new ArrayList<>(tuples.size());
        for (Tuple tuple : tuples) {
            String status = tuple.get("status", String.class);
            boolean fp = truth(tuple.get("fp"));
            boolean accepted = truth(tuple.get("accepted"));
            boolean white = truth(tuple.get("white"));
            boolean baseline = truth(tuple.get("baseline"));
            String bucket = bucket(status, fp, accepted, white, baseline);
            hits.add(new Hit(
                    tuple.get("id", Long.class),
                    tuple.get("projectId", Long.class),
                    tuple.get("systemId", Long.class),
                    tuple.get("moduleId", Long.class),
                    bucket,
                    asideLabel(bucket),
                    blank(tuple.get("title", String.class)),
                    refOf(tuple)
            ));
        }
        return hits;
    }

    private Predicate scopePredicate(DataScopeService.EffectiveScope scope, Root<Vulnerability> root, CriteriaBuilder cb) {
        if (scope.all()) {
            return cb.conjunction();
        }
        Predicate assets = cb.or(
                root.get("projectAssetId").in(emptyIds(scope.projectIds())),
                root.get("appSystemId").in(emptyIds(scope.appSystemIds())),
                root.get("appSubsystemId").in(emptyIds(scope.appSubsystemIds())),
                root.get("orgUnitId").in(emptyIds(scope.orgUnitIds()))
        );
        if (scope.sourceTypeIds() == null || scope.sourceTypeIds().isEmpty()) {
            return assets;
        }
        return cb.and(assets, root.get("sourceTypeId").in(scope.sourceTypeIds()));
    }

    private Predicate linePredicate(Line line, Root<Vulnerability> root, CriteriaBuilder cb) {
        if (line.idField != null) {
            return equalFold(cb, root, line.idField, line.idValue);
        }
        Predicate name = cb.or(
                equalFold(cb, root, "componentName", line.name),
                equalFold(cb, root, "affectedComponent", line.name)
        );
        Predicate matched = name;
        if (line.version != null) {
            matched = cb.and(name, cb.like(cb.lower(root.get("affectedVersionRange")), contains(line.version), '\\'));
        } else {
            matched = cb.or(
                    name,
                    equalFold(cb, root, "cveId", line.name),
                    equalFold(cb, root, "cnvdId", line.name),
                    equalFold(cb, root, "cnnvdId", line.name),
                    equalFold(cb, root, "ghsaId", line.name),
                    equalFold(cb, root, "vendorVulnId", line.name)
            );
        }
        return matched;
    }

    private static Predicate equalFold(CriteriaBuilder cb, Root<Vulnerability> root, String field, String value) {
        return cb.equal(cb.lower(root.get(field)), value.toLowerCase(Locale.ROOT));
    }

    private Map<String, Object> summarize(List<Hit> hits) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("systems", hits.stream().map(hit -> hit.systemId).distinct().count());
        summary.put("projects", hits.stream().map(hit -> hit.projectId).distinct().count());
        summary.put("modules", hits.stream().map(hit -> hit.systemId + ":" + hit.moduleId).distinct().count());
        summary.put("total", hits.size());
        summary.put("closed", count(hits, "closed"));
        summary.put("open", count(hits, "open"));
        summary.put("falsePositive", count(hits, "falsePositive"));
        summary.put("accepted", count(hits, "accepted"));
        summary.put("whitelist", count(hits, "whitelist"));
        summary.put("baseline", count(hits, "baseline"));
        return summary;
    }

    private List<Hit> drill(List<Hit> hits, String view, KeyFilter project, KeyFilter system, KeyFilter module) {
        return hits.stream().filter(hit -> {
            if ("PROJECT".equals(view) && project.set && !Objects.equals(hit.projectId, project.id)) {
                return false;
            }
            if (system.set && !Objects.equals(hit.systemId, system.id)) {
                return false;
            }
            return !module.set || Objects.equals(hit.moduleId, module.id);
        }).toList();
    }

    private String levelOf(String view, KeyFilter project, KeyFilter system, KeyFilter module) {
        if (module.set) {
            return "VULN";
        }
        if (system.set) {
            return "MODULE";
        }
        if ("PROJECT".equals(view) && project.set) {
            return "SYSTEM";
        }
        return "PROJECT".equals(view) ? "PROJECT" : "APP";
    }

    private List<Group> groupsOf(List<Hit> hits, String level) {
        Map<Long, List<Hit>> grouped = new LinkedHashMap<>();
        for (Hit hit : hits) {
            Long key = switch (level) {
                case "PROJECT" -> hit.projectId;
                case "MODULE" -> hit.moduleId;
                default -> hit.systemId;
            };
            grouped.computeIfAbsent(key, ignored -> new ArrayList<>()).add(hit);
        }
        Map<Long, String> names = namesOf(level, grouped.keySet());
        Map<Long, String> owners = "MODULE".equals(level) ? ownersOf(grouped.keySet()) : Map.of();
        List<Group> groups = new ArrayList<>();
        for (Map.Entry<Long, List<Hit>> entry : grouped.entrySet()) {
            List<Hit> list = entry.getValue();
            Group group = new Group();
            group.id = entry.getKey();
            group.name = groupName(level, entry.getKey(), names);
            group.owner = owners.get(entry.getKey());
            group.childCount = childCount(level, list);
            group.closed = count(list, "closed");
            group.open = count(list, "open");
            group.falsePositive = count(list, "falsePositive");
            group.accepted = count(list, "accepted");
            group.whitelist = count(list, "whitelist");
            group.baseline = count(list, "baseline");
            groups.add(group);
        }
        groups.sort(Comparator.comparingInt((Group group) -> group.open).reversed()
                .thenComparing((left, right) -> ZH.compare(left.name, right.name)));
        return groups;
    }

    private int childCount(String level, List<Hit> hits) {
        if ("MODULE".equals(level)) {
            return hits.size();
        }
        if ("PROJECT".equals(level)) {
            return (int) hits.stream().map(hit -> hit.systemId).distinct().count();
        }
        return (int) hits.stream().map(hit -> hit.moduleId).distinct().count();
    }

    private Map<Long, String> namesOf(String level, Set<Long> ids) {
        List<Long> present = ids.stream().filter(Objects::nonNull).toList();
        if (present.isEmpty()) {
            return Map.of();
        }
        Map<Long, String> names = new HashMap<>();
        if ("PROJECT".equals(level)) {
            for (ProjectAsset asset : projectAssetRepository.findAllById(present)) {
                names.put(asset.getId(), asset.getName());
            }
        } else if ("MODULE".equals(level)) {
            for (AppSubsystem subsystem : appSubsystemRepository.findAllById(present)) {
                names.put(subsystem.getId(), subsystem.getName());
            }
        } else {
            for (AppSystem system : appSystemRepository.findAllById(present)) {
                names.put(system.getId(), system.getName());
            }
        }
        return names;
    }

    private Map<Long, String> ownersOf(Set<Long> moduleIds) {
        List<Long> present = moduleIds.stream().filter(Objects::nonNull).toList();
        if (present.isEmpty()) {
            return Map.of();
        }
        List<AppSubsystem> modules = appSubsystemRepository.findAllById(present);
        Set<Long> userIds = new HashSet<>();
        for (AppSubsystem module : modules) {
            if (module.getOwnerUserId() != null) {
                userIds.add(module.getOwnerUserId());
            }
        }
        Map<Long, String> users = new HashMap<>();
        if (!userIds.isEmpty()) {
            for (SysUser user : sysUserRepository.findAllById(userIds)) {
                users.put(user.getId(), UserLabels.format(user));
            }
        }
        Map<Long, String> owners = new HashMap<>();
        for (AppSubsystem module : modules) {
            if (module.getOwnerUserId() != null) {
                owners.put(module.getId(), users.get(module.getOwnerUserId()));
            }
        }
        return owners;
    }

    private static String groupName(String level, Long id, Map<Long, String> names) {
        if (id == null) {
            return switch (level) {
                case "PROJECT" -> "未挂项目";
                case "MODULE" -> "未挂模块";
                default -> "未挂系统";
            };
        }
        String name = names.get(id);
        if (name != null && !name.isBlank()) {
            return name;
        }
        String prefix = switch (level) {
            case "PROJECT" -> "项目 ";
            case "MODULE" -> "模块 ";
            default -> "系统 ";
        };
        return prefix + id;
    }

    private Map<String, Object> groupRow(Group group) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("key", group.id == null ? "none" : String.valueOf(group.id));
        row.put("name", group.name);
        row.put("owner", group.owner == null ? "" : group.owner);
        row.put("childCount", group.childCount);
        row.put("closed", group.closed);
        row.put("open", group.open);
        row.put("falsePositive", group.falsePositive);
        row.put("accepted", group.accepted);
        row.put("whitelist", group.whitelist);
        row.put("baseline", group.baseline);
        return row;
    }

    private Map<String, Object> vulnRow(Hit hit) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", hit.id);
        row.put("title", hit.title == null ? "漏洞" : hit.title);
        row.put("ref", hit.ref);
        row.put("bucket", hit.bucket);
        row.put("asideLabel", hit.asideLabel);
        return row;
    }

    private static boolean truth(Object value) {
        return Boolean.TRUE.equals(value);
    }

    private static int count(List<Hit> hits, String bucket) {
        return (int) hits.stream().filter(hit -> bucket.equals(hit.bucket)).count();
    }

    private static String bucket(String status, boolean fp, boolean accepted, boolean white, boolean baseline) {
        if (fp || "FALSE_POSITIVE".equals(status)) {
            return "falsePositive";
        }
        if (accepted || "ACCEPTED".equals(status)) {
            return "accepted";
        }
        if ("CLOSED".equals(status)) {
            return "closed";
        }
        if (white) {
            return "whitelist";
        }
        if (baseline) {
            return "baseline";
        }
        return "open";
    }

    private static String asideLabel(String bucket) {
        return switch (bucket) {
            case "falsePositive" -> "误报";
            case "accepted" -> "风险接受";
            case "whitelist" -> "白名单";
            case "baseline" -> "基线";
            case "closed" -> "已关闭";
            default -> "进行中";
        };
    }

    private static int bucketOrder(String bucket) {
        return switch (bucket) {
            case "open" -> 0;
            case "falsePositive" -> 1;
            case "accepted" -> 2;
            case "whitelist" -> 3;
            case "baseline" -> 4;
            default -> 5;
        };
    }

    private static String refOf(Tuple tuple) {
        for (String field : List.of("cveId", "cnvdId", "cnnvdId", "ghsaId", "vendorVulnId")) {
            String value = blank(tuple.get(field, String.class));
            if (value != null) {
                return value;
            }
        }
        String component = blank(tuple.get("componentName", String.class));
        String version = blank(tuple.get("version", String.class));
        if (component == null) {
            return "-";
        }
        return version == null ? component : component + " " + version;
    }

    private List<Line> parseLines(Object raw) {
        String text;
        if (raw instanceof List<?> list) {
            text = list.stream().map(String::valueOf).reduce((left, right) -> left + "\n" + right).orElse("");
        } else {
            text = raw == null ? "" : String.valueOf(raw);
        }
        List<Line> lines = new ArrayList<>();
        for (String piece : text.split("[\\n,，;；]+")) {
            String line = piece.trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.length() > 256) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "单行条件过长");
            }
            lines.add(parseLine(line));
            if (lines.size() > MAX_LINES) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "一次最多 " + MAX_LINES + " 行");
            }
        }
        return lines;
    }

    private static Line parseLine(String line) {
        String upper = line.toUpperCase(Locale.ROOT);
        if (upper.startsWith("CNNVD-")) {
            return Line.id("cnnvdId", upper);
        }
        if (upper.startsWith("CNVD-")) {
            return Line.id("cnvdId", upper);
        }
        if (upper.startsWith("CVE-")) {
            return Line.id("cveId", upper);
        }
        if (upper.startsWith("GHSA-")) {
            return Line.id("ghsaId", upper);
        }
        String name = line;
        String version = null;
        if (line.contains("@")) {
            int at = line.indexOf('@');
            name = line.substring(0, at).trim();
            version = blank(line.substring(at + 1));
        } else {
            String[] parts = line.split("\\s+");
            if (parts.length >= 2 && parts[parts.length - 1].chars().anyMatch(Character::isDigit)) {
                version = parts[parts.length - 1];
                name = String.join(" ", Arrays.copyOf(parts, parts.length - 1));
            }
        }
        if (name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请填写组件名");
        }
        return Line.component(name, version);
    }

    private static String viewOf(Object raw) {
        String view = raw == null ? "APP" : String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        if (!"APP".equals(view) && !"PROJECT".equals(view)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请选择应用系统或项目");
        }
        return view;
    }

    private static KeyFilter readKey(Map<String, Object> body, String name) {
        if (!body.containsKey(name) || body.get(name) == null || String.valueOf(body.get(name)).isBlank()) {
            return new KeyFilter(false, null);
        }
        String text = String.valueOf(body.get(name)).trim();
        if ("none".equals(text)) {
            return new KeyFilter(true, null);
        }
        try {
            return new KeyFilter(true, Long.valueOf(text));
        } catch (NumberFormatException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "层级参数不正确");
        }
    }

    private static int pageOf(Object raw) {
        if (raw instanceof Number number) {
            return Math.max(0, number.intValue());
        }
        if (raw == null || String.valueOf(raw).isBlank()) {
            return 0;
        }
        try {
            return Math.max(0, Integer.parseInt(String.valueOf(raw).trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static Collection<Long> emptyIds(Set<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return List.of(-1L);
        }
        return ids;
    }

    private static String contains(String value) {
        return "%" + value.toLowerCase(Locale.ROOT)
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_") + "%";
    }

    private static String blank(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    private record Line(String idField, String idValue, String name, String version) {
        static Line id(String field, String value) {
            return new Line(field, value, null, null);
        }

        static Line component(String name, String version) {
            return new Line(null, null, name, version);
        }
    }

    private record KeyFilter(boolean set, Long id) {
    }

    private record Hit(
            long id,
            Long projectId,
            Long systemId,
            Long moduleId,
            String bucket,
            String asideLabel,
            String title,
            String ref
    ) {
    }

    private static final class Group {
        private Long id;
        private String name;
        private String owner;
        private int childCount;
        private int closed;
        private int open;
        private int falsePositive;
        private int accepted;
        private int whitelist;
        private int baseline;
    }
}
