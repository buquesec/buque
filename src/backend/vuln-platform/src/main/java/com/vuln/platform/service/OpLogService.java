package com.vuln.platform.service;

import com.vuln.platform.domain.OpLog;
import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.OpLogRepository;
import jakarta.persistence.criteria.Predicate;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;

@Service
@RequiredArgsConstructor
public class OpLogService {

    public static final String CAT_AUTH = "AUTH";
    public static final String CAT_ORG = "ORG";
    public static final String CAT_USER = "USER";
    public static final String CAT_ROLE = "ROLE";
    public static final String CAT_VULN = "VULN";
    public static final String CAT_ASSET = "ASSET";
    public static final String CAT_SYSTEM = "SYSTEM";

    public static final String LVL_INFO = "INFO";
    public static final String LVL_WARN = "WARN";
    public static final String LVL_ERROR = "ERROR";
    public static final String LVL_CRITICAL = "CRITICAL";

    private final OpLogRepository opLogRepository;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(
            String category,
            String level,
            String action,
            String title,
            String detail,
            boolean success,
            SysUser operator,
            String usernameFallback,
            HttpServletRequest request) {
        OpLog log = new OpLog();
        log.setCategory(category);
        log.setLevel(level);
        log.setAction(action);
        log.setTitle(title);
        log.setDetail(detail);
        log.setSuccess(success);
        if (operator != null) {
            log.setOperatorId(operator.getId());
            log.setOperatorUsername(com.vuln.platform.util.UserLabels.format(operator));
        } else if (usernameFallback != null && !usernameFallback.isBlank()) {
            log.setOperatorUsername(usernameFallback.trim());
        }
        log.setClientIp(clientIp(request));
        log.setCreatedAt(OffsetDateTime.now());
        opLogRepository.save(log);
    }

    public void info(String category, String action, String title, String detail, SysUser op, HttpServletRequest req) {
        record(category, LVL_INFO, action, title, detail, true, op, null, req);
    }

    public void warn(String category, String action, String title, String detail, SysUser op, HttpServletRequest req) {
        record(category, LVL_WARN, action, title, detail, true, op, null, req);
    }

    public void error(
            String category,
            String action,
            String title,
            String detail,
            String username,
            HttpServletRequest req) {
        record(category, LVL_ERROR, action, title, detail, false, null, username, req);
    }

    public Page<OpLog> search(
            String category,
            String level,
            String action,
            String keyword,
            OffsetDateTime from,
            OffsetDateTime to,
            Pageable pageable) {
        String cat = blankToNull(category);
        String lvl = blankToNull(level);
        String act = blankToNull(action);
        String kw = blankToNull(keyword);

        Specification<OpLog> spec = (root, query, cb) -> {
            List<Predicate> preds = new ArrayList<>();
            if (cat != null) {
                preds.add(cb.equal(root.get("category"), cat));
            }
            if (lvl != null) {
                preds.add(cb.equal(root.get("level"), lvl));
            }
            if (act != null) {
                preds.add(cb.equal(root.get("action"), act));
            }
            if (kw != null) {
                String pattern = "%" + kw + "%";
                preds.add(cb.or(
                        cb.like(root.get("title"), pattern),
                        cb.like(root.get("detail"), pattern),
                        cb.like(root.get("operatorUsername"), pattern)));
            }
            if (from != null) {
                preds.add(cb.greaterThanOrEqualTo(root.get("createdAt"), from));
            }
            if (to != null) {
                preds.add(cb.lessThanOrEqualTo(root.get("createdAt"), to));
            }
            return cb.and(preds.toArray(Predicate[]::new));
        };
        return opLogRepository.findAll(spec, pageable);
    }

    /** Logs tied to one vulnerability (detail contains vulnId=… or legacy id=…). */
    public Page<OpLog> searchByVulnId(long vulnId, Pageable pageable) {
        Specification<OpLog> spec = (root, query, cb) -> cb.and(
                cb.equal(root.get("category"), CAT_VULN),
                cb.or(
                        cb.like(root.get("detail"), "%vulnId=" + vulnId + ",%"),
                        cb.like(root.get("detail"), "%vulnId=" + vulnId),
                        cb.like(root.get("detail"), "id=" + vulnId + ",%")));
        return opLogRepository.findAll(spec, pageable);
    }

    public static String clientIp(HttpServletRequest request) {
        if (request == null) return null;
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
