package com.vuln.platform.service;

import com.vuln.platform.domain.UserPref;
import com.vuln.platform.repository.UserPrefRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
public class UserPrefService {

    public static final String VULN_LIST_COLUMNS = "vuln.list.columns";
    public static final String REGULATORY_EXPORT_COLUMNS = "regulatory.export.columns";

    private static final Set<String> ALLOWED_KEYS = Set.of(VULN_LIST_COLUMNS, REGULATORY_EXPORT_COLUMNS);
    private static final Pattern KEY_ITEM = Pattern.compile("^[A-Za-z][A-Za-z0-9_.]{0,79}$");
    private static final int MAX_KEYS = 80;

    private final UserPrefRepository repository;

    @Transactional(readOnly = true)
    public Map<String, Object> get(Long userId, String key) {
        String prefKey = requireAllowedKey(key);
        Map<String, Object> value = repository.findByUserIdAndPrefKey(userId, prefKey)
                .map(UserPref::getPrefValue)
                .orElseGet(Map::of);
        if (value == null) {
            value = Map.of();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", prefKey);
        out.put("value", value);
        return out;
    }

    @Transactional
    public Map<String, Object> put(Long userId, String key, Map<String, Object> body) {
        String prefKey = requireAllowedKey(key);
        if (body == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "请求体不能为空");
        }
        Map<String, Object> value = normalizeValue(prefKey, body);
        UserPref pref = repository.findByUserIdAndPrefKey(userId, prefKey).orElseGet(UserPref::new);
        pref.setUserId(userId);
        pref.setPrefKey(prefKey);
        pref.setPrefValue(value);
        pref.setUpdatedAt(OffsetDateTime.now());
        repository.save(pref);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", prefKey);
        out.put("value", value);
        return out;
    }

    @Transactional
    public void delete(Long userId, String key) {
        String prefKey = requireAllowedKey(key);
        repository.deleteByUserIdAndPrefKey(userId, prefKey);
    }

    private static String requireAllowedKey(String key) {
        if (key == null || key.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "偏好标识不能为空");
        }
        String trimmed = key.trim();
        if (!ALLOWED_KEYS.contains(trimmed)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不支持的偏好标识");
        }
        return trimmed;
    }

    private static Map<String, Object> normalizeValue(String prefKey, Map<String, Object> body) {
        if (VULN_LIST_COLUMNS.equals(prefKey)) {
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("keys", stringKeys(body.get("keys")));
            Object ver = body.get("layoutVersion");
            int version = ver instanceof Number number ? number.intValue() : 0;
            if (version > 0) {
                value.put("layoutVersion", Math.min(version, 1));
            }
            return value;
        }
        if (REGULATORY_EXPORT_COLUMNS.equals(prefKey)) {
            Map<String, Object> value = new LinkedHashMap<>();
            value.put("catalogKeys", stringKeys(body.get("catalogKeys")));
            value.put("hitKeys", stringKeys(body.get("hitKeys")));
            return value;
        }
        return new LinkedHashMap<>(body);
    }

    private static List<String> stringKeys(Object raw) {
        if (!(raw instanceof List<?> list)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "keys 须为字符串数组");
        }
        LinkedHashSet<String> keys = new LinkedHashSet<>();
        for (Object item : list) {
            if (item == null) {
                continue;
            }
            String s = String.valueOf(item).trim();
            if (s.isEmpty()) {
                continue;
            }
            if (!KEY_ITEM.matcher(s).matches()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "列标识无效：" + s);
            }
            keys.add(s);
            if (keys.size() > MAX_KEYS) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "列数量超出限制");
            }
        }
        return new ArrayList<>(keys);
    }
}
