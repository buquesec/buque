package com.vuln.platform.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.service.DataScopeService.EffectiveScope;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

public final class StatsScopeKeys {

    private StatsScopeKeys() {
    }

    public static String key(EffectiveScope scope) {
        if (scope.all()) {
            return "ALL";
        }
        String canon = join(scope.projectIds()) + "|" + join(scope.appSystemIds()) + "|"
                + join(scope.appSubsystemIds()) + "|" + join(scope.orgUnitIds()) + "|"
                + join(scope.sourceTypeIds());
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canon.getBytes(StandardCharsets.UTF_8));
            return "S:" + HexFormat.of().formatHex(digest).substring(0, 32);
        } catch (Exception ex) {
            return "S:" + Integer.toHexString(canon.hashCode());
        }
    }

    public static StatsScopeFilter filter(EffectiveScope scope) {
        if (scope.all()) {
            return StatsScopeFilter.allAccess();
        }
        StatsScopeFilter f = new StatsScopeFilter();
        f.all = false;
        f.projectIds = copy(scope.projectIds());
        f.appSystemIds = copy(scope.appSystemIds());
        f.appSubsystemIds = copy(scope.appSubsystemIds());
        f.orgUnitIds = copy(scope.orgUnitIds());
        f.sourceTypeIds = copy(scope.sourceTypeIds());
        return f;
    }

    public static String json(ObjectMapper mapper, StatsScopeFilter filter) {
        try {
            return mapper.writeValueAsString(filter);
        } catch (Exception ex) {
            return "{}";
        }
    }

    private static String join(Set<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return "";
        }
        return new TreeSet<>(ids).toString();
    }

    private static List<Long> copy(Set<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return List.of();
        }
        return new ArrayList<>(new TreeSet<>(ids));
    }
}
