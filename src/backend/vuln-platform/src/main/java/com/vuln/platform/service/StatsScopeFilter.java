package com.vuln.platform.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * 预计算用的数据范围。all 为真时不加范围条件。
 * 资产四类是「或」，来源类型再收一层。空列表不参与「或」。
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class StatsScopeFilter {

    public boolean all;
    public List<Long> projectIds = List.of();
    public List<Long> appSystemIds = List.of();
    public List<Long> appSubsystemIds = List.of();
    public List<Long> orgUnitIds = List.of();
    public List<Long> sourceTypeIds = List.of();

    public static StatsScopeFilter allAccess() {
        StatsScopeFilter f = new StatsScopeFilter();
        f.all = true;
        return f;
    }

    public boolean assetEmpty() {
        return ids(projectIds).isEmpty()
                && ids(appSystemIds).isEmpty()
                && ids(appSubsystemIds).isEmpty()
                && ids(orgUnitIds).isEmpty();
    }

    public static List<Long> ids(List<Long> raw) {
        if (raw == null || raw.isEmpty()) {
            return List.of();
        }
        List<Long> out = new ArrayList<>();
        for (Long id : raw) {
            if (id != null && id > 0) {
                out.add(id);
            }
        }
        return out;
    }
}
