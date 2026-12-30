package com.vuln.platform.service;

import com.vuln.platform.domain.SourceType;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceTypeServiceTest {

    @Test
    void resolveByConfiguredCodeOrName() {
        SourceType sast = type(1L, "SAST", "SAST", 10);
        SourceType sca = type(2L, "SCA", "SCA", 20);
        SourceType pentest = type(3L, "PENTEST", "渗透测试", 30);
        SourceType dast = type(4L, "DAST", "Web扫描", 40);
        List<SourceType> catalog = List.of(sast, sca, pentest, dast);

        assertEquals("SCA", SourceTypeService.resolveIn(catalog, "SCA", true).orElseThrow().getCode());
        assertEquals("PENTEST", SourceTypeService.resolveIn(catalog, "渗透测试", true).orElseThrow().getCode());
        assertEquals("DAST", SourceTypeService.resolveIn(catalog, "web扫描", true).orElseThrow().getCode());
        assertEquals("DAST", SourceTypeService.resolveIn(catalog, "WEB 扫描", true).orElseThrow().getCode());
        assertTrue(SourceTypeService.resolveIn(catalog, "漏扫", true).isEmpty());
        assertTrue(SourceTypeService.resolveIn(catalog, "HIDS", true).isEmpty());
    }

    @Test
    void disabledTypesSkippedWhenRequired() {
        SourceType iast = type(5L, "IAST", "IAST", 15);
        iast.setEnabled(false);
        List<SourceType> catalog = List.of(iast);
        assertTrue(SourceTypeService.resolveIn(catalog, "IAST", true).isEmpty());
        assertEquals("IAST", SourceTypeService.resolveIn(catalog, "IAST", false).orElseThrow().getCode());
    }

    private static SourceType type(Long id, String code, String name, int sort) {
        SourceType st = new SourceType();
        st.setId(id);
        st.setCode(code);
        st.setName(name);
        st.setSortOrder(sort);
        st.setEnabled(true);
        st.setBuiltIn(true);
        return st;
    }
}
