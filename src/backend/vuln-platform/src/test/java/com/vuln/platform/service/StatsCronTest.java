package com.vuln.platform.service;

import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class StatsCronTest {

    @Test
    void pageErrorDropsExecutedSql() {
        String raw = "JDBC exception executing SQL [WITH scanned AS MATERIALIZED (SELECT id FROM vulnerability), "
                + "cleared AS (DELETE FROM vuln_list_page_start), "
                + "ins AS (INSERT INTO vuln_list_page_start (page_no) SELECT 1)] "
                + "[ERROR: duplicate key value violates unique constraint \"vuln_list_page_start_pkey\" "
                + "Detail: Key (page_no)=(1) already exists.] [n/a]";
        String shown = StatsPageError.forPage(raw);
        assertEquals("页起点没写上。第 1 页已经有记录。", shown);
        org.junit.jupiter.api.Assertions.assertFalse(shown.contains("SELECT"));
        org.junit.jupiter.api.Assertions.assertFalse(shown.contains("INSERT"));
    }

    @Test
    void acceptsOffsetSchedules() {
        assertEquals("0 8/15 * * * *", StatsCron.check("0 8/15 * * * *", "态势整包"));
        assertEquals("0 1/5 * * * *", StatsCron.check("  0 1/5 * * * *  ", "列表全库条数"));
    }

    @Test
    void rejectsBlankShortAndDense() {
        assertThrows(ResponseStatusException.class, () -> StatsCron.check("  ", "态势整包"));
        assertThrows(ResponseStatusException.class, () -> StatsCron.check("0 8/15 * * *", "态势整包"));
        assertThrows(ResponseStatusException.class, () -> StatsCron.check("* * * * * *", "列表全库条数"));
        assertThrows(ResponseStatusException.class, () -> StatsCron.check("*/1 * * * * *", "列表全库条数"));
    }
}
