package com.vuln.platform.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vuln.platform.domain.Vulnerability;
import com.vuln.platform.domain.VulnListCount;
import com.vuln.platform.domain.VulnListPageStart;
import com.vuln.platform.repository.VulnListCountRepository;
import com.vuln.platform.repository.VulnListPageStartRepository;
import com.vuln.platform.service.DataScopeService.EffectiveScope;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VulnListReadServiceTest {

    @Mock
    VulnQueryService vulnQueryService;
    @Mock
    VulnListLabelService vulnListLabelService;
    @Mock
    VulnListCountRepository listCountRepository;
    @Mock
    VulnListPageStartRepository pageStartRepository;

    VulnListReadService service;

    @BeforeEach
    void setUp() {
        service = new VulnListReadService(
                vulnQueryService, vulnListLabelService, listCountRepository, pageStartRepository, new ObjectMapper());
        lenient().when(vulnQueryService.findContent(any(), any(), any(), any())).thenReturn(List.of());
    }

    @Test
    void plainAllUsesSnapshotNotALiveCount() {
        VulnListCount row = new VulnListCount();
        row.setScopeKey("ALL");
        row.setTotalCount(5_000_042L);
        row.setComputedAt(OffsetDateTime.parse("2026-12-17T12:00:00Z"));
        row.setPlanCron("0 1/5 * * * *");
        when(listCountRepository.findById("ALL")).thenReturn(Optional.of(row));

        Map<String, Object> body = service.page(EffectiveScope.allAccess(), "", List.of(), PageRequest.of(0, 20));

        assertEquals(true, body.get("totalKnown"));
        assertEquals(5_000_042L, body.get("totalElements"));
        verify(vulnQueryService, never()).countWithin(any(), any(), any(), anyInt());
    }

    @Test
    void deepPageWithoutAnchorDoesNotScan() {
        when(listCountRepository.findById("ALL")).thenReturn(Optional.of(global()));
        when(pageStartRepository.findById(250002)).thenReturn(Optional.empty());

        Map<String, Object> body = service.page(EffectiveScope.allAccess(), "", List.of(), deepPage(250002));

        assertEquals(VulnListReadService.PAGE_PREPARING, body.get("pageMessage"));
        assertEquals(5_000_042L, body.get("totalElements"));
        verify(vulnQueryService, never()).findContent(any(), any(), any(), any());
        verify(vulnQueryService, never()).findContentFromEnd(any(), any(), any(), any(Long.class), anyInt());
    }

    @Test
    void deepPageReadsFromAnchor() {
        when(listCountRepository.findById("ALL")).thenReturn(Optional.of(global()));
        VulnListPageStart start = new VulnListPageStart();
        start.setPageNo(1);
        start.setUpdatedAt(OffsetDateTime.parse("2026-12-17T12:00:00Z"));
        start.setVulnId(21L);
        when(pageStartRepository.findById(1)).thenReturn(Optional.of(start));
        when(vulnQueryService.findFromAnchor(start.getUpdatedAt(), 21L, 20)).thenReturn(List.of(new Vulnerability()));

        Map<String, Object> body = service.page(EffectiveScope.allAccess(), "", List.of(), deepPage(1));

        assertEquals(1, ((List<?>) body.get("content")).size());
        assertFalse(body.containsKey("pageMessage"));
        verify(vulnQueryService, never()).findContent(any(), any(), any(), any());
    }

    private static PageRequest deepPage(int page) {
        Sort sort = Sort.by(Sort.Direction.DESC, "updatedAt").and(Sort.by(Sort.Direction.DESC, "id"));
        return PageRequest.of(page, 20, sort);
    }

    @Test
    void endWindowKeepsTheFirstHalfOnTheForwardScan() {
        assertNull(VulnListReadService.endWindow(5_000_042L, 0, 20, true));
        assertArrayEquals(new long[] {0L, 2L}, VulnListReadService.endWindow(5_000_042L, 5_000_040L, 20, true));
        assertArrayEquals(new long[] {2L, 20L}, VulnListReadService.endWindow(5_000_042L, 5_000_020L, 20, true));
    }

    @Test
    void narrowedScopeDoesNotBorrowTheGlobalTotal() {
        when(listCountRepository.findById(anyString())).thenAnswer(inv -> {
            String key = inv.getArgument(0);
            return "ALL".equals(key) ? Optional.of(global()) : Optional.empty();
        });

        EffectiveScope scope = new EffectiveScope(false, Set.of(), Set.of(7L), Set.of(), Set.of(), Set.of());
        Map<String, Object> body = service.page(scope, null, List.of(), PageRequest.of(0, 20));

        assertFalse((Boolean) body.get("totalKnown"));
        assertEquals(0L, body.get("totalElements"));
        ArgumentCaptor<VulnListCount> saved = ArgumentCaptor.forClass(VulnListCount.class);
        verify(listCountRepository).save(saved.capture());
        assertEquals(-1L, saved.getValue().getTotalCount());
        assertFalse("ALL".equals(saved.getValue().getScopeKey()));
        verify(vulnQueryService, never()).countWithin(any(), any(), any(), anyInt());
    }

    private static VulnListCount global() {
        VulnListCount row = new VulnListCount();
        row.setScopeKey("ALL");
        row.setTotalCount(5_000_042L);
        row.setComputedAt(OffsetDateTime.parse("2026-12-17T12:00:00Z"));
        row.setPlanCron("0 1/5 * * * *");
        return row;
    }
}
