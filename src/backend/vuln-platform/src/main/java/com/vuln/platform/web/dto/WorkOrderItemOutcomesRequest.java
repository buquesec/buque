package com.vuln.platform.web.dto;

import lombok.Getter;
import lombok.Setter;

import java.util.List;

@Getter
@Setter
public class WorkOrderItemOutcomesRequest {
    private List<ItemOutcome> items;
    private String remark;

    @Getter
    @Setter
    public static class ItemOutcome {
        private Long itemId;
        private String outcome;
    }
}
