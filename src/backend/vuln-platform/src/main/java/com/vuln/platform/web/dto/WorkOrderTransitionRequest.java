package com.vuln.platform.web.dto;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class WorkOrderTransitionRequest {
    private String toStage;
    private String remark;
    private java.util.List<WorkOrderItemOutcomesRequest.ItemOutcome> itemOutcomes;
}
