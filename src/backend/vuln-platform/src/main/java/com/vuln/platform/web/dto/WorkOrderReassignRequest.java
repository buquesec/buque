package com.vuln.platform.web.dto;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class WorkOrderReassignRequest {
    private Long assigneeId;
    private String remark;
}
