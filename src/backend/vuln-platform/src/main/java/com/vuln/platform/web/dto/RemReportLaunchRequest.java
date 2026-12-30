package com.vuln.platform.web.dto;

import lombok.Getter;
import lombok.Setter;

import java.util.List;
import java.util.Map;

@Getter
@Setter
public class RemReportLaunchRequest {
    /** SELECTION | FILTER */
    private String mode;
    private List<Long> ids;
    private Map<String, Object> filter;
    private String remark;
    /** 工单名称；空则按系统模块 + 条数生成 */
    private String title;
}
