package com.vuln.platform.web.dto;

import lombok.Builder;
import lombok.Getter;

@Getter
@Builder
public class SyncPullResponseDto {
    private Long scanTaskId;
    private Long syncJobId;
    private int rawUpserted;
    private int inserted;
    private int updated;
    private int skipped;
    private int rejected;
    private int autoClosed;
    private String gateResult;
    private String gateReason;
    /** true：已异步提交扫描任务，结果需在任务列表查看 */
    private Boolean asyncAccepted;
    private String status;
    private String message;
}
