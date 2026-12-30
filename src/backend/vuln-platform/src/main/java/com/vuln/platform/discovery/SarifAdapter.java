package com.vuln.platform.discovery;

import com.vuln.platform.domain.ToolInstance;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 通用 SARIF 文件适配器（Semgrep / Trivy / CodeQL 等 CI 产出）。
 */
@Component
@RequiredArgsConstructor
public class SarifAdapter implements ToolAdapter {

    private final SarifParser sarifParser;

    @Override
    public String adapterCode() {
        return "sarif";
    }

    @Override
    public String supportedSourceType() {
        return "SAST";
    }

    @Override
    public void validateConnection(ToolInstance instance) {
        // 文件导入型：无需远程连接
    }

    @Override
    public PullResult pull(ToolInstance instance, List<Map<String, Object>> suppliedPayloads) {
        if (suppliedPayloads != null && !suppliedPayloads.isEmpty()) {
            return new PullResult(new ArrayList<>(suppliedPayloads), null);
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                "SARIF 适配器请使用文件导入或在请求中提供 payloads");
    }

    @Override
    public PullResult parseFile(ToolInstance instance, byte[] content, String formatHint) {
        return new PullResult(sarifParser.parse(content), null);
    }
}
