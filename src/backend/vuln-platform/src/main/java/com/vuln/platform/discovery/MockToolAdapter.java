package com.vuln.platform.discovery;

import com.vuln.platform.domain.ToolInstance;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
public class MockToolAdapter implements ToolAdapter {

    @Override
    public String adapterCode() {
        return "mock";
    }

    @Override
    public void validateConnection(ToolInstance instance) {
        // always ok
    }

    @Override
    public PullResult pull(ToolInstance instance, List<Map<String, Object>> suppliedPayloads) {
        if (suppliedPayloads != null && !suppliedPayloads.isEmpty()) {
            return new PullResult(new ArrayList<>(suppliedPayloads), null);
        }
        List<Map<String, Object>> demo = List.of(
                Map.of(
                        "key", "mock-issue-1",
                        "message", "Mock SQL Injection",
                        "severity", "HIGH",
                        "rule", "MOCK-SQL-01",
                        "component", "com.demo.TransferService",
                        "type", "VULNERABILITY",
                        "projectAssetId", 1,
                        "appSystemId", 1,
                        "appSubsystemId", 1
                )
        );
        return new PullResult(demo, null);
    }
}
