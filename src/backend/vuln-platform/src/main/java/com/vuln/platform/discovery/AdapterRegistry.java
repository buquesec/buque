package com.vuln.platform.discovery;

import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

@Component
public class AdapterRegistry {

    private final Map<String, ToolAdapter> adapters;

    public AdapterRegistry(List<ToolAdapter> adapterList) {
        this.adapters = adapterList.stream()
                .collect(Collectors.toMap(ToolAdapter::adapterCode, Function.identity()));
    }

    public ToolAdapter require(String adapterCode) {
        ToolAdapter adapter = adapters.get(adapterCode);
        if (adapter == null) {
            throw new IllegalArgumentException("unknown adapter: " + adapterCode);
        }
        return adapter;
    }
}
