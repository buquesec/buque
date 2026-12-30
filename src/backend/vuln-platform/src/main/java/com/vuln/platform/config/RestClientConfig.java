package com.vuln.platform.config;

import com.vuln.platform.discovery.ToolHttpLogInterceptor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

@Configuration
public class RestClientConfig {

    @Bean
    public RestClient.Builder restClientBuilder(ToolHttpLogInterceptor toolHttpLogInterceptor) {
        return RestClient.builder().requestInterceptor(toolHttpLogInterceptor);
    }
}
