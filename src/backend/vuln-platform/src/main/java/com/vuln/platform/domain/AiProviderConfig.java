package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "ai_provider_config")
public class AiProviderConfig {

    @Id
    private Long id;

    @Column(nullable = false)
    private boolean enabled;

    @Column(name = "base_url", nullable = false, length = 512)
    private String baseUrl = "";

    @Column(name = "api_key", nullable = false, columnDefinition = "TEXT")
    private String apiKey = "";

    @Column(nullable = false, length = 128)
    private String model = "gpt-4o-mini";

    /** BEARER = Authorization: Bearer; API_KEY = api-key header (Azure / some gateways). */
    @Column(name = "auth_type", nullable = false, length = 32)
    private String authType = "BEARER";

    /** Optional JSON object of extra HTTP headers for an API gateway. */
    @Column(name = "extra_headers", nullable = false, columnDefinition = "TEXT")
    private String extraHeaders = "";

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
