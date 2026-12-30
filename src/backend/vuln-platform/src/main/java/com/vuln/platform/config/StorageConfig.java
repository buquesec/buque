package com.vuln.platform.config;

import com.vuln.platform.storage.MemoryObjectStore;
import com.vuln.platform.storage.ObjectStore;
import com.vuln.platform.storage.S3ObjectStore;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class StorageConfig {

    @Bean
    public ObjectStore objectStore(
            @Value("${vuln.storage.s3.endpoint:}") String endpoint,
            @Value("${vuln.storage.s3.bucket:buque}") String bucket,
            @Value("${vuln.storage.s3.access-key:}") String accessKey,
            @Value("${vuln.storage.s3.secret-key:}") String secretKey,
            @Value("${vuln.storage.s3.region:us-east-1}") String region) {
        if (endpoint == null || endpoint.isBlank()) {
            // 没配端点时单测和未升级环境仍走本机目录。发行编排会注入端点。
            return new MemoryObjectStore();
        }
        return new S3ObjectStore(endpoint, bucket, accessKey, secretKey, region);
    }
}
