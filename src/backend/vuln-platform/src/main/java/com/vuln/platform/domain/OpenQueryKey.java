package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

/** 开放查询密钥。明文不入库，只留 SHA-256 和前缀。 */
@Getter
@Setter
@Entity
@Table(name = "open_query_key")
public class OpenQueryKey {

    public static final String BIND_USER = "USER";
    public static final String BIND_INTEGRATION = "INTEGRATION";
    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 128)
    private String name;

    @Column(name = "key_prefix", nullable = false, length = 16)
    private String keyPrefix;

    @Column(name = "key_hash", nullable = false, length = 64, unique = true)
    private String keyHash;

    @Column(name = "bind_type", nullable = false, length = 16)
    private String bindType;

    @Column(name = "user_id")
    private Long userId;

    @Column(name = "integration_id")
    private Long integrationId;

    /** 对接系统勾了「全部」时为真。账号密钥忽略此列。 */
    @Column(name = "scope_all", nullable = false)
    private boolean scopeAll;

    @Column(nullable = false, length = 16)
    private String status = STATUS_ACTIVE;

    @Column(name = "issued_at", nullable = false)
    private OffsetDateTime issuedAt;

    @Column(name = "issued_by")
    private Long issuedBy;

    @Column(name = "disabled_at")
    private OffsetDateTime disabledAt;
}
