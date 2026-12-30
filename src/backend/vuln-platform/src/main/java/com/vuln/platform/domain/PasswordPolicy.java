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
@Table(name = "password_policy")
public class PasswordPolicy {

    @Id
    private Long id;

    @Column(name = "min_length", nullable = false)
    private int minLength = 8;

    @Column(name = "require_upper", nullable = false)
    private boolean requireUpper = true;

    @Column(name = "require_lower", nullable = false)
    private boolean requireLower = true;

    @Column(name = "require_digit", nullable = false)
    private boolean requireDigit = true;

    @Column(name = "require_special", nullable = false)
    private boolean requireSpecial = true;

    @Column(name = "idle_timeout_minutes", nullable = false)
    private int idleTimeoutMinutes = 30;

    @Column(name = "max_lifetime_minutes", nullable = false)
    private int maxLifetimeMinutes = 480;

    @Column(name = "password_expire_days", nullable = false)
    private int passwordExpireDays = 0;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}
