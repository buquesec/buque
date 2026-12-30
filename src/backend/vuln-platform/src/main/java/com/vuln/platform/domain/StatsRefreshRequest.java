package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.time.OffsetDateTime;
import java.util.Objects;

@Getter
@Setter
@Entity
@Table(name = "stats_refresh_request")
@IdClass(StatsRefreshRequest.Key.class)
public class StatsRefreshRequest {

    @Id
    @Column(name = "scope_key", length = 80)
    private String scopeKey;

    @Id
    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "scope_json", columnDefinition = "text")
    private String scopeJson;

    @Column(name = "requested_at", nullable = false)
    private OffsetDateTime requestedAt;

    @Getter
    @Setter
    public static class Key implements Serializable {
        private String scopeKey;
        private Long projectId;

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Key key)) {
                return false;
            }
            return Objects.equals(scopeKey, key.scopeKey) && Objects.equals(projectId, key.projectId);
        }

        @Override
        public int hashCode() {
            return Objects.hash(scopeKey, projectId);
        }
    }
}
