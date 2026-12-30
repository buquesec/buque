package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.Objects;

@Getter
@Setter
@Entity
@Table(name = "project_app_system")
@IdClass(ProjectAppSystem.Pk.class)
public class ProjectAppSystem {

    @Id
    @Column(name = "project_id")
    private Long projectId;

    @Id
    @Column(name = "app_system_id")
    private Long appSystemId;

    @Getter
    @Setter
    public static class Pk implements Serializable {
        private Long projectId;
        private Long appSystemId;

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Pk pk)) return false;
            return Objects.equals(projectId, pk.projectId) && Objects.equals(appSystemId, pk.appSystemId);
        }

        @Override
        public int hashCode() {
            return Objects.hash(projectId, appSystemId);
        }
    }
}
