package com.vuln.platform.repository;

import com.vuln.platform.domain.ProjectAppSystem;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;

public interface ProjectAppSystemRepository extends JpaRepository<ProjectAppSystem, ProjectAppSystem.Pk> {

    List<ProjectAppSystem> findByProjectId(Long projectId);

    List<ProjectAppSystem> findByAppSystemIdIn(Collection<Long> appSystemIds);

    void deleteByProjectId(Long projectId);
}
