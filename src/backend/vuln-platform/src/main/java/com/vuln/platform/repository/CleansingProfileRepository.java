package com.vuln.platform.repository;

import com.vuln.platform.domain.CleansingProfile;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CleansingProfileRepository extends JpaRepository<CleansingProfile, Long> {
    java.util.Optional<CleansingProfile> findByCode(String code);
}
