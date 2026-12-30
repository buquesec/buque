package com.vuln.platform.repository;

import com.vuln.platform.domain.PlatformUpdatePack;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface PlatformUpdatePackRepository extends JpaRepository<PlatformUpdatePack, Long> {

    List<PlatformUpdatePack> findAllByOrderByCreatedAtDesc();

    Optional<PlatformUpdatePack> findFirstByStatusOrderByUpdatedAtDesc(String status);
}
