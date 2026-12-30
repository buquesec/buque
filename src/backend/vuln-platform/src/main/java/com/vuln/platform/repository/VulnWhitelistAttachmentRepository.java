package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnWhitelistAttachment;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface VulnWhitelistAttachmentRepository extends JpaRepository<VulnWhitelistAttachment, Long> {
    List<VulnWhitelistAttachment> findByWhitelistRuleIdOrderByIdAsc(Long whitelistRuleId);

    long countByWhitelistRuleId(Long whitelistRuleId);
}
