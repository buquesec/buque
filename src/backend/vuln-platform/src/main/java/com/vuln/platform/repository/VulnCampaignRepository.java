package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnCampaign;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface VulnCampaignRepository extends JpaRepository<VulnCampaign, Long> {

    Page<VulnCampaign> findAllByOrderByCreatedAtDesc(Pageable pageable);
}
