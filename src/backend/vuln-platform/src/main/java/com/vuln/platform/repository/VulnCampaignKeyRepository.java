package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnCampaignKey;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;

public interface VulnCampaignKeyRepository extends JpaRepository<VulnCampaignKey, Long> {

    List<VulnCampaignKey> findByCampaignIdOrderByIdAsc(Long campaignId);

    List<VulnCampaignKey> findByCampaignIdInOrderByIdAsc(Collection<Long> campaignIds);
}
