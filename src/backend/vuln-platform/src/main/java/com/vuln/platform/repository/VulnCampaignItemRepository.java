package com.vuln.platform.repository;

import com.vuln.platform.domain.VulnCampaignItem;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;

public interface VulnCampaignItemRepository extends JpaRepository<VulnCampaignItem, Long> {

    List<VulnCampaignItem> findByCampaignIdOrderByIdAsc(Long campaignId);

    java.util.Optional<VulnCampaignItem> findByCampaignIdAndVulnerabilityId(Long campaignId, Long vulnerabilityId);

    @Query("""
            select i.vulnerabilityId from VulnCampaignItem i, VulnCampaign c
            where i.campaignId = c.id and c.status = 'OPEN' and i.vulnerabilityId in :ids
            """)
    List<Long> findVulnIdsInOpenCampaign(@Param("ids") Collection<Long> ids);

    @Query("""
            select i.vulnerabilityId, c.deadline from VulnCampaignItem i, VulnCampaign c
            where i.campaignId = c.id and c.status = 'OPEN' and i.vulnerabilityId in :ids
            """)
    List<Object[]> findOpenCampaignDeadlines(@Param("ids") Collection<Long> ids);
}
