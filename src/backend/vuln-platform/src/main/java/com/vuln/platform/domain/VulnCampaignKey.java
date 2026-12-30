package com.vuln.platform.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@Entity
@Table(name = "vuln_campaign_key")
public class VulnCampaignKey {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "campaign_id", nullable = false)
    private Long campaignId;

    @Column(name = "group_type", nullable = false, length = 32)
    private String groupType;

    @Column(name = "group_key", nullable = false, length = 512)
    private String groupKey;

    @Column(name = "component_name", length = 256)
    private String componentName;

    @Column(name = "fixed_version", length = 128)
    private String fixedVersion;
}
