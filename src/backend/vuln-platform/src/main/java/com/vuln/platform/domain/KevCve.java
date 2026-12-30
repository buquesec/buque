package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDate;
import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "kev_cve")
public class KevCve {

    @Id
    @Column(name = "cve_id", length = 32)
    private String cveId;

    @Column(name = "vuln_name", length = 512)
    private String vulnName;

    @Column(name = "date_added")
    private LocalDate dateAdded;

    @Column(name = "synced_at", nullable = false)
    private OffsetDateTime syncedAt;
}
