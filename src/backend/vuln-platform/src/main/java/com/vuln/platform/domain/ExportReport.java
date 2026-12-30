package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

@Getter
@Setter
@Entity
@Table(name = "export_report")
public class ExportReport {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "report_no", nullable = false, unique = true, length = 64)
    private String reportNo;

    @Column(name = "report_type", nullable = false, length = 32)
    private String reportType;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(nullable = false, length = 32)
    private String status = "READY";

    @Column(name = "file_rel_path", nullable = false, length = 512)
    private String fileRelPath;

    @Column(name = "download_name", nullable = false, length = 256)
    private String downloadName;

    @Column(name = "item_count", nullable = false)
    private int itemCount;

    @Column(name = "source_mode", length = 32)
    private String sourceMode;

    @Column(name = "source_id")
    private Long sourceId;

    @Column(name = "source_ref", length = 128)
    private String sourceRef;

    @Column(name = "created_by")
    private Long createdBy;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;
}
