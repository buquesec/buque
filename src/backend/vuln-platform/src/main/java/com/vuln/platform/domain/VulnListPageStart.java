package com.vuln.platform.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.OffsetDateTime;

/** 全库未删除漏洞按更新时间倒序、每页 20 条的起点。不是某个数据范围的顺序。 */
@Getter
@Setter
@Entity
@Table(name = "vuln_list_page_start")
public class VulnListPageStart {

    @Id
    @Column(name = "page_no")
    private int pageNo;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

    @Column(name = "vuln_id", nullable = false)
    private long vulnId;
}
