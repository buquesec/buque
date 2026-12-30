package com.vuln.platform.repository;

import com.vuln.platform.domain.WorkOrder;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface WorkOrderRepository extends JpaRepository<WorkOrder, Long> {

    Optional<WorkOrder> findFirstByVulnerabilityIdAndStatus(Long vulnerabilityId, String status);

    @Query(value = """
            SELECT w.* FROM work_order w
            JOIN work_order_item i ON i.work_order_id = w.id
            WHERE i.vulnerability_id = :vulnerabilityId
              AND i.active = TRUE
              AND w.status = 'ACTIVE'
            ORDER BY w.id
            LIMIT 1
            """, nativeQuery = true)
    Optional<WorkOrder> findActiveByItemVulnerabilityId(@Param("vulnerabilityId") Long vulnerabilityId);

    Optional<WorkOrder> findFirstByRemediationReportIdOrderByIdAsc(Long remediationReportId);

    Page<WorkOrder> findByAssigneeIdAndStatusOrderByUpdatedAtDesc(Long assigneeId, String status, Pageable pageable);

    List<WorkOrder> findByStatusAndSuspendedTrueOrderByUpdatedAtDesc(String status);

    Page<WorkOrder> findByCreatedByOrderByUpdatedAtDesc(Long createdBy, Pageable pageable);

    Page<WorkOrder> findByStatusOrderByUpdatedAtDesc(String status, Pageable pageable);

    List<WorkOrder> findByStatusAndCreatedAtBeforeOrderByUpdatedAtDesc(String status, java.time.OffsetDateTime createdAt);

    List<WorkOrder> findByRemediationReportIdOrderByIdAsc(Long reportId);

    @Query("""
            select w from WorkOrder w
            where w.status = 'ACTIVE'
               or (w.closedAt is not null and w.closedAt >= :since)
            """)
    List<WorkOrder> findForTiming(@Param("since") java.time.OffsetDateTime since);

    @Query("select distinct w.vulnerabilityId from WorkOrder w")
    List<Long> findDistinctVulnerabilityIds();

    @Query(value = """
            SELECT w.* FROM work_order w
            WHERE w.status = 'ACTIVE'
              AND (
                    w.assignee_id = :userId
                    OR EXISTS (
                        SELECT 1 FROM work_order_approval a
                        WHERE a.id = w.pending_approval_id
                          AND a.status = 'PENDING'
                          AND a.approver_user_ids @> CAST(:userIdJson AS jsonb)
                    )
                  )
            ORDER BY w.updated_at DESC
            """,
            countQuery = """
            SELECT count(*) FROM work_order w
            WHERE w.status = 'ACTIVE'
              AND (
                    w.assignee_id = :userId
                    OR EXISTS (
                        SELECT 1 FROM work_order_approval a
                        WHERE a.id = w.pending_approval_id
                          AND a.status = 'PENDING'
                          AND a.approver_user_ids @> CAST(:userIdJson AS jsonb)
                    )
                  )
            """,
            nativeQuery = true)
    Page<WorkOrder> findTodosForUser(@Param("userId") Long userId,
                                     @Param("userIdJson") String userIdJson,
                                     Pageable pageable);

    /** 我参与：创建 / 当前负责 / 曾作为审批人（待批、已批、已决） */
    @Query(value = """
            SELECT w.* FROM work_order w
            WHERE w.created_by = :userId
               OR w.assignee_id = :userId
               OR EXISTS (
                    SELECT 1 FROM work_order_approval a
                    WHERE a.work_order_id = w.id
                      AND (
                            a.decided_by = :userId
                            OR a.approver_user_ids @> CAST(:userIdJson AS jsonb)
                            OR a.approved_user_ids @> CAST(:userIdJson AS jsonb)
                          )
                  )
            OR EXISTS (
                    SELECT 1 FROM work_order_handler_log h
                    WHERE h.work_order_id = w.id
                      AND (
                            h.actor_id = :userId
                            OR h.from_assignee_id = :userId
                            OR h.to_assignee_id = :userId
                          )
                  )
            ORDER BY w.updated_at DESC
            """,
            countQuery = """
            SELECT count(*) FROM work_order w
            WHERE w.created_by = :userId
               OR w.assignee_id = :userId
               OR EXISTS (
                    SELECT 1 FROM work_order_approval a
                    WHERE a.work_order_id = w.id
                      AND (
                            a.decided_by = :userId
                            OR a.approver_user_ids @> CAST(:userIdJson AS jsonb)
                            OR a.approved_user_ids @> CAST(:userIdJson AS jsonb)
                          )
                  )
               OR EXISTS (
                    SELECT 1 FROM work_order_handler_log h
                    WHERE h.work_order_id = w.id
                      AND (
                            h.actor_id = :userId
                            OR h.from_assignee_id = :userId
                            OR h.to_assignee_id = :userId
                          )
                  )
            """,
            nativeQuery = true)
    Page<WorkOrder> findParticipatedByUser(@Param("userId") Long userId,
                                           @Param("userIdJson") String userIdJson,
                                           Pageable pageable);

    @Query("""
            SELECT COUNT(w) FROM WorkOrder w
            WHERE w.workflowId = :workflowId
               OR w.workflowVersionId IN (
                    SELECT v.id FROM WorkflowVersion v WHERE v.workflowId = :workflowId
               )
            """)
    long countReferencingWorkflow(@Param("workflowId") Long workflowId);
}
