package com.vuln.platform.repository;

import com.vuln.platform.domain.NotificationEvent;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface NotificationEventRepository extends JpaRepository<NotificationEvent, String> {

    List<NotificationEvent> findAllByOrderBySortOrderAscCodeAsc();
}
