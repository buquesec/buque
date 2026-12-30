package com.vuln.platform.repository;

import com.vuln.platform.domain.UserPref;
import com.vuln.platform.domain.UserPrefId;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface UserPrefRepository extends JpaRepository<UserPref, UserPrefId> {

    Optional<UserPref> findByUserIdAndPrefKey(Long userId, String prefKey);

    void deleteByUserIdAndPrefKey(Long userId, String prefKey);
}
