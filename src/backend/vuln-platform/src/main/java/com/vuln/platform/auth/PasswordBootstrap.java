package com.vuln.platform.auth;

import com.vuln.platform.domain.SysUser;
import com.vuln.platform.repository.SysUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
@RequiredArgsConstructor
public class PasswordBootstrap implements ApplicationRunner {

    private final SysUserRepository sysUserRepository;
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        for (SysUser user : sysUserRepository.findAll()) {
            if (user.getPasswordHash() == null || user.getPasswordHash().isBlank()) {
                user.setPasswordHash(passwordEncoder.encode(AuthService.DEFAULT_PASSWORD));
                user.setMustChangePassword(true);
                if (user.getPasswordChangedAt() == null) {
                    user.setPasswordChangedAt(java.time.OffsetDateTime.now());
                }
                sysUserRepository.save(user);
            }
        }
    }
}
