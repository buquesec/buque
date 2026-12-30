package com.vuln.platform.auth;

import org.springframework.http.HttpStatus;

public class LoginDeniedException extends RuntimeException {

    private final HttpStatus status;
    private final boolean captchaRequired;
    private final boolean locked;

    public LoginDeniedException(HttpStatus status, String message, boolean captchaRequired, boolean locked) {
        super(message);
        this.status = status == null ? HttpStatus.UNAUTHORIZED : status;
        this.captchaRequired = captchaRequired;
        this.locked = locked;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public boolean isCaptchaRequired() {
        return captchaRequired;
    }

    public boolean isLocked() {
        return locked;
    }
}
