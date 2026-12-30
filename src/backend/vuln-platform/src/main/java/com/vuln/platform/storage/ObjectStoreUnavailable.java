package com.vuln.platform.storage;

public class ObjectStoreUnavailable extends RuntimeException {

    public ObjectStoreUnavailable(String message, Throwable cause) {
        super(message, cause);
    }

    public ObjectStoreUnavailable(String message) {
        super(message);
    }
}
