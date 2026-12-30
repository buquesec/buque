package com.vuln.platform.storage;

public interface ObjectStore {

    void put(String key, byte[] bytes);

    /** 没有该对象时返回 null。连不上时抛 ObjectStoreUnavailable。 */
    byte[] get(String key);

    boolean exists(String key);

    void delete(String key);

    boolean reachable();
}
