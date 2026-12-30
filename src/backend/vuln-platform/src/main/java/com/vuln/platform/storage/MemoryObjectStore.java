package com.vuln.platform.storage;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** 单测用内存桶。不连真 MinIO。 */
public class MemoryObjectStore implements ObjectStore {

    private final Map<String, byte[]> data = new ConcurrentHashMap<>();
    private volatile boolean down;

    public void setDown(boolean down) {
        this.down = down;
    }

    @Override
    public void put(String key, byte[] bytes) {
        ensureUp();
        data.put(ObjectKeys.requireSafe(key), bytes.clone());
    }

    @Override
    public byte[] get(String key) {
        ensureUp();
        byte[] found = data.get(ObjectKeys.requireSafe(key));
        return found == null ? null : found.clone();
    }

    @Override
    public boolean exists(String key) {
        ensureUp();
        return data.containsKey(ObjectKeys.requireSafe(key));
    }

    @Override
    public void delete(String key) {
        ensureUp();
        data.remove(ObjectKeys.requireSafe(key));
    }

    @Override
    public boolean reachable() {
        return !down;
    }

    private void ensureUp() {
        if (down) {
            throw new ObjectStoreUnavailable("对象存储不通");
        }
    }
}
