package com.vuln.platform.storage;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 报告、清单、附件、证明、Logo 的读写入口。
 * 配了对象存储时新文件只写桶；读不到对象时，本机旧文件仍可下载。
 */
@Component
public class StoredFiles {

    private final ObjectStore store;
    private final boolean remote;
    private final Path localRoot;

    public StoredFiles(ObjectStore store,
                       @Value("${vuln.storage.s3.endpoint:}") String endpoint,
                       @Value("${vuln.storage.dir:./data}") String storageDir) {
        this.store = store;
        this.remote = endpoint != null && !endpoint.isBlank();
        this.localRoot = Path.of(storageDir).toAbsolutePath().normalize();
    }

    public boolean remoteEnabled() {
        return remote;
    }

    public boolean reachable() {
        return !remote || store.reachable();
    }

    public void putNew(String key, byte[] bytes, String failMessage) {
        String safe = ObjectKeys.requireSafe(key);
        if (!remote) {
            writeLocal(safe, bytes, failMessage);
            return;
        }
        try {
            store.put(safe, bytes);
        } catch (RuntimeException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, failMessage);
        }
    }

    public byte[] read(String key, String missingMessage) {
        String safe = ObjectKeys.requireSafe(key);
        byte[] fromStore = null;
        boolean storeDown = false;
        try {
            fromStore = store.get(safe);
        } catch (ObjectStoreUnavailable e) {
            storeDown = true;
        } catch (RuntimeException e) {
            storeDown = remote;
            if (!remote) {
                throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, missingMessage);
            }
        }
        if (fromStore != null) {
            return fromStore;
        }
        byte[] local = readLocal(safe);
        if (local != null) {
            // 对象存储连不上时仍把本机旧文件交给下载的人；通了再补拷进桶。
            if (remote && !storeDown) {
                try {
                    store.put(safe, local);
                } catch (RuntimeException ignored) {
                    // 这次下载已经成功，下次启动或再读时再拷
                }
            }
            return local;
        }
        throw new ResponseStatusException(HttpStatus.NOT_FOUND, missingMessage);
    }

    public boolean exists(String key) {
        String safe = ObjectKeys.requireSafe(key);
        try {
            if (store.exists(safe)) {
                return true;
            }
        } catch (RuntimeException ignored) {
            // 桶不通时改看本机旧文件
        }
        return Files.isRegularFile(localPath(safe));
    }

    public void delete(String key) {
        String safe = ObjectKeys.requireSafe(key);
        try {
            store.delete(safe);
        } catch (RuntimeException ignored) {
            // 对象删不掉也去掉记录，避免页面还挂着打不开的文件
        }
        try {
            Files.deleteIfExists(localPath(safe));
        } catch (IOException ignored) {
            // 本机旧文件删不掉也不挡删除记录
        }
    }

    public Path localRoot() {
        return localRoot;
    }

    private byte[] readLocal(String key) {
        Path path = localPath(key);
        if (!Files.isRegularFile(path)) {
            return null;
        }
        try {
            return Files.readAllBytes(path);
        } catch (IOException e) {
            return null;
        }
    }

    private void writeLocal(String key, byte[] bytes, String failMessage) {
        Path path = localPath(key);
        try {
            Files.createDirectories(path.getParent());
            Files.write(path, bytes);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, failMessage);
        }
    }

    private Path localPath(String key) {
        Path path = localRoot.resolve(key).normalize();
        if (!path.startsWith(localRoot)) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "文件路径非法");
        }
        return path;
    }
}
