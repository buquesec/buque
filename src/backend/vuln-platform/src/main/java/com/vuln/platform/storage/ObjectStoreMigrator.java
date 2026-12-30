package com.vuln.platform.storage;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

/** 升级后把本机旧报告、附件、证明、Logo 拷进对象存储。失败不删本地，下次启动再试。 */
@Component
public class ObjectStoreMigrator {

    private static final Logger log = LoggerFactory.getLogger(ObjectStoreMigrator.class);

    private final StoredFiles storedFiles;
    private final ObjectStore store;
    private final AtomicInteger failed = new AtomicInteger();
    private volatile boolean finished;
    private volatile boolean running;

    public ObjectStoreMigrator(StoredFiles storedFiles, ObjectStore store) {
        this.storedFiles = storedFiles;
        this.store = store;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        if (!storedFiles.remoteEnabled()) {
            finished = true;
            return;
        }
        Thread worker = new Thread(this::migrate, "object-store-migrate");
        worker.setDaemon(true);
        worker.start();
    }

    public boolean finished() {
        return finished;
    }

    public int failedCount() {
        return failed.get();
    }

    void migrate() {
        if (running) {
            return;
        }
        running = true;
        failed.set(0);
        try {
            if (!store.reachable()) {
                log.warn("对象存储不通，旧文件这次不拷");
                return;
            }
            Path root = storedFiles.localRoot();
            if (!Files.isDirectory(root)) {
                finished = true;
                return;
            }
            try (Stream<Path> dirs = Files.list(root)) {
                dirs.filter(Files::isDirectory)
                        .filter(p -> ObjectKeys.allowedPrefix(p.getFileName().toString()))
                        .forEach(this::copyTree);
            }
            finished = failed.get() == 0;
        } catch (IOException e) {
            log.warn("扫本机旧文件失败：{}", e.getMessage());
        } finally {
            running = false;
        }
    }

    private void copyTree(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.filter(Files::isRegularFile).forEach(this::copyOne);
        } catch (IOException e) {
            failed.incrementAndGet();
            log.warn("扫目录失败 {}", dir.getFileName());
        }
    }

    private void copyOne(Path file) {
        Path root = storedFiles.localRoot();
        String key = root.relativize(file).toString().replace('\\', '/');
        try {
            String safe = ObjectKeys.requireSafe(key);
            if (store.exists(safe)) {
                return;
            }
            store.put(safe, Files.readAllBytes(file));
        } catch (Exception e) {
            failed.incrementAndGet();
            log.warn("旧文件没拷上 {}", key);
        }
    }
}
