package com.vuln.platform.license;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Offline helper for building encrypted license files (dedicated issuance tool entry).
 * Usage (Spring Boot fat jar / PropertiesLauncher):
 *   java -Dloader.main=com.vuln.platform.license.LicenseIssueMain
 *       -jar vuln-platform.jar &lt;aes-key&gt; &lt;plain.json&gt; &lt;out.lic&gt;
 */
public final class LicenseIssueMain {

    private LicenseIssueMain() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: LicenseIssueMain <aes-key|passphrase> <plain.json> <out.lic>");
            System.exit(1);
        }
        SecretKey key = LicenseCrypto.keyFromConfig(args[0]);
        String plain = Files.readString(Path.of(args[1]), StandardCharsets.UTF_8);
        if (plain.startsWith("\uFEFF")) {
            plain = plain.substring(1);
        }
        String encrypted = LicenseCrypto.encrypt(plain, key);
        Files.writeString(Path.of(args[2]), encrypted + System.lineSeparator(), StandardCharsets.UTF_8);
        System.out.println("Wrote " + args[2]);
    }
}
