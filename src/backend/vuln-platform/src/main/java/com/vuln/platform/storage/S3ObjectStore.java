package com.vuln.platform.storage;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.checksums.RequestChecksumCalculation;
import software.amazon.awssdk.core.checksums.ResponseChecksumValidation;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

import java.net.URI;

/** 用 S3 接口连捆绑的 MinIO。桶保持私有，不签发浏览器直链。 */
public class S3ObjectStore implements ObjectStore {

    private final S3Client client;
    private final String bucket;

    public S3ObjectStore(String endpoint, String bucket, String accessKey, String secretKey, String region) {
        this.bucket = bucket;
        this.client = S3Client.builder()
                .endpointOverride(URI.create(endpoint))
                .region(Region.of(region == null || region.isBlank() ? "us-east-1" : region))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(accessKey, secretKey)))
                // MinIO 要用 path-style。SDK 不允许 builder 和 S3Configuration 同时写这一项，只留一处。
                .forcePathStyle(true)
                .requestChecksumCalculation(RequestChecksumCalculation.WHEN_REQUIRED)
                .responseChecksumValidation(ResponseChecksumValidation.WHEN_REQUIRED)
                .build();
    }

    public void ensureBucket() {
        try {
            client.headBucket(HeadBucketRequest.builder().bucket(bucket).build());
        } catch (NoSuchBucketException e) {
            client.createBucket(CreateBucketRequest.builder().bucket(bucket).build());
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                client.createBucket(CreateBucketRequest.builder().bucket(bucket).build());
                return;
            }
            throw wrap(e);
        } catch (RuntimeException e) {
            throw wrap(e);
        }
    }

    @Override
    public void put(String key, byte[] bytes) {
        String safe = ObjectKeys.requireSafe(key);
        try {
            ensureBucket();
            client.putObject(PutObjectRequest.builder().bucket(bucket).key(safe).build(),
                    RequestBody.fromBytes(bytes));
        } catch (RuntimeException e) {
            throw wrap(e);
        }
    }

    @Override
    public byte[] get(String key) {
        String safe = ObjectKeys.requireSafe(key);
        try {
            return client.getObjectAsBytes(GetObjectRequest.builder().bucket(bucket).key(safe).build())
                    .asByteArray();
        } catch (NoSuchKeyException e) {
            return null;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                return null;
            }
            throw wrap(e);
        } catch (RuntimeException e) {
            throw wrap(e);
        }
    }

    @Override
    public boolean exists(String key) {
        String safe = ObjectKeys.requireSafe(key);
        try {
            client.headObject(HeadObjectRequest.builder().bucket(bucket).key(safe).build());
            return true;
        } catch (NoSuchKeyException e) {
            return false;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                return false;
            }
            throw wrap(e);
        } catch (RuntimeException e) {
            throw wrap(e);
        }
    }

    @Override
    public void delete(String key) {
        String safe = ObjectKeys.requireSafe(key);
        try {
            client.deleteObject(DeleteObjectRequest.builder().bucket(bucket).key(safe).build());
        } catch (RuntimeException e) {
            throw wrap(e);
        }
    }

    @Override
    public boolean reachable() {
        try {
            ensureBucket();
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static ObjectStoreUnavailable wrap(RuntimeException e) {
        if (e instanceof ObjectStoreUnavailable unavailable) {
            return unavailable;
        }
        return new ObjectStoreUnavailable("对象存储不通", e);
    }
}
