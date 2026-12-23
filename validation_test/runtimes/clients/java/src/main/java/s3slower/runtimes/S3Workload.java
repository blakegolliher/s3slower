package s3slower.runtimes;

import java.lang.management.ManagementFactory;
import java.net.URI;
import java.util.Arrays;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.core.sync.ResponseTransformer;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3ClientBuilder;
import software.amazon.awssdk.services.s3.model.CompletedPart;

/**
 * The S3 workload of s3slower's runtime tests, with the AWS SDK for Java v2
 * and its default (Apache) HTTP client. It makes the twelve requests listed
 * in ../README.md and prints each as a line of JSON, for the test to hold
 * against what the tracer reported.
 */
public final class S3Workload {
    private static int failed;

    private interface Call {
        int status() throws Exception;
    }

    private static void call(String op, int want, Call c) {
        int status = 0;
        try {
            status = c.status();
        } catch (AwsServiceException e) {
            status = e.statusCode();
        } catch (Exception e) {
            System.err.println(op + ": " + e);
        }
        if (status != want) {
            failed++;
        }
        System.out.println("{\"op\":\"" + op + "\",\"status\":" + status + "}");
    }

    private static byte[] filled(int size, char with) {
        byte[] b = new byte[size];
        Arrays.fill(b, (byte) with);
        return b;
    }

    public static void main(String[] args) {
        String endpoint = System.getenv("S3_ENDPOINT");
        String bucket = System.getenv("S3_BUCKET");
        String prefix = System.getenv("S3_PREFIX");
        if (bucket == null || prefix == null) {
            System.err.println("S3_BUCKET and S3_PREFIX are required");
            System.exit(2);
        }
        boolean custom = endpoint != null && !endpoint.isEmpty();
        String style = System.getenv("S3_PATH_STYLE");
        boolean pathStyle = style == null ? custom : style.equals("1");
        String region = System.getenv("AWS_REGION");

        S3ClientBuilder builder = S3Client.builder()
                .region(Region.of(region == null ? "us-east-1" : region))
                .forcePathStyle(pathStyle)
                .overrideConfiguration(o -> o.retryStrategy(r -> r.maxAttempts(1)));
        if (custom) {
            builder.endpointOverride(URI.create(endpoint));
        }

        String pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
        System.out.println("{\"client\":\"java\",\"pid\":" + pid + ",\"runtime\":\"Java "
                + System.getProperty("java.version") + "\",\"tls\":\"JSSE\"}");

        String dir = prefix + "/java";
        String key = dir + "/object";
        String big = dir + "/multipart";
        byte[] small = filled(4096, 'j');
        byte[] part1 = filled(5 * 1024 * 1024, '1');
        byte[] part2 = filled(1024, '2');
        String[] uploadId = new String[1];
        String[] etag = new String[2];

        try (S3Client s3 = builder.build()) {
            call("PUT_OBJECT", 200, () -> s3.putObject(r -> r.bucket(bucket).key(key), RequestBody.fromBytes(small))
                    .sdkHttpResponse().statusCode());
            call("GET_OBJECT", 200, () -> s3.getObject(r -> r.bucket(bucket).key(key), ResponseTransformer.toBytes())
                    .response().sdkHttpResponse().statusCode());
            call("HEAD_OBJECT", 200, () -> s3.headObject(r -> r.bucket(bucket).key(key)).sdkHttpResponse().statusCode());
            call("LIST_PREFIX", 200, () -> s3.listObjectsV2(r -> r.bucket(bucket).prefix(dir + "/"))
                    .sdkHttpResponse().statusCode());
            call("GET_OBJECT_RANGE", 206, () -> s3.getObject(r -> r.bucket(bucket).key(key).range("bytes=0-99"),
                    ResponseTransformer.toBytes()).response().sdkHttpResponse().statusCode());
            call("MPU_CREATE", 200, () -> {
                software.amazon.awssdk.services.s3.model.CreateMultipartUploadResponse created =
                        s3.createMultipartUpload(r -> r.bucket(bucket).key(big));
                uploadId[0] = created.uploadId();
                return created.sdkHttpResponse().statusCode();
            });
            call("MPU_PART", 200, () -> {
                software.amazon.awssdk.services.s3.model.UploadPartResponse part = s3.uploadPart(
                        r -> r.bucket(bucket).key(big).uploadId(uploadId[0]).partNumber(1), RequestBody.fromBytes(part1));
                etag[0] = part.eTag();
                return part.sdkHttpResponse().statusCode();
            });
            call("MPU_PART", 200, () -> {
                software.amazon.awssdk.services.s3.model.UploadPartResponse part = s3.uploadPart(
                        r -> r.bucket(bucket).key(big).uploadId(uploadId[0]).partNumber(2), RequestBody.fromBytes(part2));
                etag[1] = part.eTag();
                return part.sdkHttpResponse().statusCode();
            });
            call("MPU_COMPLETE", 200, () -> s3.completeMultipartUpload(r -> r.bucket(bucket).key(big).uploadId(uploadId[0])
                    .multipartUpload(m -> m.parts(
                            CompletedPart.builder().partNumber(1).eTag(etag[0]).build(),
                            CompletedPart.builder().partNumber(2).eTag(etag[1]).build())))
                    .sdkHttpResponse().statusCode());
            call("HEAD_OBJECT", 404, () -> s3.headObject(r -> r.bucket(bucket).key(dir + "/missing"))
                    .sdkHttpResponse().statusCode());
            call("DELETE_OBJECT", 204, () -> s3.deleteObject(r -> r.bucket(bucket).key(key)).sdkHttpResponse().statusCode());
            call("DELETE_OBJECT", 204, () -> s3.deleteObject(r -> r.bucket(bucket).key(big)).sdkHttpResponse().statusCode());
        }
        System.exit(failed == 0 ? 0 : 1);
    }

    private S3Workload() {
    }
}
