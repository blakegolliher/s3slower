// The S3 workload of s3slower's runtime tests, with the AWS SDK for
// JavaScript v3. It makes the twelve requests listed in ../README.md and
// prints each as a line of JSON, for the test to hold against what the
// tracer reported.
//
// The SDK is pinned to a version that still runs on Node.js 18, which is
// what Debian 12 and Ubuntu 24.04 package.
import {
  S3Client, PutObjectCommand, GetObjectCommand, HeadObjectCommand, ListObjectsV2Command,
  CreateMultipartUploadCommand, UploadPartCommand, CompleteMultipartUploadCommand, DeleteObjectCommand,
} from "@aws-sdk/client-s3";

const env = process.env;
const endpoint = env.S3_ENDPOINT || undefined;
const bucket = env.S3_BUCKET;
const dir = `${env.S3_PREFIX}/node`;
if (!bucket || !env.S3_PREFIX) {
  console.error("S3_BUCKET and S3_PREFIX are required");
  process.exit(2);
}
const s3 = new S3Client({
  region: env.AWS_REGION || "us-east-1",
  endpoint,
  forcePathStyle: (env.S3_PATH_STYLE ?? (endpoint ? "1" : "0")) === "1",
  maxAttempts: 1,
});

console.log(JSON.stringify({ client: "node", pid: process.pid, runtime: process.version, tls: `OpenSSL ${process.versions.openssl}` }));

let failed = 0;
async function call(op, want, command) {
  let status = 0;
  let out;
  try {
    out = await s3.send(command);
    status = out.$metadata.httpStatusCode;
    if (out.Body) await out.Body.transformToByteArray();
  } catch (e) {
    status = e.$metadata?.httpStatusCode ?? 0;
    if (!status) console.error(`${op}: ${e}`);
  }
  if (status !== want) failed++;
  console.log(JSON.stringify({ op, status }));
  return out;
}

const key = `${dir}/object`, big = `${dir}/multipart`;
const small = Buffer.alloc(4096, "n"), part1 = Buffer.alloc(5 * 1024 * 1024, "1"), part2 = Buffer.alloc(1024, "2");

await call("PUT_OBJECT", 200, new PutObjectCommand({ Bucket: bucket, Key: key, Body: small }));
await call("GET_OBJECT", 200, new GetObjectCommand({ Bucket: bucket, Key: key }));
await call("HEAD_OBJECT", 200, new HeadObjectCommand({ Bucket: bucket, Key: key }));
await call("LIST_PREFIX", 200, new ListObjectsV2Command({ Bucket: bucket, Prefix: `${dir}/` }));
await call("GET_OBJECT_RANGE", 206, new GetObjectCommand({ Bucket: bucket, Key: key, Range: "bytes=0-99" }));
const created = await call("MPU_CREATE", 200, new CreateMultipartUploadCommand({ Bucket: bucket, Key: big }));
const UploadId = created?.UploadId;
const p1 = await call("MPU_PART", 200, new UploadPartCommand({ Bucket: bucket, Key: big, UploadId, PartNumber: 1, Body: part1 }));
const p2 = await call("MPU_PART", 200, new UploadPartCommand({ Bucket: bucket, Key: big, UploadId, PartNumber: 2, Body: part2 }));
await call("MPU_COMPLETE", 200, new CompleteMultipartUploadCommand({
  Bucket: bucket, Key: big, UploadId,
  MultipartUpload: { Parts: [{ PartNumber: 1, ETag: p1?.ETag }, { PartNumber: 2, ETag: p2?.ETag }] },
}));
await call("HEAD_OBJECT", 404, new HeadObjectCommand({ Bucket: bucket, Key: `${dir}/missing` }));
await call("DELETE_OBJECT", 204, new DeleteObjectCommand({ Bucket: bucket, Key: key }));
await call("DELETE_OBJECT", 204, new DeleteObjectCommand({ Bucket: bucket, Key: big }));

process.exit(failed ? 1 : 0);
