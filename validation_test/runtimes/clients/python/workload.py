#!/usr/bin/env python3
"""The S3 workload of s3slower's runtime tests, with boto3. It makes the
twelve requests listed in ../README.md and prints each as a line of JSON,
for the test to hold against what the tracer reported.

With --presign N it instead stores one object and prints N presigned GET
URLs for it, for the clients that only fetch a URL (curl, wget, Go)."""
import json
import os
import ssl
import sys

import boto3
import botocore
from botocore.config import Config

endpoint = os.environ.get("S3_ENDPOINT") or None
bucket, prefix = os.environ.get("S3_BUCKET"), os.environ.get("S3_PREFIX")
if not bucket or not prefix:
    sys.exit("S3_BUCKET and S3_PREFIX are required")
path_style = os.environ.get("S3_PATH_STYLE", "1" if endpoint else "0") == "1"
s3 = boto3.client(
    "s3",
    region_name=os.environ.get("AWS_REGION", "us-east-1"),
    endpoint_url=endpoint,
    config=Config(s3={"addressing_style": "path" if path_style else "virtual"}, signature_version="s3v4",
                  retries={"total_max_attempts": 1}),
)

if len(sys.argv) == 3 and sys.argv[1] == "--presign":
    key = f"{prefix}/presigned/object"
    s3.put_object(Bucket=bucket, Key=key, Body=b"p" * 4096)
    for _ in range(int(sys.argv[2])):
        print(s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=600))
    sys.exit(0)

print(json.dumps({"client": "boto3", "pid": os.getpid(), "runtime": "Python " + sys.version.split()[0],
                  "tls": ssl.OPENSSL_VERSION}))
failed = 0


def call(op, want, fn):
    global failed
    out = None
    try:
        out = fn()
        status = out["ResponseMetadata"]["HTTPStatusCode"]
        if "Body" in out:
            out["Body"].read()
    except botocore.exceptions.ClientError as e:
        status = e.response["ResponseMetadata"]["HTTPStatusCode"]
    except Exception as e:  # not sent, or no answer
        status = 0
        print(f"{op}: {e}", file=sys.stderr)
    failed += status != want
    print(json.dumps({"op": op, "status": status}))
    return out or {}


d = f"{prefix}/boto3"
key, big = f"{d}/object", f"{d}/multipart"
call("PUT_OBJECT", 200, lambda: s3.put_object(Bucket=bucket, Key=key, Body=b"b" * 4096))
call("GET_OBJECT", 200, lambda: s3.get_object(Bucket=bucket, Key=key))
call("HEAD_OBJECT", 200, lambda: s3.head_object(Bucket=bucket, Key=key))
call("LIST_PREFIX", 200, lambda: s3.list_objects_v2(Bucket=bucket, Prefix=d + "/"))
call("GET_OBJECT_RANGE", 206, lambda: s3.get_object(Bucket=bucket, Key=key, Range="bytes=0-99"))
upload = call("MPU_CREATE", 200, lambda: s3.create_multipart_upload(Bucket=bucket, Key=big)).get("UploadId")
parts = []
for number, body in ((1, b"1" * (5 * 1024 * 1024)), (2, b"2" * 1024)):
    etag = call("MPU_PART", 200, lambda: s3.upload_part(Bucket=bucket, Key=big, UploadId=upload, PartNumber=number,
                                                        Body=body)).get("ETag")
    parts.append({"PartNumber": number, "ETag": etag})
call("MPU_COMPLETE", 200, lambda: s3.complete_multipart_upload(Bucket=bucket, Key=big, UploadId=upload,
                                                               MultipartUpload={"Parts": parts}))
call("HEAD_OBJECT", 404, lambda: s3.head_object(Bucket=bucket, Key=d + "/missing"))
call("DELETE_OBJECT", 204, lambda: s3.delete_object(Bucket=bucket, Key=key))
call("DELETE_OBJECT", 204, lambda: s3.delete_object(Bucket=bucket, Key=big))
sys.exit(1 if failed else 0)
