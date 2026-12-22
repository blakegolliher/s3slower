#!/usr/bin/env python3
"""Writes aws_hostnames.json: the requests the AWS SDK for Python (botocore)
puts on the wire for each way of addressing S3, in each AWS partition, with
the bucket s3slower should report for them.

It needs no AWS account and no network: a before-send hook records each
request and answers it itself. Run it again after adding a case:

    python3 gen_aws_hostnames.py aws_hostnames.json
"""
import json, sys, itertools
import botocore
import botocore.session
from botocore.awsrequest import AWSResponse
from botocore.config import Config

SESSION_XML = (b'<?xml version="1.0"?><CreateSessionResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Credentials>'
               b'<SessionToken>t</SessionToken><SecretAccessKey>s</SecretAccessKey><AccessKeyId>a</AccessKeyId>'
               b'<Expiration>2035-01-01T00:00:00Z</Expiration></Credentials></CreateSessionResult>')
class Raw:
    def __init__(self, body): self.body = body
    def stream(self, **kw): yield self.body
    def read(self, *a, **kw):
        b, self.body = self.body, b""; return b

seen = []
def before_send(request, **kw):
    from urllib.parse import urlsplit
    u = urlsplit(request.url)
    target = u.path + ("?" + u.query if u.query else "")
    seen.append((request.method, request.headers.get("Host", u.netloc) if False else u.netloc, target))
    body = SESSION_XML if "session" in u.query else b""
    return AWSResponse(request.url, 200, {"content-length": str(len(body))}, Raw(body))

ACCT = "123456789012"
def buckets(region, part):
    yield "plain", "my-bucket"
    yield "dotted", "my.dotted.bucket"
    yield "s3-in-name", "s3-logs.backup"
    yield "ap-alias", "myap-ab12cd34ef56gh78ij90klmnopqrs-s3alias"
    yield "ap-arn", f"arn:{part}:s3:{region}:{ACCT}:accesspoint/myap"
    yield "olap-arn", f"arn:{part}:s3-object-lambda:{region}:{ACCT}:accesspoint/myolap"
    yield "outpost-arn", f"arn:{part}:s3-outposts:{region}:{ACCT}:outpost/op-01234567890123456/accesspoint/myap"
    if part == "aws":
        yield "mrap-arn", f"arn:aws:s3::{ACCT}:accesspoint/mfzwi23gnjvgw.mrap"
        yield "directory", "my-bucket--use2-az1--x-s3"

WANT = {"ap-arn": f"myap-{ACCT}", "olap-arn": f"myolap-{ACCT}",
        "outpost-arn": f"myap-{ACCT}.op-01234567890123456", "mrap-arn": "mfzwi23gnjvgw.mrap"}

REGIONS = [("us-east-2", "aws"), ("us-east-1", "aws"), ("ap-southeast-2", "aws"), ("us-gov-west-1", "aws-us-gov"),
           ("cn-north-1", "aws-cn"), ("eusc-de-east-1", "aws-eusc"), ("us-iso-east-1", "aws-iso"),
           ("us-isob-east-1", "aws-iso-b"), ("eu-isoe-west-1", "aws-iso-e"), ("us-isof-south-1", "aws-iso-f")]
VARIANTS = [("default", {}, {}, None), ("path", {}, {"addressing_style": "path"}, None),
            ("dualstack", {"use_dualstack_endpoint": True}, {}, None),
            ("dualstack+path", {"use_dualstack_endpoint": True}, {"addressing_style": "path"}, None),
            ("fips", {"use_fips_endpoint": True}, {}, None),
            ("fips+dualstack", {"use_fips_endpoint": True, "use_dualstack_endpoint": True}, {}, None),
            ("accelerate", {}, {"use_accelerate_endpoint": True}, None),
            ("accelerate+dualstack", {"use_dualstack_endpoint": True}, {"use_accelerate_endpoint": True}, None),
            ("global-legacy", {}, {"us_east_1_regional_endpoint": "legacy"}, None),
            ("http", {}, {}, "http://s3.{region}.{suffix}"),
            ("vpce", {}, {}, "https://bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.{region}.vpce.{suffix}"),
            ("vpce+virtual", {}, {"addressing_style": "virtual"}, "https://bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.{region}.vpce.{suffix}"),
            ("vpce-accesspoint", {}, {}, "https://accesspoint.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.{region}.vpce.{suffix}")]
SUFFIX = {"aws": "amazonaws.com", "aws-us-gov": "amazonaws.com", "aws-cn": "amazonaws.com.cn", "aws-eusc": "amazonaws.eu",
          "aws-iso": "c2s.ic.gov", "aws-iso-b": "sc2s.sgov.gov", "aws-iso-e": "cloud.adc-e.uk", "aws-iso-f": "csp.hci.ic.gov"}
out, errors = [], []
for (region, part), (vname, top, s3cfg, url) in itertools.product(REGIONS, VARIANTS):
    if vname == "global-legacy" and region != "us-east-1": continue
    if vname.startswith(("accelerate", "vpce", "http")) and region not in ("us-east-2", "eusc-de-east-1", "cn-north-1"): continue
    sess = botocore.session.Session()
    sess.set_credentials("test", "test")
    kw = {"endpoint_url": url.format(region=region, suffix=SUFFIX[part])} if url else {}
    try:
        s3 = sess.create_client("s3", region_name=region, config=Config(s3=s3cfg, retries={"total_max_attempts": 1}, **top), **kw)
    except Exception as e:
        errors.append((region, vname, "client", str(e)[:80])); continue
    s3.meta.events.register("before-send.s3", before_send)
    for bkind, bucket in buckets(region, part):
        if vname == "vpce-accesspoint" and bkind != "ap-arn": continue
        if vname.startswith("vpce") and vname != "vpce-accesspoint" and bkind not in ("plain", "dotted"): continue
        for op, call in (("put", lambda: s3.put_object(Bucket=bucket, Key="dir/report.csv", Body=b"x")),
                         ("put-top", lambda: s3.put_object(Bucket=bucket, Key="report.csv", Body=b"x")),
                         ("list", lambda: s3.list_objects_v2(Bucket=bucket, Prefix="dir/")),
                         ("head-bucket", lambda: s3.head_bucket(Bucket=bucket))):
            del seen[:]
            try:
                call()
            except Exception as e:
                errors.append((region, vname, bkind + "/" + op, type(e).__name__ + ": " + str(e)[:70])); continue
            for method, host, target in seen:
                if "session" in target: continue          # the directory-bucket session call
                out.append({"label": f"{region} {vname} {bkind} {op}", "kind": bkind, "bucket": bucket, "op": op,
                            "method": method, "host": host, "target": target})
rows = sorted({(r["host"], r["method"], r["target"], WANT.get(r["kind"], r["bucket"]))
               for r in out if r["op"] in ("put-top", "list")})
with open(sys.argv[1], "w") as f:
    f.write("[\n" + ",\n".join(json.dumps(dict(zip(("host", "method", "target", "bucket"), r))) for r in rows) + "\n]\n")
print(f"{len(rows)} requests to {len({r[0] for r in rows})} hostnames, from botocore {botocore.__version__}")
