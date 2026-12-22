package http

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResolve(t *testing.T) {
	tests := []struct {
		name      string
		endpoints []string
		method    string // GET when empty
		host      string
		target    string

		wantBucket   string
		wantEndpoint string
		wantTarget   string
		wantHost     HostKind
	}{
		// AWS, bucket in the hostname: what AWS SDKs send by default.
		{
			name: "aws_regional", host: "my-bucket.s3.us-east-1.amazonaws.com", target: "/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "s3.us-east-1.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostS3,
		},
		{
			name: "aws_global", host: "my-bucket.s3.amazonaws.com", target: "/logs/2026/app.log",
			wantBucket: "my-bucket", wantEndpoint: "s3.amazonaws.com", wantTarget: "/my-bucket/logs/2026/app.log", wantHost: HostS3,
		},
		{
			name: "aws_key_that_starts_like_a_bucket", host: "my-bucket.s3.amazonaws.com", target: "/otherbucket/key",
			wantBucket: "my-bucket", wantEndpoint: "s3.amazonaws.com", wantTarget: "/my-bucket/otherbucket/key", wantHost: HostS3,
		},
		{
			name: "aws_root", host: "my-bucket.s3.us-east-1.amazonaws.com", target: "/",
			wantBucket: "my-bucket", wantEndpoint: "s3.us-east-1.amazonaws.com", wantTarget: "/my-bucket/", wantHost: HostS3,
		},
		{
			name: "aws_root_with_query", host: "my-bucket.s3.us-east-1.amazonaws.com", target: "/?list-type=2&prefix=a%2F",
			wantBucket: "my-bucket", wantEndpoint: "s3.us-east-1.amazonaws.com", wantTarget: "/my-bucket/?list-type=2&prefix=a%2F", wantHost: HostS3,
		},
		{
			name: "aws_bucket_with_dots", host: "my.dotted.bucket.s3.eu-west-1.amazonaws.com", target: "/k",
			wantBucket: "my.dotted.bucket", wantEndpoint: "s3.eu-west-1.amazonaws.com", wantTarget: "/my.dotted.bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_bucket_with_a_label_like_the_endpoints", host: "s3-data.backup.s3.us-east-1.amazonaws.com", target: "/k",
			wantBucket: "s3-data.backup", wantEndpoint: "s3.us-east-1.amazonaws.com", wantTarget: "/s3-data.backup/k", wantHost: HostS3,
		},
		{
			name: "aws_legacy_dash_region", host: "my-bucket.s3-us-west-2.amazonaws.com", target: "/k",
			wantBucket: "my-bucket", wantEndpoint: "s3-us-west-2.amazonaws.com", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_dualstack", host: "my-bucket.s3.dualstack.us-east-1.amazonaws.com", target: "/k",
			wantBucket: "my-bucket", wantEndpoint: "s3.dualstack.us-east-1.amazonaws.com", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_accelerate", host: "my-bucket.s3-accelerate.amazonaws.com", target: "/k",
			wantBucket: "my-bucket", wantEndpoint: "s3-accelerate.amazonaws.com", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_accelerate_dualstack", host: "my-bucket.s3-accelerate.dualstack.amazonaws.com", target: "/k",
			wantBucket: "my-bucket", wantEndpoint: "s3-accelerate.dualstack.amazonaws.com", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_fips", host: "my-bucket.s3-fips.us-gov-west-1.amazonaws.com", target: "/k",
			wantBucket: "my-bucket", wantEndpoint: "s3-fips.us-gov-west-1.amazonaws.com", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_china", host: "my-bucket.s3.cn-north-1.amazonaws.com.cn", target: "/k",
			wantBucket: "my-bucket", wantEndpoint: "s3.cn-north-1.amazonaws.com.cn", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_directory_bucket", host: "my-bucket--usw2-az1--x-s3.s3express-usw2-az1.us-west-2.amazonaws.com", target: "/k",
			wantBucket: "my-bucket--usw2-az1--x-s3", wantEndpoint: "s3express-usw2-az1.us-west-2.amazonaws.com", wantTarget: "/my-bucket--usw2-az1--x-s3/k", wantHost: HostS3,
		},
		{
			name: "aws_access_point", host: "my-ap-123456789012.s3-accesspoint.us-east-1.amazonaws.com", target: "/k",
			wantBucket: "my-ap-123456789012", wantEndpoint: "s3-accesspoint.us-east-1.amazonaws.com", wantTarget: "/my-ap-123456789012/k", wantHost: HostS3,
		},
		{
			name: "aws_upper_case_port_and_trailing_dot", host: "My-Bucket.S3.us-east-1.amazonaws.com.:443", target: "/k",
			wantBucket: "my-bucket", wantEndpoint: "s3.us-east-1.amazonaws.com:443", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},

		// AWS, bucket in the path.
		{
			name: "aws_path_style_global", host: "s3.amazonaws.com", target: "/mybucket/mykey.txt",
			wantBucket: "mybucket", wantEndpoint: "s3.amazonaws.com", wantTarget: "/mybucket/mykey.txt", wantHost: HostS3,
		},
		{
			name: "aws_path_style_regional", host: "s3.us-west-2.amazonaws.com", target: "/bucket/dir/subdir/key.txt",
			wantBucket: "bucket", wantEndpoint: "s3.us-west-2.amazonaws.com", wantTarget: "/bucket/dir/subdir/key.txt", wantHost: HostS3,
		},
		{
			name: "aws_path_style_legacy", host: "s3-us-west-2.amazonaws.com", target: "/mybucket",
			wantBucket: "mybucket", wantEndpoint: "s3-us-west-2.amazonaws.com", wantTarget: "/mybucket", wantHost: HostS3,
		},
		{
			name: "aws_path_style_query", host: "s3.amazonaws.com", target: "/mybucket?list-type=2&prefix=myprefix/",
			wantBucket: "mybucket", wantEndpoint: "s3.amazonaws.com", wantTarget: "/mybucket?list-type=2&prefix=myprefix/", wantHost: HostS3,
		},
		{
			name: "aws_list_buckets", host: "s3.us-east-1.amazonaws.com", target: "/",
			wantBucket: "", wantEndpoint: "s3.us-east-1.amazonaws.com", wantTarget: "/", wantHost: HostS3,
		},

		// AWS, another service: signed like S3, and not S3.
		// AWS interface endpoints (PrivateLink): "bucket" and the
		// endpoint's ID are part of the endpoint, not of the bucket.
		{
			name: "aws_vpce_path_style", method: "PUT", host: "bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", target: "/my-bucket/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostS3,
		},
		{
			name: "aws_vpce_bucket_in_hostname", method: "PUT", host: "my-bucket.bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", target: "/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostS3,
		},
		{
			name: "aws_vpce_dotted_bucket", host: "my.dotted.bucket.bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", target: "/k",
			wantBucket: "my.dotted.bucket", wantEndpoint: "bucket.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", wantTarget: "/my.dotted.bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_vpce_access_point", host: "myap-123456789012.accesspoint.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", target: "/k",
			wantBucket: "myap-123456789012", wantEndpoint: "accesspoint.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", wantTarget: "/myap-123456789012/k", wantHost: HostS3,
		},
		{
			name: "aws_vpce_control", host: "control.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", target: "/v20180820/jobs",
			wantBucket: "v20180820", wantEndpoint: "control.vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.s3.us-east-2.vpce.amazonaws.com", wantTarget: "/v20180820/jobs", wantHost: HostNotS3,
		},
		{
			// Not an interface endpoint: the bucket only looks like one.
			name: "aws_bucket_named_like_vpce", host: "x.bucket.vpce-1.s3.us-east-2.amazonaws.com", target: "/k",
			wantBucket: "x.bucket.vpce-1", wantEndpoint: "s3.us-east-2.amazonaws.com", wantTarget: "/x.bucket.vpce-1/k", wantHost: HostS3,
		},
		// A load balancer, an instance or an endpoint service of the
		// operator's own has a name in AWS's domain too. Any S3 server
		// can be behind it: it is a hostname like any other, and the
		// whole of it is the endpoint.
		{
			name: "aws_load_balancer", method: "PUT", host: "minio-1234567890.us-east-1.elb.amazonaws.com", target: "/my-bucket/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "minio-1234567890.us-east-1.elb.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostUnknown,
		},
		{
			name: "aws_network_load_balancer", method: "PUT", host: "minio-0123456789abcdef.elb.us-east-1.amazonaws.com", target: "/my-bucket/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "minio-0123456789abcdef.elb.us-east-1.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostUnknown,
		},
		{
			name: "aws_load_balancer_china", method: "GET", host: "minio-1234567890.cn-north-1.elb.amazonaws.com.cn", target: "/my-bucket/k",
			wantBucket: "my-bucket", wantEndpoint: "minio-1234567890.cn-north-1.elb.amazonaws.com.cn", wantTarget: "/my-bucket/k", wantHost: HostUnknown,
		},
		{
			name: "aws_load_balancer_root_is_not_a_bucket", method: "HEAD", host: "minio-1234567890.us-east-1.elb.amazonaws.com", target: "/",
			wantBucket: "", wantEndpoint: "minio-1234567890.us-east-1.elb.amazonaws.com", wantTarget: "/", wantHost: HostUnknown,
		},
		{
			name: "aws_load_balancer_named_s3", method: "PUT", host: "s3-gateway-1234567890.us-east-1.elb.amazonaws.com", target: "/my-bucket/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "s3-gateway-1234567890.us-east-1.elb.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostUnknown,
		},
		{
			name: "aws_instance", method: "PUT", host: "ec2-203-0-113-25.us-west-2.compute.amazonaws.com", target: "/my-bucket/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "ec2-203-0-113-25.us-west-2.compute.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostUnknown,
		},
		{
			name: "aws_instance_us_east_1", method: "PUT", host: "ec2-203-0-113-25.compute-1.amazonaws.com", target: "/my-bucket/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "ec2-203-0-113-25.compute-1.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostUnknown,
		},
		{
			name: "aws_endpoint_service", method: "PUT", host: "vpce-0f89a33420c1931d7-bluzidnv.vpce-svc-0e123abc123198abc.us-east-1.vpce.amazonaws.com", target: "/my-bucket/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "vpce-0f89a33420c1931d7-bluzidnv.vpce-svc-0e123abc123198abc.us-east-1.vpce.amazonaws.com", wantTarget: "/my-bucket/report.csv", wantHost: HostUnknown,
		},
		// The same words in other places are not that.
		{
			name: "aws_bucket_with_elb_label", method: "GET", host: "elb.my-bucket.s3.us-east-1.amazonaws.com", target: "/k",
			wantBucket: "elb.my-bucket", wantEndpoint: "s3.us-east-1.amazonaws.com", wantTarget: "/elb.my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_load_balancing_api", method: "POST", host: "elasticloadbalancing.us-east-1.amazonaws.com", target: "/",
			wantBucket: "", wantEndpoint: "elasticloadbalancing.us-east-1.amazonaws.com", wantTarget: "/", wantHost: HostNotS3,
		},
		{
			name: "aws_compute_optimizer_api", method: "POST", host: "compute-optimizer.us-east-1.amazonaws.com", target: "/",
			wantBucket: "", wantEndpoint: "compute-optimizer.us-east-1.amazonaws.com", wantTarget: "/", wantHost: HostNotS3,
		},
		{
			name: "aws_sqs_through_an_interface_endpoint", method: "POST", host: "vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.sqs.us-east-1.vpce.amazonaws.com", target: "/",
			wantBucket: "", wantEndpoint: "vpce-0a1b2c3d4e5f6a7b8-9c0d1e2f.sqs.us-east-1.vpce.amazonaws.com", wantTarget: "/", wantHost: HostNotS3,
		},
		// A presigned ListBuckets is still ListBuckets: what signs a
		// request does not make it one about a bucket.
		{
			name: "unknown_host_presigned_list_buckets", host: "store.example.com", target: "/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host&X-Amz-Signature=abc123",
			wantBucket: "", wantEndpoint: "store.example.com", wantTarget: "/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host&X-Amz-Signature=abc123", wantHost: HostUnknown,
		},
		{
			name: "unknown_host_presigned_list_buckets_sigv2", host: "store.example.com", target: "/?max-buckets=10&AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE&Signature=abc%3D&Expires=1790000000",
			wantBucket: "", wantEndpoint: "store.example.com", wantTarget: "/?max-buckets=10&AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE&Signature=abc%3D&Expires=1790000000", wantHost: HostUnknown,
		},
		{
			// A presigned listing of a bucket named in the hostname is not that.
			name: "unknown_host_presigned_bucket_listing", host: "photos.store.example.com", target: "/?list-type=2&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host&X-Amz-Signature=abc123",
			wantBucket: "photos", wantEndpoint: "store.example.com", wantTarget: "/photos/?list-type=2&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host&X-Amz-Signature=abc123", wantHost: HostUnknown,
		},
		// AWS's other partitions.
		{
			name: "aws_european_sovereign_cloud", method: "PUT", host: "my-bucket.s3.eusc-de-east-1.amazonaws.eu", target: "/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "s3.eusc-de-east-1.amazonaws.eu", wantTarget: "/my-bucket/report.csv", wantHost: HostS3,
		},
		{
			name: "aws_european_sovereign_cloud_path_style", host: "s3.eusc-de-east-1.amazonaws.eu", target: "/my-bucket/k",
			wantBucket: "my-bucket", wantEndpoint: "s3.eusc-de-east-1.amazonaws.eu", wantTarget: "/my-bucket/k", wantHost: HostS3,
		},
		{
			name: "aws_isolated_region", method: "PUT", host: "my-bucket.s3.us-iso-east-1.c2s.ic.gov", target: "/report.csv",
			wantBucket: "my-bucket", wantEndpoint: "s3.us-iso-east-1.c2s.ic.gov", wantTarget: "/my-bucket/report.csv", wantHost: HostS3,
		},
		{
			name: "aws_isolated_region_other_service", method: "POST", host: "sts.us-isob-east-1.sc2s.sgov.gov", target: "/",
			wantBucket: "", wantEndpoint: "sts.us-isob-east-1.sc2s.sgov.gov", wantTarget: "/", wantHost: HostNotS3,
		},
		// Other AWS services on their dual-stack endpoints.
		{
			name: "aws_sts_dualstack", method: "POST", host: "sts.us-east-2.api.aws", target: "/",
			wantBucket: "", wantEndpoint: "sts.us-east-2.api.aws", wantTarget: "/", wantHost: HostNotS3,
		},
		{
			name: "aws_dynamodb_dualstack_china", method: "POST", host: "dynamodb.cn-north-1.api.amazonwebservices.com.cn", target: "/",
			wantBucket: "", wantEndpoint: "dynamodb.cn-north-1.api.amazonwebservices.com.cn", wantTarget: "/", wantHost: HostNotS3,
		},
		{
			name: "aws_dynamodb", method: "POST", host: "dynamodb.us-east-1.amazonaws.com", target: "/",
			wantBucket: "", wantEndpoint: "dynamodb.us-east-1.amazonaws.com", wantTarget: "/", wantHost: HostNotS3,
		},
		{
			name: "aws_sts", method: "POST", host: "sts.amazonaws.com", target: "/",
			wantBucket: "", wantEndpoint: "sts.amazonaws.com", wantTarget: "/", wantHost: HostNotS3,
		},
		{
			name: "aws_s3_control", host: "123456789012.s3-control.us-east-1.amazonaws.com", target: "/v20180820/jobs",
			wantBucket: "v20180820", wantEndpoint: "123456789012.s3-control.us-east-1.amazonaws.com", wantTarget: "/v20180820/jobs", wantHost: HostNotS3,
		},
		{
			name: "aws_s3tables", host: "s3tables.us-east-1.amazonaws.com", target: "/buckets",
			wantBucket: "buckets", wantEndpoint: "s3tables.us-east-1.amazonaws.com", wantTarget: "/buckets", wantHost: HostNotS3,
		},
		{
			name: "not_aws_just_named_like_it", host: "my-bucket.s3.amazonaws.com.example.org", target: "/a/b",
			wantBucket: "a", wantEndpoint: "my-bucket.s3.amazonaws.com.example.org", wantTarget: "/a/b", wantHost: HostUnknown,
		},

		// An endpoint the operator listed.
		{
			name: "listed_virtual_hosted", endpoints: []string{"s3.example.com"}, host: "photos.s3.example.com", target: "/2024/a.jpg",
			wantBucket: "photos", wantEndpoint: "s3.example.com", wantTarget: "/photos/2024/a.jpg", wantHost: HostS3,
		},
		{
			name: "listed_virtual_hosted_port", endpoints: []string{"s3.example.com"}, host: "photos.s3.example.com:9000", target: "/a.jpg",
			wantBucket: "photos", wantEndpoint: "s3.example.com:9000", wantTarget: "/photos/a.jpg", wantHost: HostS3,
		},
		{
			name: "listed_bucket_with_dots", endpoints: []string{"s3.example.com"}, host: "a.b.s3.example.com", target: "/k",
			wantBucket: "a.b", wantEndpoint: "s3.example.com", wantTarget: "/a.b/k", wantHost: HostS3,
		},
		{
			name: "listed_path_style", endpoints: []string{"s3.example.com"}, host: "s3.example.com", target: "/photos/2024/a.jpg",
			wantBucket: "photos", wantEndpoint: "s3.example.com", wantTarget: "/photos/2024/a.jpg", wantHost: HostS3,
		},
		{
			name: "listed_path_style_root", endpoints: []string{"s3.example.com"}, method: "HEAD", host: "s3.example.com", target: "/",
			wantBucket: "", wantEndpoint: "s3.example.com", wantTarget: "/", wantHost: HostS3,
		},
		{
			name: "listed_longest_wins", endpoints: []string{"example.com", "s3.example.com"}, host: "b.s3.example.com", target: "/k",
			wantBucket: "b", wantEndpoint: "s3.example.com", wantTarget: "/b/k", wantHost: HostS3,
		},
		{
			name: "listed_longest_wins_other_order", endpoints: []string{"s3.example.com", "example.com"}, host: "b.s3.example.com", target: "/k",
			wantBucket: "b", wantEndpoint: "s3.example.com", wantTarget: "/b/k", wantHost: HostS3,
		},
		{
			name: "listed_bare_name", endpoints: []string{"minio"}, host: "photos.minio:9000", target: "/a.jpg",
			wantBucket: "photos", wantEndpoint: "minio:9000", wantTarget: "/photos/a.jpg", wantHost: HostS3,
		},
		{
			name: "listed_bare_name_path_style", endpoints: []string{"minio"}, host: "minio:9000", target: "/photos/a.jpg",
			wantBucket: "photos", wantEndpoint: "minio:9000", wantTarget: "/photos/a.jpg", wantHost: HostS3,
		},
		{
			name: "listed_does_not_match_a_name_that_only_ends_like_it", endpoints: []string{"s3.example.com"}, host: "photoss3.example.com", target: "/a/b",
			wantBucket: "a", wantEndpoint: "photoss3.example.com", wantTarget: "/a/b", wantHost: HostUnknown,
		},

		// A host nothing is known about is a path-style endpoint.
		{
			name: "unknown_path_style", host: "main.lab.example.com", target: "/mybucket/dir/key",
			wantBucket: "mybucket", wantEndpoint: "main.lab.example.com", wantTarget: "/mybucket/dir/key", wantHost: HostUnknown,
		},
		{
			name: "unknown_keeps_the_host_as_sent", host: "Main.Lab.Example.com:8443", target: "/mybucket/key",
			wantBucket: "mybucket", wantEndpoint: "Main.Lab.Example.com:8443", wantTarget: "/mybucket/key", wantHost: HostUnknown,
		},
		{
			name: "unknown_list_buckets", host: "main.lab.example.com", target: "/",
			wantBucket: "", wantEndpoint: "main.lab.example.com", wantTarget: "/", wantHost: HostUnknown,
		},
		{
			name: "unknown_list_buckets_paged", host: "main.lab.example.com", target: "/?max-buckets=100&continuation-token=abc&x-id=ListBuckets",
			wantBucket: "", wantEndpoint: "main.lab.example.com", wantTarget: "/?max-buckets=100&continuation-token=abc&x-id=ListBuckets", wantHost: HostUnknown,
		},
		// ...unless it is asked about "/" for something a bucket has.
		{
			name: "unknown_root_listing", host: "photos.minio.example.com", target: "/?list-type=2&prefix=x",
			wantBucket: "photos", wantEndpoint: "minio.example.com", wantTarget: "/photos/?list-type=2&prefix=x", wantHost: HostUnknown,
		},
		{
			name: "unknown_root_head", method: "HEAD", host: "photos.minio.example.com:9000", target: "/",
			wantBucket: "photos", wantEndpoint: "minio.example.com:9000", wantTarget: "/photos/", wantHost: HostUnknown,
		},
		{
			name: "unknown_root_put", method: "PUT", host: "photos.minio.example.com", target: "/",
			wantBucket: "photos", wantEndpoint: "minio.example.com", wantTarget: "/photos/", wantHost: HostUnknown,
		},
		{
			name: "unknown_root_batch_delete", method: "POST", host: "photos.minio.example.com", target: "/?delete",
			wantBucket: "photos", wantEndpoint: "minio.example.com", wantTarget: "/photos/?delete", wantHost: HostUnknown,
		},

		// Addresses and bare names have no bucket in front of them.
		{
			name: "ipv4", host: "192.168.1.100", target: "/mybucket/key",
			wantBucket: "mybucket", wantEndpoint: "192.168.1.100", wantTarget: "/mybucket/key", wantHost: HostUnknown,
		},
		{
			name: "ipv4_port_root_listing", host: "192.168.1.100:9000", target: "/?list-type=2",
			wantBucket: "", wantEndpoint: "192.168.1.100:9000", wantTarget: "/?list-type=2", wantHost: HostUnknown,
		},
		{
			name: "ipv6", host: "[::1]", target: "/mybucket/key",
			wantBucket: "mybucket", wantEndpoint: "[::1]", wantTarget: "/mybucket/key", wantHost: HostUnknown,
		},
		{
			name: "ipv6_port", method: "HEAD", host: "[2001:db8::1]:9000", target: "/",
			wantBucket: "", wantEndpoint: "[2001:db8::1]:9000", wantTarget: "/", wantHost: HostUnknown,
		},
		{
			name: "bare_name", host: "localhost", target: "/mybucket/key",
			wantBucket: "mybucket", wantEndpoint: "localhost", wantTarget: "/mybucket/key", wantHost: HostUnknown,
		},
		{
			name: "bare_name_port_root", method: "PUT", host: "localhost:9000", target: "/",
			wantBucket: "", wantEndpoint: "localhost:9000", wantTarget: "/", wantHost: HostUnknown,
		},

		// Odds and ends.
		{
			name: "nothing", host: "", target: "",
			wantBucket: "", wantEndpoint: "", wantTarget: "", wantHost: HostUnknown,
		},
		{
			name: "no_host_header", host: "", target: "/mybucket/key",
			wantBucket: "mybucket", wantEndpoint: "", wantTarget: "/mybucket/key", wantHost: HostUnknown,
		},
		{
			name: "bucket_only", host: "main.lab.example.com", target: "/mybucket",
			wantBucket: "mybucket", wantEndpoint: "main.lab.example.com", wantTarget: "/mybucket", wantHost: HostUnknown,
		},
		{
			name: "unicode_bucket", host: "s3.amazonaws.com", target: "/тест/key",
			wantBucket: "тест", wantEndpoint: "s3.amazonaws.com", wantTarget: "/тест/key", wantHost: HostS3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoints, rejected := NewEndpoints(tt.endpoints)
			assert.Empty(t, rejected)
			method := tt.method
			if method == "" {
				method = "GET"
			}

			got := endpoints.Resolve(method, tt.host, tt.target)

			assert.Equal(t, Address{
				Bucket:   tt.wantBucket,
				Endpoint: tt.wantEndpoint,
				Target:   tt.wantTarget,
				Host:     tt.wantHost,
			}, got)
		})
	}
}

// The operation is detected on the path-style target that Resolve returns.
// These are the requests an AWS SDK sends to AWS; read as path-style, the
// first four are bucket operations on a bucket named after the key.
// TestResolveAWSHostnamesFromTheSDK holds Resolve to the requests the AWS
// SDK for Python builds for each way of addressing S3 in each AWS
// partition: testdata/gen_aws_hostnames.py writes them down.
func TestResolveAWSHostnamesFromTheSDK(t *testing.T) {
	raw, err := os.ReadFile("testdata/aws_hostnames.json")
	if err != nil {
		t.Fatal(err)
	}
	var requests []struct{ Host, Method, Target, Bucket string }
	if err := json.Unmarshal(raw, &requests); err != nil {
		t.Fatal(err)
	}
	if len(requests) < 500 {
		t.Fatalf("testdata holds %d requests, expected several hundred", len(requests))
	}
	wantOp := map[string]S3Operation{"PUT": OpPutObject, "GET": OpListPrefix}
	for _, r := range requests {
		got := Endpoints(nil).Resolve(r.Method, r.Host, r.Target)
		if got.Host != HostS3 || got.Bucket != r.Bucket {
			t.Errorf("%s %s%s: bucket %q, S3 host %v; want bucket %q on an S3 host",
				r.Method, r.Host, r.Target, got.Bucket, got.Host == HostS3, r.Bucket)
			continue
		}
		if op := DetectS3Operation(r.Method, got.Target); op != wantOp[r.Method] {
			t.Errorf("%s %s%s: operation %s, want %s", r.Method, r.Host, r.Target, op, wantOp[r.Method])
		}
	}
}

func TestOperationOfVirtualHostedRequests(t *testing.T) {
	const host = "my-bucket.s3.us-east-1.amazonaws.com"
	tests := []struct {
		method string
		target string
		want   S3Operation
	}{
		{"PUT", "/report.csv", OpPutObject},
		{"GET", "/report.csv", OpGetObject},
		{"HEAD", "/report.csv", OpHeadObject},
		{"DELETE", "/report.csv", OpDeleteObject},
		{"GET", "/logs/2026/app.log", OpGetObject},
		{"PUT", "/logs/2026/app.log", OpPutObject},
		{"GET", "/?list-type=2&prefix=logs%2F", OpListPrefix},
		{"GET", "/", OpListObjects},
		{"GET", "/?encoding-type=url", OpListObjects},
		{"GET", "/?uploads", OpMPUList},
		{"GET", "/?location", OpBucketConfig},
		{"HEAD", "/", OpHeadBucket},
		{"PUT", "/", OpCreateBucket},
		{"DELETE", "/", OpDeleteBucket},
		{"POST", "/?delete", OpDeleteObjects},
		{"POST", "/big.bin?uploads", OpMPUCreate},
		{"PUT", "/big.bin?partNumber=1&uploadId=abc", OpMPUPart},
		{"POST", "/big.bin?uploadId=abc", OpMPUComplete},
		{"DELETE", "/big.bin?uploadId=abc", OpMPUAbort},
		{"GET", "/big.bin?uploadId=abc", OpMPUListParts},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			addr := Endpoints(nil).Resolve(tt.method, host, tt.target)

			assert.Equal(t, "my-bucket", addr.Bucket)
			assert.Equal(t, tt.want, DetectS3Operation(tt.method, addr.Target))
		})
	}
}

func TestNewEndpoints(t *testing.T) {
	endpoints, rejected := NewEndpoints([]string{
		"s3.example.com",
		" S3.Example.COM ",         // the same again
		"https://minio.lab:9000/",  // a URL
		"*.objects.example.org",    // a wildcard record, as in DNS
		"store.example.net.",       // a trailing dot
		"store.example.net:443",    // the same with a port
		"http://gw.example/bucket", // a URL with a path
		"10.0.0.1",                 // an address has no bucket in front
		"[2001:db8::1]:9000",
		"",
		"   ",
		"https://",
		"two words",
		"a.*.example.com",
	})

	assert.Equal(t, Endpoints{"s3.example.com", "minio.lab", "objects.example.org", "store.example.net", "gw.example"}, endpoints)
	assert.Equal(t, []string{"10.0.0.1", "[2001:db8::1]:9000", "", "   ", "https://", "two words", "a.*.example.com"}, rejected)

	endpoints, rejected = NewEndpoints(nil)
	assert.Empty(t, endpoints)
	assert.Empty(t, rejected)
}

func TestSanitizeTarget(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{"no_query", "/bucket/key.txt", "/bucket/key.txt"},
		{"empty_query", "/bucket/key.txt?", "/bucket/key.txt"},
		{"nothing", "", ""},
		{
			"presigned_v4",
			"/bucket/key.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request" +
				"&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host&X-Amz-Security-Token=FwoGZXIvYXdzEXAMPLE" +
				"&X-Amz-Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024",
			"/bucket/key.txt",
		},
		{
			"presigned_v4_lower_case",
			"/bucket/key.txt?x-amz-algorithm=AWS4-HMAC-SHA256&x-amz-credential=AKIAIOSFODNN7EXAMPLE&x-amz-signature=fe5f80f7",
			"/bucket/key.txt",
		},
		{
			"presigned_v2",
			"/bucket/key.txt?AWSAccessKeyId=AKIAIOSFODNN7EXAMPLE&Expires=1767225600&Signature=vjbyPxybdZaNmGa%2ByT272YEAiv4%3D",
			"/bucket/key.txt",
		},
		{
			"presigned_other_cloud",
			"/bucket/key.txt?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc%40example.iam&X-Goog-Signature=247a2aa45f",
			"/bucket/key.txt",
		},
		{
			"presigned_part_upload_keeps_the_part",
			"/bucket/big.bin?partNumber=3&uploadId=VXBsb2FkSWQ&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE&X-Amz-Signature=fe5f80f7",
			"/bucket/big.bin?partNumber=3&uploadId=VXBsb2FkSWQ",
		},
		{
			"presigned_version_keeps_the_version",
			"/bucket/key.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&versionId=3HL4kqtJ&X-Amz-Signature=fe5f80f7&x-id=GetObject",
			"/bucket/key.txt?versionId=3HL4kqtJ&x-id=GetObject",
		},
		{
			"cut_short_by_the_capture_limit",
			"/bucket/key.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE&X-Amz-Sig",
			"/bucket/key.txt",
		},
		{"listing", "/bucket?list-type=2&prefix=a%2F&delimiter=%2F&max-keys=1000", "/bucket?list-type=2&prefix=a%2F&delimiter=%2F&max-keys=1000"},
		{"listing_page", "/bucket?list-type=2&continuation-token=1ueGcxLPRx1Tr&start-after=a%2Fb", "/bucket?list-type=2&continuation-token=1ueGcxLPRx1Tr&start-after=a%2Fb"},
		{"sub_resource", "/bucket?acl", "/bucket?acl"},
		{"multipart_create", "/bucket/big.bin?uploads", "/bucket/big.bin?uploads"},
		{"batch_delete", "/bucket?delete", "/bucket?delete"},
		{"names_in_any_case", "/bucket/big.bin?PartNumber=1&UPLOADID=x", "/bucket/big.bin?PartNumber=1&UPLOADID=x"},
		{"not_s3_api_key", "/v1/models?api_key=sk-live-1234&limit=10", "/v1/models"},
		{"not_s3_tokens", "/oauth/callback?access_token=ya29.a0Af&session=5f2b&id=7", "/oauth/callback"},
		{"question_mark_in_a_value", "/bucket?prefix=a?b&X-Amz-Signature=fe5f80f7", "/bucket?prefix=a?b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, SanitizeTarget(tt.target))
		})
	}
}

// The list of parameters that are written down must not grow a name that
// can hold a credential. continuation-token is the one "token" on it: it
// marks a place in a listing.
func TestKeptParamsHoldNoCredential(t *testing.T) {
	for name := range keptParams {
		assert.Equal(t, strings.ToLower(name), name, "names are compared in lower case")
		for _, word := range []string{"signature", "credential", "security", "secret", "password", "session", "auth", "accesskey", "x-amz-", "x-goog-"} {
			assert.NotContains(t, name, word)
		}
		if name != "continuation-token" {
			assert.NotContains(t, name, "token")
		}
		if strings.Contains(name, "key") {
			assert.Contains(t, []string{"max-keys", "key-marker"}, name)
		}
	}
}
