package http

import (
	"net"
	"strings"
)

// An S3 request names its bucket in one of two places. Path-style puts it
// in the path (https://endpoint/bucket/key); virtual-hosted style puts it
// in the hostname (https://bucket.endpoint/key). AWS SDKs use the second
// for AWS itself and, most of them, the first for an endpoint given by
// URL. The request alone does not say which was used: "/a/b" is key "b" in
// bucket "a", or key "a/b" in the bucket the hostname names. What settles
// it is knowing where the endpoint's name starts, and that is known for
// AWS's hostnames and for the endpoints the operator lists.

// HostKind says what is known about the host a request was sent to.
type HostKind int

const (
	// HostUnknown is a host nothing is known about. It is read as a
	// path-style endpoint.
	HostUnknown HostKind = iota
	// HostS3 is an S3 endpoint: one of AWS's, or one the operator listed.
	HostS3
	// HostNotS3 is an AWS endpoint of another service (DynamoDB, STS, ...).
	// Its requests carry the same x-amz- headers as S3's and are not S3.
	HostNotS3
)

// Address is where a request went.
type Address struct {
	Bucket   string
	Endpoint string
	// Target is the request target in path-style form, /bucket/key?query,
	// whichever way the request was addressed.
	Target string
	Host   HostKind
}

// Endpoints are hostnames of S3 endpoints that are also reached as
// <bucket>.<endpoint>: lower case, without port. Build it with NewEndpoints.
// AWS's own endpoints are known without being listed, so nil is a usable
// value.
type Endpoints []string

// NewEndpoints cleans up a list of endpoints as an operator writes them.
// It accepts a bare hostname, one with a port, a URL and "*.hostname".
// Entries that name no host, or that are an IP address (which has no
// bucket in front of it), are returned in rejected.
func NewEndpoints(names []string) (endpoints Endpoints, rejected []string) {
	seen := map[string]bool{}
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if i := strings.Index(name, "://"); i != -1 {
			name = name[i+3:]
		}
		if i := strings.IndexAny(name, "/?"); i != -1 {
			name = name[:i]
		}
		name = strings.TrimPrefix(name, "*.")
		name, _ = splitHostPort(name)
		if name == "" || strings.ContainsAny(name, " *") || IsIPAddress(name) {
			rejected = append(rejected, raw)
			continue
		}
		if !seen[name] {
			seen[name] = true
			endpoints = append(endpoints, name)
		}
	}
	return endpoints, rejected
}

// Resolve works out the bucket and endpoint of a request from its Host
// header and its target, and rewrites the target to path-style.
func (e Endpoints) Resolve(method, host, target string) Address {
	a := Address{Endpoint: host, Target: target}
	name, port := splitHostPort(host)

	bucket := ""
	// An address or a bare name has no bucket in front of it, so only a
	// dotted name is looked at beyond the operator's list.
	dotted := strings.Contains(name, ".") && !IsIPAddress(host)
	if b, ok := e.bucketOf(name); ok {
		a.Host, bucket = HostS3, b
	} else if b, kind := awsBucket(name); dotted && kind != notAWS {
		switch kind {
		case awsS3:
			a.Host, bucket = HostS3, b
		case awsService:
			a.Host = HostNotS3
		case awsOwnHost:
			// Path-style, and S3 if the request itself says so.
		}
	} else if dotted && isRoot(target) && !listsBuckets(method, target) {
		// An unknown host asked about "/" itself, and not for its list of
		// buckets. A path-style request has no reason to do that; a
		// virtual-hosted one does it for every bucket operation. Take the
		// first label for the bucket.
		bucket, _, _ = strings.Cut(name, ".")
	}

	if bucket != "" {
		a.Bucket = bucket
		a.Endpoint = name[len(bucket)+1:] + port
		if !strings.HasPrefix(target, "/") {
			target = "/" + target
		}
		a.Target = "/" + bucket + target
		return a
	}

	path, _, _ := strings.Cut(target, "?")
	a.Bucket, _, _ = strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return a
}

// bucketOf matches name against the listed endpoints. The longest one that
// fits wins, so that listing both "example.com" and "s3.example.com" does
// what it says. bucket is empty when name is the endpoint itself.
func (e Endpoints) bucketOf(name string) (bucket string, ok bool) {
	best := -1
	for _, endpoint := range e {
		if len(endpoint) <= best {
			continue
		}
		switch {
		case name == endpoint:
			bucket, ok, best = "", true, len(endpoint)
		case strings.HasSuffix(name, "."+endpoint):
			bucket, ok, best = name[:len(name)-len(endpoint)-1], true, len(endpoint)
		}
	}
	return bucket, ok
}

// awsDomains are the domains AWS serves S3 from, one for each of its
// partitions: the commercial and GovCloud regions, the China regions, the
// European Sovereign Cloud, and the isolated regions.
var awsDomains = []string{
	".amazonaws.com", ".amazonaws.com.cn", ".amazonaws.eu",
	".c2s.ic.gov", ".sc2s.sgov.gov", ".cloud.adc-e.uk", ".csp.hci.ic.gov",
}

// awsServiceDomains are the domains of the dual-stack endpoints of AWS
// services other than S3 (sts.us-east-2.api.aws), one for each partition.
// S3's own dual-stack endpoints are in awsDomains
// (s3.dualstack.us-east-2.amazonaws.com).
var awsServiceDomains = []string{
	".api.aws", ".api.amazonwebservices.com.cn", ".api.amazonwebservices.eu",
	".api.aws.ic.gov", ".api.aws.scloud", ".api.cloud-aws.adc-e.uk", ".api.aws.hci.ic.gov",
}

// awsKind says what a hostname in one of AWS's domains is.
type awsKind int

const (
	notAWS     awsKind = iota // not in AWS's domains
	awsS3                     // an S3 endpoint
	awsService                // another AWS service
	awsOwnHost                // a machine of the operator's own: see ownHostLabel
)

// ownHostLabel reports whether label marks a hostname in AWS's domain as
// a machine of the operator's own and not an AWS service: a load
// balancer (name.us-east-1.elb, name.elb.us-east-1), the public name of
// an EC2 instance (ec2-203-0-113-25.us-west-2.compute, and .compute-1
// in us-east-1), or an interface endpoint to somebody's endpoint service
// (vpce-<id>.vpce-svc-<id>.us-east-1.vpce). Any S3 server can be behind
// one of those.
func ownHostLabel(label string) bool {
	return label == "elb" || label == "compute" || label == "compute-1" ||
		strings.HasPrefix(label, "vpce-svc-")
}

// awsBucket reads an AWS hostname and says what it is; for an S3
// endpoint, bucket is what stands in front of the endpoint, empty for a
// path-style request.
//
// Every S3 endpoint has a label that is "s3" or starts with "s3-"
// (s3.us-east-2, s3-us-west-2, s3.dualstack.eu-west-1, s3-accelerate,
// s3-fips, s3-accesspoint, s3express-usw2-az1, ...). A bucket name may
// contain dots and labels of that form too, so it is the last such label
// that starts the endpoint.
//
// An interface endpoint (PrivateLink) has two labels of its own in front
// of that one, what it is for and its ID, and a bucket only in front of
// those:
//
//	[my-bucket.]bucket.vpce-0a1b2c3d-4e5f6a7b.s3.us-east-2.vpce.amazonaws.com
//
// A name that is neither an S3 endpoint nor one of the operator's own
// machines is another AWS service's.
func awsBucket(name string) (bucket string, kind awsKind) {
	for _, domain := range awsServiceDomains {
		if strings.HasSuffix(name, domain) {
			return "", awsService
		}
	}
	rest, aws := "", false
	for _, domain := range awsDomains {
		if strings.HasSuffix(name, domain) {
			rest, aws = strings.TrimSuffix(name, domain), true
			break
		}
	}
	if !aws {
		return "", notAWS
	}
	labels := strings.Split(rest, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		label := labels[i]
		if ownHostLabel(label) {
			return "", awsOwnHost
		}
		if strings.HasPrefix(label, "s3-control") {
			// The S3 Control API (jobs, access points) has the account
			// in front of it and no buckets or objects behind it.
			return "", awsService
		}
		if label == "s3" || strings.HasPrefix(label, "s3-") || strings.HasPrefix(label, "s3express-") {
			front := labels[:i]
			n := len(front)
			switch {
			case n >= 2 && strings.HasPrefix(front[n-1], "vpce-") && hasLabel(labels[i+1:], "vpce"):
				switch front[n-2] {
				case "control":
					return "", awsService
				case "bucket", "accesspoint":
					front = front[:n-2]
				}
			case n >= 1 && label == "s3-global" && front[n-1] == "accesspoint":
				// A Multi-Region Access Point:
				// <alias>.mrap.accesspoint.s3-global.amazonaws.com
				front = front[:n-1]
			}
			return strings.Join(front, "."), awsS3
		}
	}
	return "", awsService
}

// hasLabel reports whether labels holds label.
func hasLabel(labels []string, label string) bool {
	for _, l := range labels {
		if l == label {
			return true
		}
	}
	return false
}

// bucketListParams are the query parameters ListBuckets takes, with the
// operation name that newer SDKs add to every request.
var bucketListParams = map[string]bool{
	"max-buckets": true, "continuation-token": true, "prefix": true,
	"bucket-region": true, "x-id": true,
}

// listsBuckets reports whether a request for "/" can be ListBuckets, the
// one S3 request that is about no bucket.
func listsBuckets(method, target string) bool {
	if HTTPMethod(method) != MethodGET {
		return false
	}
	_, params := splitPath(target)
	for name := range params {
		if !bucketListParams[name] {
			return false
		}
	}
	return true
}

// isRoot reports whether target is "/" with or without a query.
func isRoot(target string) bool {
	path, _, _ := strings.Cut(target, "?")
	return path == "" || path == "/"
}

// splitHostPort splits a Host header value into the hostname, lower-cased
// and without a trailing dot, and the ":port" that followed it, if any.
func splitHostPort(host string) (name, port string) {
	name = host
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, ":"+p
	}
	return strings.ToLower(strings.TrimSuffix(name, ".")), port
}

// keptParams are the S3 query parameters that say what a request was. They
// are the only part of a query string that SanitizeTarget keeps.
var keptParams = func() map[string]bool {
	m := map[string]bool{}
	for _, name := range []string{
		// Listings.
		"list-type", "prefix", "delimiter", "marker", "max-keys",
		"encoding-type", "continuation-token", "start-after", "fetch-owner",
		"versions", "key-marker", "version-id-marker", "max-buckets",
		"bucket-region",
		// Multipart uploads.
		"uploads", "uploadid", "partnumber", "max-uploads",
		"upload-id-marker", "max-parts", "part-number-marker",
		// Objects.
		"versionid", "delete", "restore", "select", "select-type",
		"tagging", "acl", "retention", "legal-hold", "torrent",
		"attributes", "renameobject",
		// Bucket settings.
		"accelerate", "analytics", "cors", "encryption",
		"intelligent-tiering", "inventory", "lifecycle", "location",
		"logging", "metrics", "notification", "object-lock",
		"ownershipcontrols", "policy", "policystatus", "publicaccessblock",
		"replication", "requestpayment", "versioning", "website",
		// The operation name that newer SDKs add.
		"x-id",
	} {
		m[name] = true
	}
	return m
}()

// SanitizeTarget returns a request target that is safe to write down: the
// path, and of the query string only the S3 parameters in keptParams.
//
// A query string can carry a credential. A presigned URL does: whoever
// reads its X-Amz-Signature (with the rest of the URL) can make the request
// until it expires, and X-Amz-Security-Token is a session token. Requests
// that are not S3 at all can carry API keys the same way. Keeping a list of
// what is harmless, and nothing else, covers the ones nobody thought of,
// and a parameter cut short by the capture limit.
func SanitizeTarget(target string) string {
	path, query, found := strings.Cut(target, "?")
	if !found {
		return target
	}
	kept := make([]string, 0, 4)
	for _, param := range strings.Split(query, "&") {
		name, _, _ := strings.Cut(param, "=")
		if keptParams[strings.ToLower(name)] {
			kept = append(kept, param)
		}
	}
	if len(kept) == 0 {
		return path
	}
	return path + "?" + strings.Join(kept, "&")
}
