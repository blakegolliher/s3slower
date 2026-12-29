// Package http provides HTTP request/response parsing for S3 traffic.
package http

import (
	"bytes"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Request holds the parts of an HTTP request head that s3slower uses.
type Request struct {
	Method string
	// Host is the value of the Host header, or without one the server named in
	// the target.
	Host string
	// Path is the request target without the name of a server, which requests
	// to a proxy have in it. If the capture ends within it, it is as much as
	// was captured, less a query parameter whose name may be cut.
	Path string

	// ContentLength is the request body size. For aws-chunked uploads it
	// is x-amz-decoded-content-length (the object size), not the encoded
	// wire size. Only meaningful when HasContentLength is set.
	ContentLength    uint64
	HasContentLength bool

	// HeadersComplete reports whether the blank line ending the header
	// block was seen. The BPF capture is truncated, so a missing header
	// in an incomplete block may simply not have been captured.
	HeadersComplete bool

	// Range is the Range header value (e.g. "bytes=0-65535"), if any.
	Range string

	// CopySource is set when x-amz-copy-source is present (CopyObject,
	// UploadPartCopy): the request carries no body.
	CopySource bool
}

// ParseRequest parses a raw (possibly truncated) HTTP/1.x request head.
// It returns a zero Request for anything that does not start with one.
func ParseRequest(raw []byte) Request {
	h := splitHead(raw)
	method, target, ok := parseRequestLine(h.start, h.startComplete)
	if !ok {
		return Request{}
	}
	var host []byte
	if hasScheme(target) {
		host, target = splitScheme(target, h.startComplete)
	}
	r := Request{Method: string(method), Host: string(host), Path: string(target), HeadersComplete: h.complete}

	var wire, decoded bodyLength
	for rest := h.fields; len(rest) > 0; {
		var name, value []byte
		name, value, rest = nextField(rest)
		switch {
		case isField(name, "host"):
			r.Host = string(value)
		case isField(name, "content-length"):
			wire.add(value)
		case isField(name, "x-amz-decoded-content-length"):
			decoded.add(value)
		case isField(name, "range"):
			r.Range = string(value)
		case isField(name, "x-amz-copy-source"):
			r.CopySource = true
		}
	}

	// The decoded length wins regardless of header order.
	length := wire
	if decoded.known {
		length = decoded
	}
	r.ContentLength, r.HasContentLength = length.value, length.known
	return r
}

// Response holds the parts of an HTTP response head that s3slower uses.
type Response struct {
	// StatusCode is 0 if no whole, valid status was captured.
	StatusCode int

	// ContentLength is only meaningful when HasContentLength is set: a
	// length that is missing, cut short or malformed is not a length of 0.
	ContentLength    uint64
	HasContentLength bool

	// Chunked is set if the body comes with a transfer encoding, which is
	// around it and not part of it: see ChunkedPayload.
	Chunked bool

	// HeaderLen is the length of the header block including the final
	// blank line, or 0 if the end of the block was not captured.
	HeaderLen int
}

// ParseResponse parses a raw (possibly truncated) HTTP/1.x response head.
// Interim (1xx) responses in front of the final one are passed over; one that
// nothing follows is returned itself. Anything else gives a zero Response.
func ParseResponse(raw []byte) Response {
	skipped := 0
	for {
		h := splitHead(raw[skipped:])
		status := parseStatusLine(h.start)
		if status == 0 {
			return Response{}
		}
		if status < 200 && h.complete && skipped+h.size < len(raw) {
			skipped += h.size
			continue
		}

		r := Response{StatusCode: status}
		if h.complete {
			r.HeaderLen = skipped + h.size
		}
		var length bodyLength
		for rest := h.fields; len(rest) > 0; {
			var name, value []byte
			name, value, rest = nextField(rest)
			switch {
			case isField(name, "content-length"):
				length.add(value)
			case isField(name, "transfer-encoding"):
				// identity is none, from before RFC 9112 dropped it.
				r.Chunked = r.Chunked || !bytes.EqualFold(value, []byte("identity"))
			}
		}
		// A transfer encoding overrides the length (RFC 9112, 6.3).
		if !r.Chunked {
			r.ContentLength, r.HasContentLength = length.value, length.known
		}
		return r
	}
}

// ChunkedPayload returns how much payload there is in the first arrived bytes of
// a chunked body (RFC 9112, 7.1), the first of which are captured. Behind the
// chunk that the capture ends in there is no telling the payload from what
// frames it, so nothing is counted there.
func ChunkedPayload(captured []byte, arrived uint64) uint64 {
	var payload, at uint64
	for at < uint64(len(captured)) {
		line, rest, whole := cutLine(captured[at:])
		if !whole {
			break
		}
		digits, _, _ := bytes.Cut(line, []byte(";")) // an extension follows
		size, err := strconv.ParseUint(string(bytes.TrimSpace(digits)), 16, 63)
		if err != nil || size == 0 {
			break
		}
		at = uint64(len(captured) - len(rest))
		if arrived < at+size {
			return payload + arrived - min(at, arrived)
		}
		payload += size
		at += size
		if at >= uint64(len(captured)) {
			break
		}
		end, rest, whole := cutLine(captured[at:])
		if !whole || len(end) > 0 {
			break
		}
		at = uint64(len(captured) - len(rest))
	}
	return payload
}

// ParseIPAddress returns the IP address in s, which may be in brackets and
// have a port after it ("1.2.3.4:9000", "[::1]:9000", "::1").
func ParseIPAddress(s string) (addr netip.Addr, ok bool) {
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.Trim(s, "[]")
	}
	addr, err = netip.ParseAddr(host)
	return addr.Unmap(), err == nil
}

// IsIPAddress reports whether s is an IP address, with or without a port.
func IsIPAddress(s string) bool {
	_, ok := ParseIPAddress(s)
	return ok
}

// IsLikelyS3Traffic checks whether the head of a raw HTTP request has AWS
// signature markers (x-amz-*) in its target or its headers, which sets S3
// apart from unrelated HTTP traffic (Prometheus scrapes, Grafana queries). The
// body is not looked at: anything can be in there.
func IsLikelyS3Traffic(data []byte) bool {
	if h := splitHead(data); h.complete {
		data = data[:h.size]
	}
	lower := bytes.ToLower(data)
	return bytes.Contains(lower, []byte("x-amz-")) ||
		bytes.Contains(lower, []byte("aws4-hmac-sha256"))
}

// HTTPMethod represents an HTTP method.
type HTTPMethod string

const (
	MethodGET    HTTPMethod = "GET"
	MethodPUT    HTTPMethod = "PUT"
	MethodPOST   HTTPMethod = "POST"
	MethodDELETE HTTPMethod = "DELETE"
	MethodHEAD   HTTPMethod = "HEAD"
)

// S3Operation represents an S3 operation type.
type S3Operation string

const (
	OpGetObject      S3Operation = "GET_OBJECT"
	OpGetObjectRange S3Operation = "GET_OBJECT_RANGE"
	OpPutObject      S3Operation = "PUT_OBJECT"
	OpCopyObject     S3Operation = "COPY_OBJECT"
	OpDeleteObject   S3Operation = "DELETE_OBJECT"
	OpDeleteObjects  S3Operation = "DELETE_OBJECTS"
	OpHeadObject     S3Operation = "HEAD_OBJECT"
	OpListObjects    S3Operation = "LIST_OBJECTS"
	OpListPrefix     S3Operation = "LIST_PREFIX"
	OpListBuckets    S3Operation = "LIST_BUCKETS"
	OpMPUCreate      S3Operation = "MPU_CREATE"
	OpMPUPart        S3Operation = "MPU_PART"
	OpMPUComplete    S3Operation = "MPU_COMPLETE"
	OpMPUAbort       S3Operation = "MPU_ABORT"
	OpMPUList        S3Operation = "MPU_LIST"
	OpMPUListParts   S3Operation = "MPU_LIST_PARTS"
	OpCreateBucket   S3Operation = "CREATE_BUCKET"
	OpDeleteBucket   S3Operation = "DELETE_BUCKET"
	OpHeadBucket     S3Operation = "HEAD_BUCKET"
	OpBucketConfig   S3Operation = "BUCKET_CONFIG"
	OpObjectConfig   S3Operation = "OBJECT_CONFIG"
	OpUnknown        S3Operation = "UNKNOWN"
)

// listParams are query parameters that mark a bucket GET as a listing
// (ListObjects v1/v2, ListObjectVersions) rather than a bucket
// sub-resource read such as ?location or ?versioning.
var listParams = []string{
	"list-type", "prefix", "delimiter", "marker", "max-keys", "encoding-type",
	"continuation-token", "start-after", "fetch-owner", "versions",
}

// objectConfigParams are the query parameters that turn a request for a
// key into one about that object's settings: its tags, ACL, retention,
// legal hold, attributes or torrent, or a request to restore it. No
// object data goes either way, so such a request is not a GET_OBJECT,
// PUT_OBJECT or DELETE_OBJECT.
var objectConfigParams = []string{
	"tagging", "acl", "retention", "legal-hold", "attributes", "torrent", "restore",
}

// splitPath splits a request target into its path and the set of
// (lowercased) query parameter names.
func splitPath(target string) (path string, params map[string]bool) {
	path = target
	params = map[string]bool{}
	idx := strings.Index(target, "?")
	if idx == -1 {
		return path, params
	}
	path = target[:idx]
	for _, kv := range strings.Split(target[idx+1:], "&") {
		if kv == "" {
			continue
		}
		if eq := strings.Index(kv, "="); eq != -1 {
			kv = kv[:eq]
		}
		// What signs a request in its URL is left out: a presigned
		// request is for what the same request with its signature in
		// the headers is for. So is x-id, the operation's name, which
		// newer SDKs add to every request.
		if name := strings.ToLower(kv); name != "x-id" && !isAuthParam(name) {
			params[name] = true
		}
	}
	return path, params
}

// isAuthParam reports whether a (lowercased) query parameter is one that
// a presigned URL adds: X-Amz-Algorithm, X-Amz-Credential,
// X-Amz-Signature, X-Amz-Security-Token and the headers signed along
// with them, the same for Google's interoperable API, and the three of
// the older signature. They say who is asking, not what for.
func isAuthParam(name string) bool {
	switch name {
	case "awsaccesskeyid", "signature", "expires", "googleaccessid":
		return true
	}
	return strings.HasPrefix(name, "x-amz-") || strings.HasPrefix(name, "x-goog-")
}

// isBucketOnlyPath reports whether a path-style path, without its query, names
// a bucket and no key. Only the first slash after the bucket separates the
// two; any other belongs to the key, so "/b/" is bucket b and "/b//" is the
// key "/" in it.
func isBucketOnlyPath(path string) bool {
	bucket, key, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return bucket != "" && key == ""
}

// DetectS3Operation determines the S3 operation from method and target.
// The target has to be path-style (/bucket/key): for a request that had
// its bucket in the hostname, pass the Target that Endpoints.Resolve
// returns.
func DetectS3Operation(method, target string) S3Operation {
	path, params := splitPath(target)
	root := path == "" || path == "/"
	bucketOnly := isBucketOnlyPath(path)

	switch HTTPMethod(method) {
	case MethodGET:
		switch {
		case params["list-type"]:
			return OpListPrefix
		case root:
			// Path-style: a GET of / lists buckets, whatever its
			// parameters (max-buckets, continuation-token, prefix, x-id).
			return OpListBuckets
		case params["uploads"]:
			return OpMPUList
		case params["uploadid"]:
			return OpMPUListParts
		case params["prefix"]:
			return OpListPrefix
		case bucketOnly:
			if len(params) == 0 || hasAny(params, listParams) {
				return OpListObjects
			}
			return OpBucketConfig
		case hasAny(params, objectConfigParams):
			return OpObjectConfig
		}
		// A key may end in a slash ("folder" markers do): a GET of it is
		// still a GET of an object. Listings name their prefix in the
		// query, never in the path.
		return OpGetObject

	case MethodPUT:
		if params["partnumber"] {
			return OpMPUPart
		}
		if bucketOnly {
			if len(params) == 0 {
				return OpCreateBucket
			}
			return OpBucketConfig
		}
		if !root && hasAny(params, objectConfigParams) {
			return OpObjectConfig
		}
		return OpPutObject

	case MethodPOST:
		switch {
		case params["uploads"]:
			return OpMPUCreate
		case params["uploadid"]:
			return OpMPUComplete
		case params["delete"]:
			return OpDeleteObjects
		case !root && !bucketOnly && hasAny(params, objectConfigParams):
			return OpObjectConfig
		}
		return OpUnknown

	case MethodDELETE:
		if params["uploadid"] {
			return OpMPUAbort
		}
		if bucketOnly {
			if len(params) == 0 {
				return OpDeleteBucket
			}
			return OpBucketConfig
		}
		if !root && hasAny(params, objectConfigParams) {
			return OpObjectConfig
		}
		return OpDeleteObject

	case MethodHEAD:
		if bucketOnly {
			return OpHeadBucket
		}
		return OpHeadObject
	}

	return OpUnknown
}

// ClassifyRequest refines DetectS3Operation with header information:
// a GET with a Range header is a ranged read, and a PUT carrying
// x-amz-copy-source is a server-side copy.
func ClassifyRequest(r Request) S3Operation {
	op := DetectS3Operation(r.Method, r.Path)
	switch {
	case op == OpGetObject && r.Range != "":
		return OpGetObjectRange
	case op == OpPutObject && r.CopySource:
		return OpCopyObject
	}
	return op
}

func hasAny(params map[string]bool, names []string) bool {
	for _, n := range names {
		if params[n] {
			return true
		}
	}
	return false
}
