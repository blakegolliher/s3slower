package http

import (
	"bytes"
	"math"
	"strconv"
)

// A capture is the first bytes of a message: its head, then perhaps some of
// its body, cut off at the capture limit or where the client's write ended.
// Nothing here looks past the head, and a line that may have been cut is not
// taken for a whole one.

// head is the part of a captured message in front of its body.
type head struct {
	start         []byte // the request or status line
	startComplete bool   // its end was captured
	fields        []byte // the header lines captured whole, with their ends
	complete      bool   // the empty line that ends the head was captured
	size          int    // of the whole head with that line, if complete
}

func splitHead(raw []byte) head {
	var h head
	var rest []byte
	h.start, rest, h.startComplete = cutLine(raw)
	h.fields = rest
	for len(rest) > 0 {
		line, after, whole := cutLine(rest)
		if !whole {
			break
		}
		if len(line) == 0 {
			h.complete, h.size = true, len(raw)-len(after)
			break
		}
		rest = after
	}
	// Without the empty line, or a last line that was cut.
	h.fields = h.fields[:len(h.fields)-len(rest)]
	return h
}

// cutLine takes the first line off b. Lines end in CRLF; one that ends in LF
// alone is a line too, as it is to servers (RFC 9112, 2.2). Were it not, the
// headers of a client that writes them so would be part of the request line,
// and be logged with it. whole is false, and rest empty, if the line has no
// end.
func cutLine(b []byte) (line, rest []byte, whole bool) {
	line, rest, whole = bytes.Cut(b, []byte("\n"))
	if whole {
		line = bytes.TrimSuffix(line, []byte("\r"))
	}
	return line, rest, whole
}

// nextField takes the first line off fields. The name is nil for a line that
// is not a header field.
func nextField(fields []byte) (name, value, rest []byte) {
	line, rest, _ := cutLine(fields)
	name, value, ok := bytes.Cut(line, []byte(":"))
	if !ok {
		return nil, nil, rest
	}
	return bytes.TrimSpace(name), bytes.TrimSpace(value), rest
}

// isField reports whether name is the header field called want.
func isField(name []byte, want string) bool {
	return len(name) == len(want) && bytes.EqualFold(name, []byte(want))
}

// maxContentLength is the largest body size taken from a header. It is the
// largest that fits a signed 64-bit integer, which is what servers and
// clients count in, and is far beyond any object.
const maxContentLength = math.MaxInt64

// bodyLength is what the length fields of a head say about its body. Once one
// is malformed, or two disagree, none of them can be trusted.
type bodyLength struct {
	value uint64
	known bool // value can be used; 0 is a value like any other
	bad   bool
}

func (l *bodyLength) add(field []byte) {
	// Digits only: ParseUint takes neither a sign nor a separator.
	n, err := strconv.ParseUint(string(field), 10, 64)
	switch {
	case err != nil, n > maxContentLength, l.known && n != l.value:
		*l = bodyLength{bad: true}
	case !l.bad:
		l.value, l.known = n, true
	}
}

// parseRequestLine splits "METHOD target HTTP/1.x". If the line is not
// complete the version may be missing and the target cut.
func parseRequestLine(line []byte, complete bool) (method, target []byte, ok bool) {
	method, rest, ok := bytes.Cut(line, []byte(" "))
	if !ok || !isMethod(method) {
		return nil, nil, false
	}
	target = rest
	// A target has no spaces in it. One that does all the same is taken
	// whole: the request was made, whatever the server says to it.
	if i := bytes.LastIndexByte(rest, ' '); i != -1 {
		target = rest[:i]
		if complete && !isHTTP1(rest[i+1:]) {
			return nil, nil, false
		}
	} else if complete {
		return nil, nil, false
	} else {
		target = withoutCutParam(target)
	}
	if !bytes.HasPrefix(target, []byte("/")) && !hasScheme(target) {
		return nil, nil, false
	}
	// Control characters are another matter: no server takes them.
	if bytes.ContainsFunc(target, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return nil, nil, false
	}
	return method, target, true
}

// hasScheme reports whether target has the server's name in it, as the target
// of a request to an HTTP proxy does.
func hasScheme(target []byte) bool {
	return bytes.HasPrefix(target, []byte("http://")) || bytes.HasPrefix(target, []byte("https://"))
}

// splitScheme splits a target with a scheme into the server's name and the
// target the server will get. The name is nil if it may have been cut.
func splitScheme(target []byte, complete bool) (host, path []byte) {
	_, rest, _ := bytes.Cut(target, []byte("://"))
	i := bytes.IndexAny(rest, "/?")
	switch {
	case i != -1:
		host, path = rest[:i], rest[i:]
	case complete:
		host = rest
	}
	host = host[bytes.LastIndexByte(host, '@')+1:] // a password can be before it
	if !bytes.HasPrefix(path, []byte("/")) {
		path = append([]byte("/"), path...)
	}
	return host, path
}

// withoutCutParam removes the last query parameter of a target that was cut
// off, unless a "=" shows that its name is whole. "uploa" is not "uploads".
func withoutCutParam(target []byte) []byte {
	query := bytes.IndexByte(target, '?')
	if query == -1 {
		return target
	}
	last := query + bytes.LastIndexAny(target[query:], "?&")
	if bytes.IndexByte(target[last:], '=') != -1 {
		return target
	}
	return target[:last]
}

func isMethod(b []byte) bool {
	for _, c := range b {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return len(b) > 0
}

// isHTTP1 reports whether b is "HTTP/1." and a digit.
func isHTTP1(b []byte) bool {
	return len(b) == len("HTTP/1.1") && bytes.HasPrefix(b, []byte("HTTP/1.")) && isDigit(b[7])
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// parseStatusLine returns the code in "HTTP/1.x NNN reason", or 0 unless
// it is three digits from 100 to 599. The line may be cut after the code.
func parseStatusLine(line []byte) int {
	const start, end = len("HTTP/1.1 "), len("HTTP/1.1 200")
	if len(line) < end || !isHTTP1(line[:start-1]) || line[start-1] != ' ' ||
		len(line) > end && line[end] != ' ' {
		return 0
	}
	code := 0
	for _, c := range line[start:end] {
		if !isDigit(c) {
			return 0
		}
		code = code*10 + int(c-'0')
	}
	if code < 100 || code > 599 {
		return 0
	}
	return code
}
