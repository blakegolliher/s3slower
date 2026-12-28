package runner

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsLocalEndpoint(t *testing.T) {
	r := &Runner{
		localAddrs: map[string]bool{
			"127.0.0.1":      true,
			"::1":            true,
			"localhost":      true,
			"fe80::1":        true,
			"192.0.2.10":     true,
			"host.local":     true,
			"2001:db8::dead": true,
		},
	}

	cases := []struct {
		endpoint string
		want     bool
	}{
		// IPv4 with and without port.
		{"127.0.0.1", true},
		{"127.0.0.1:9000", true},
		{"192.0.2.10:443", true},
		{"8.8.8.8:443", false},

		// IPv6 in the bracketed host:port form that HTTP parsers emit.
		{"[::1]:9000", true},
		{"[fe80::1]:80", true},
		{"[2001:db8::dead]:443", true},

		// Bare IPv6, no port. The old LastIndex(":") split mangled these.
		{"::1", true},
		{"fe80::1", true},
		{"2001:db8::dead", true},

		// Hostnames with and without port.
		{"localhost", true},
		{"localhost:9000", true},
		{"host.local", true},
		{"host.local:80", true},
		{"example.com:443", false},
	}

	for _, tc := range cases {
		got := r.isLocalEndpoint(tc.endpoint)
		assert.Equalf(t, tc.want, got, "isLocalEndpoint(%q)", tc.endpoint)
	}
}
