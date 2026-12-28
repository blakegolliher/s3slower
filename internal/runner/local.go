package runner

import (
	"context"
	"net"
	"strings"
)

// collectLocalAddrsFast returns the set of self-identifying addresses that
// can be gathered without hitting DNS: loopback, the resolved hostname, and
// every interface IP. Reverse-DNS names are added later by
// resolveLocalAddrs so a slow resolver never delays startup.
func collectLocalAddrsFast(hostname string) map[string]bool {
	addrs := map[string]bool{
		"127.0.0.1": true,
		"::1":       true,
		"localhost": true,
	}
	if hostname != "" {
		addrs[hostname] = true
	}
	// Without the interfaces' addresses, requests to this machine by one of
	// them are taken for requests to another.
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			if ipNet, ok := a.(*net.IPNet); ok {
				addrs[ipNet.IP.String()] = true
			}
		}
	}
	return addrs
}

// resolveLocalAddrs augments r.localAddrs with reverse-DNS names for every
// local IP (e.g. 192.0.2.10 -> host1.example.com), until ctx is canceled.
// Called once from New in its own goroutine; safe to skip failures.
func (r *Runner) resolveLocalAddrs(ctx context.Context) {
	r.localAddrsMu.RLock()
	ips := make([]string, 0, len(r.localAddrs))
	for a := range r.localAddrs {
		ips = append(ips, a)
	}
	r.localAddrsMu.RUnlock()

	for _, ip := range ips {
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			continue
		}
		r.localAddrsMu.Lock()
		for _, name := range names {
			r.localAddrs[strings.TrimSuffix(name, ".")] = true
		}
		r.localAddrsMu.Unlock()
	}
}

// isLocalEndpoint checks if an endpoint (host or host:port) belongs to
// this machine. Uses net.SplitHostPort so IPv6 literals like "[::1]:9000",
// "::1", and "fe80::1" are handled correctly — collectLocalAddrsFast
// stores unbracketed forms, so a naive strings.LastIndex(":") split
// misses every IPv6 case.
func (r *Runner) isLocalEndpoint(endpoint string) bool {
	host := endpoint
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	r.localAddrsMu.RLock()
	defer r.localAddrsMu.RUnlock()
	return r.localAddrs[host]
}
