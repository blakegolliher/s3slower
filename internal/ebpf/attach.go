package ebpf

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/cilium/ebpf/link"

	"github.com/s3slower/s3slower/internal/event"
)

// Probes go on in groups. Those of a group are of use only together: a read
// is recorded where it begins and reported where it returns, and one half
// without the other fills a map in the kernel with reads that never end.

// probe is a BPF program on a function, or on a tracepoint.
type probe struct {
	program string
	symbols []string // the function's names; the first that can be probed
	ret     bool     // where the function returns, not where it begins
	exitOf  string   // no function, but where this system call returns
}

func (p probe) String() string {
	if p.exitOf != "" {
		return p.program + " to the return of " + p.exitOf
	}
	return p.program + " to " + strings.Join(p.symbols, " or ")
}

type probeGroup struct {
	probes    []probe
	otherwise []probe // go on in their place if they cannot
	responses bool    // it sees responses; without any that does nothing is reported
	optional  bool    // the others are of use without it
}

// syscallProbes lists where the plain-HTTP programs attach. Each program
// reads the system call's arguments from the registers, so it needs a
// function that takes them directly: ksys_write, __sys_sendto, do_writev
// and their like on kernels from 4.17 on, sys_write, sys_sendto and
// sys_writev before that.
//
// The __x64_sys_* wrappers are deliberately not tried: they take a single
// pt_regs pointer, so a probe there attaches without error and then reads
// garbage for every argument.
var syscallProbes = []probeGroup{
	// Without this one hardly any plain-HTTP request is ever seen.
	{probes: []probe{{program: "kprobe_sys_write", symbols: []string{"ksys_write", "sys_write"}}}},
	receiveProbes("read", "ksys_read", "sys_read"),
	// Python and curl send and receive with sendto/recvfrom.
	{optional: true, probes: []probe{{program: "kprobe_sys_sendto", symbols: []string{"__sys_sendto", "sys_sendto"}}}},
	receiveProbes("recvfrom", "__sys_recvfrom", "sys_recvfrom"),
	// hyper (the AWS SDK for Rust) and Netty send a request as a vector,
	// headers then body; .NET and Boost.Asio send and receive with
	// sendmsg/recvmsg.
	{optional: true, probes: []probe{{program: "kprobe_sys_writev", symbols: []string{"do_writev", "sys_writev"}}}},
	{optional: true, probes: []probe{{program: "kprobe_sys_sendmsg", symbols: []string{"__sys_sendmsg", "sys_sendmsg"}}}},
	// Only counts how much of an upload has been sent.
	{optional: true, probes: []probe{{program: "kprobe_sys_sendfile", symbols: []string{"do_sendfile"}}}},
	// Tells a request on a new connection from the rest of one that was given
	// up on the connection that had its file descriptor before.
	{optional: true, probes: []probe{{program: "kprobe_sys_connect", symbols: []string{"__sys_connect", "sys_connect"}}}},
	receiveProbes("readv", "do_readv", "sys_readv"),
	receiveProbes("recvmsg", "__sys_recvmsg", "sys_recvmsg"),
	// 32-bit programs: the tracepoints do not tell of their system calls. These
	// are functions no other program uses. A vector of theirs is not understood.
	{optional: true, probes: []probe{{program: "kretprobe_read_exit", symbols: []string{"__ia32_sys_read"}, ret: true}}},
	{optional: true, probes: []probe{{program: "kretprobe_read_exit", symbols: []string{"__ia32_compat_sys_recvfrom"}, ret: true}}},
	{optional: true, probes: []probe{{program: "kretprobe_read_exit", symbols: []string{"__ia32_compat_sys_socketcall"}, ret: true}}},
}

// receiveProbes returns the probes for a system call that receives, which is
// one of these functions. Its return is seen at a tracepoint: a kretprobe
// misses some, and slows all of them down (see tracepoint_read_exit), but is
// better than nothing where the kernel has no such tracepoint or does not show
// it, as in a container without tracefs.
func receiveProbes(call string, functions ...string) probeGroup {
	begins := probe{program: "kprobe_sys_" + call, symbols: functions}
	return probeGroup{
		optional: true, responses: true,
		probes:    []probe{begins, {program: "tracepoint_read_exit", exitOf: call}},
		otherwise: []probe{begins, {program: "kretprobe_read_exit", symbols: functions, ret: true}},
	}
}

// libraryProbes returns the probes for a TLS library, or nil if the mode is
// not that of one.
func libraryProbes(mode ProbeMode) []probeGroup {
	send := func(symbol, program string) probeGroup {
		return probeGroup{probes: []probe{{program: program, symbols: []string{symbol}}}}
	}
	receive := func(symbol, program, retProgram string) probeGroup {
		return probeGroup{responses: true, probes: []probe{
			{program: program, symbols: []string{symbol}},
			{program: retProgram, symbols: []string{symbol}, ret: true},
		}}
	}
	optional := func(g probeGroup) probeGroup {
		g.optional = true
		return g
	}
	// What was pending on a connection that ends is not to be taken for part
	// of the next one, which may have its address.
	free := func(symbol string) probeGroup { return optional(send(symbol, "uprobe_tls_free")) }

	switch mode {
	case ProbeModeOpenSSL:
		return []probeGroup{
			send("SSL_write", "uprobe_ssl_write"),
			receive("SSL_read", "uprobe_ssl_read", "uretprobe_ssl_read"),
			// Modern OpenSSL 3.x / Python 3.10+ uses the _ex variants exclusively.
			// SSL_write_ex has the same entry args (ssl, buf, size) so reuses the write probe.
			// SSL_read_ex returns 1/0 (not byte count) so needs dedicated probes
			// that read the actual count from the 4th param (size_t *readbytes).
			// Optional because older OpenSSL may not export these symbols.
			optional(send("SSL_write_ex", "uprobe_ssl_write")),
			optional(receive("SSL_read_ex", "uprobe_ssl_read_ex", "uretprobe_ssl_read_ex")),
			free("SSL_free"),
		}
	case ProbeModeGnuTLS:
		return []probeGroup{
			send("gnutls_record_send", "uprobe_gnutls_send"),
			receive("gnutls_record_recv", "uprobe_gnutls_recv", "uretprobe_gnutls_recv"),
			free("gnutls_deinit"),
		}
	case ProbeModeNSS:
		return []probeGroup{
			send("PR_Write", "uprobe_pr_write"),
			receive("PR_Read", "uprobe_pr_read", "uretprobe_pr_read"),
			free("PR_Close"),
		}
	case ProbeModeS2N:
		// s2n_send/s2n_recv have the same arg layout as SSL_write/SSL_read
		// (ctx, buf, size) so we reuse the SSL BPF programs.
		return []probeGroup{
			send("s2n_send", "uprobe_ssl_write"),
			receive("s2n_recv", "uprobe_ssl_read", "uretprobe_ssl_read"),
			free("s2n_connection_free"),
		}
	}
	return nil
}

var errNoResponses = errors.New("no probe for responses could be attached, so no request would be reported")

// attachGroups attaches groups of probes. If it fails nothing it has attached
// is left. An optional group that cannot be attached is left out and reported.
func attachGroups(groups []probeGroup, attach func(probe) (io.Closer, error)) ([]io.Closer, error) {
	var attached []io.Closer
	responses := false
	var second error // why the second best had to do
	for _, group := range groups {
		links, err := attachAll(group.probes, attach)
		if err != nil && group.otherwise != nil {
			first := err
			if links, err = attachAll(group.otherwise, attach); err == nil {
				second = first
			}
		}
		if err != nil {
			err = fmt.Errorf("failed to attach %w", err)
			if !group.optional {
				closeAll(attached)
				return nil, err
			}
			// A library without the function is an older one, whose
			// programs do not call it either.
			if !errors.Is(err, link.ErrNoSymbol) {
				event.Messagef("warning: %v", err)
			}
			continue
		}
		attached = append(attached, links...)
		responses = responses || group.responses
	}
	if !responses {
		closeAll(attached)
		return nil, errNoResponses
	}
	if second != nil {
		event.Messagef("warning: responses over plain HTTP can be missed while many threads on this host "+
			"wait for input, and reading is slower for all of them: failed to attach %v", second)
	}
	return attached, nil
}

// attachAll attaches all of the probes or, if it fails, none.
func attachAll[P fmt.Stringer](probes []P, attach func(P) (io.Closer, error)) ([]io.Closer, error) {
	var attached []io.Closer
	for _, p := range probes {
		l, err := attach(p)
		if err != nil {
			closeAll(attached)
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		attached = append(attached, l)
	}
	return attached, nil
}

func closeAll(links []io.Closer) {
	for _, l := range links {
		l.Close()
	}
}

// goProbe is a BPF program at a place in a Go program.
type goProbe struct {
	program string
	symbol  string // names the probe; the address is what places it
	address uint64
	offset  uint64
}

func (p goProbe) String() string {
	return fmt.Sprintf("%s at %s+%#x", p.program, p.symbol, p.offset)
}

// goProbes returns the probes for a Go program that has crypto/tls.
func goProbes(points *GoTLSProbePoints) []goProbe {
	probes := []goProbe{
		{"uprobe_go_tls_write", goTLSWrite, points.Write, 0},
		{"uprobe_go_tls_read", goTLSRead, points.Read, 0},
	}
	for _, offset := range points.ReadReturns {
		probes = append(probes, goProbe{"uretprobe_go_tls_read", goTLSRead, points.Read, offset})
	}
	if points.Close != 0 {
		probes = append(probes, goProbe{"uprobe_go_tls_close", goTLSClose, points.Close, 0})
	}
	return probes
}
