package ebpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/cilium/ebpf/link"

	"github.com/s3slower/s3slower/internal/event"
)

// Probes go on in groups. Those of a group are of use only together: a read
// is recorded where it begins and reported where it returns, and one half
// without the other fills a map in the kernel with reads that never end.
//
// Where a write returns, how much it took is counted. If that is not seen it is
// taken to be all it was given, so the probes there go on before those where
// writes begin.

// probe is a BPF program on a function, or on a tracepoint.
type probe struct {
	program string
	symbol  string // the function
	ret     bool   // where the function returns, not where it begins
	syscall string // no function, but this tracepoint of the group syscalls
}

func (p probe) String() string { return p.program + " to " + p.symbol + p.syscall }

type probeGroup struct {
	probes    []probe
	otherwise []probe // go on in their place if they cannot
	responses bool    // it sees responses; without any that does nothing is reported
	optional  bool    // the others are of use without it
	notAlways bool    // not every kernel has the function, or needs to
}

// syscallProbes lists where the plain-HTTP programs attach. Each program
// reads the system call's arguments from the registers, so it needs a
// function that takes them directly: ksys_write, __sys_sendto, do_writev
// and their like. The __x64_sys_* functions, which call those, take a single
// pointer to the registers: a probe there attaches without error and then
// reads garbage for every argument.
//
// The names are those of Linux 5.6 to 7.4. One that a kernel lacks must not
// have the form sys_<name>: the ebpf package tries __x64_sys_<name> next.
var syscallProbes = []probeGroup{
	sendReturns("write"), sendReturns("sendto"), sendReturns("writev"), sendReturns("sendmsg"), sendReturns("sendfile64"),
	// Without this one hardly any plain-HTTP request is ever seen.
	{probes: []probe{{program: "kprobe_sys_write", symbol: "ksys_write"}}},
	receiveProbes("read", "ksys_read"),
	// Python and curl send and receive with sendto/recvfrom.
	{optional: true, probes: []probe{{program: "kprobe_sys_sendto", symbol: "__sys_sendto"}}},
	receiveProbes("recvfrom", "__sys_recvfrom"),
	// hyper (the AWS SDK for Rust) and Netty send a request as a vector,
	// headers then body; .NET and Boost.Asio send and receive with
	// sendmsg/recvmsg.
	{optional: true, probes: []probe{{program: "kprobe_sys_writev", symbol: "do_writev"}}},
	{optional: true, probes: []probe{{program: "kprobe_sys_sendmsg", symbol: "__sys_sendmsg"}}},
	// Only counts how much of an upload has been sent.
	{optional: true, probes: []probe{{program: "kprobe_sys_sendfile", symbol: "do_sendfile"}}},
	receiveProbes("readv", "do_readv"),
	receiveProbes("recvmsg", "__sys_recvmsg"),
	// These two tell what comes on a new connection, or from a file, from the
	// answer to a request that was given up on the connection that had its
	// file descriptor before. Where there are no tracepoints, receiveProbes
	// have said so.
	{optional: true, probes: []probe{{program: "kprobe_sys_connect", symbol: "__sys_connect"}}},
	{optional: true, notAlways: true, probes: []probe{{program: "tracepoint_close", syscall: "sys_enter_close"}}},
	// 32-bit programs: the tracepoints do not tell of their system calls. These
	// are functions no other program uses, and that a kernel which does not run
	// such programs does not have. A vector of theirs is not understood.
	{optional: true, notAlways: true, probes: []probe{{program: "kretprobe_sys_read", symbol: "__ia32_sys_read", ret: true}}},
	{optional: true, notAlways: true, probes: []probe{{program: "kretprobe_sys_recvfrom", symbol: "__ia32_compat_sys_recvfrom", ret: true}}},
	{optional: true, notAlways: true, probes: []probe{{program: "kretprobe_sys_recvfrom", symbol: "__ia32_compat_sys_socketcall", ret: true}}},
}

// sendReturns returns the probe where a system call that sends returns. Where
// there are no tracepoints, receiveProbes have said so.
func sendReturns(call string) probeGroup {
	return probeGroup{
		optional: true, notAlways: true,
		probes: []probe{{program: "tracepoint_exit_" + call, syscall: "sys_exit_" + call}},
	}
}

// receiveProbes returns the probes for a system call that receives, which is
// this function. Its return is seen at a tracepoint: a kretprobe misses some,
// and slows all of them down (see READ_RETURN), but is better than
// nothing where the kernel has no such tracepoint or does not show it, as in a
// container without tracefs.
func receiveProbes(call, function string) probeGroup {
	begins := probe{program: "kprobe_sys_" + call, symbol: function}
	return probeGroup{
		optional: true, responses: true,
		probes:    []probe{begins, {program: "tracepoint_exit_" + call, syscall: "sys_exit_" + call}},
		otherwise: []probe{begins, {program: "kretprobe_sys_" + call, symbol: function, ret: true}},
	}
}

// libraryProbes returns the probes for a TLS library, or nil if the mode is
// not that of one.
func libraryProbes(mode ProbeMode) []probeGroup {
	send := func(symbol, program, retProgram string) probeGroup {
		return probeGroup{probes: []probe{
			{program: retProgram, symbol: symbol, ret: true},
			{program: program, symbol: symbol},
		}}
	}
	receive := func(symbol, program, retProgram string) probeGroup {
		return probeGroup{responses: true, probes: []probe{
			{program: program, symbol: symbol},
			{program: retProgram, symbol: symbol, ret: true},
		}}
	}
	optional := func(g probeGroup) probeGroup {
		g.optional = true
		return g
	}
	// What was pending on a connection that ends is not to be taken for part
	// of the next one, which may have its address.
	free := func(symbol string) probeGroup {
		return probeGroup{optional: true, probes: []probe{{program: "uprobe_tls_free", symbol: symbol}}}
	}

	switch mode {
	case ProbeModeOpenSSL:
		return []probeGroup{
			send("SSL_write", "uprobe_ssl_write", "uretprobe_tls_write"),
			receive("SSL_read", "uprobe_ssl_read", "uretprobe_ssl_read"),
			// Modern OpenSSL 3.x / Python 3.10+ uses the _ex variants exclusively.
			// They return 1/0 (not byte count) so need dedicated probes that read
			// the actual count from the 4th param (size_t *written, *readbytes).
			// Optional because older OpenSSL may not export these symbols.
			optional(send("SSL_write_ex", "uprobe_ssl_write_ex", "uretprobe_ssl_write_ex")),
			optional(receive("SSL_read_ex", "uprobe_ssl_read_ex", "uretprobe_ssl_read_ex")),
			free("SSL_free"),
		}
	case ProbeModeGnuTLS:
		return []probeGroup{
			send("gnutls_record_send", "uprobe_gnutls_send", "uretprobe_tls_write"),
			receive("gnutls_record_recv", "uprobe_gnutls_recv", "uretprobe_gnutls_recv"),
			free("gnutls_deinit"),
		}
	case ProbeModeNSS:
		return []probeGroup{
			send("PR_Write", "uprobe_pr_write", "uretprobe_tls_write"),
			receive("PR_Read", "uprobe_pr_read", "uretprobe_pr_read"),
			free("PR_Close"),
		}
	case ProbeModeS2N:
		// s2n_send/s2n_recv have the same arg layout as SSL_write/SSL_read
		// (ctx, buf, size) so we reuse the SSL BPF programs.
		return []probeGroup{
			send("s2n_send", "uprobe_ssl_write", "uretprobe_tls_write"),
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
			lacks := errors.Is(err, link.ErrNoSymbol) || group.notAlways && errors.Is(err, os.ErrNotExist)
			if !lacks {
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

// closeAll takes probes off, and returns when all are. The kernel waits for the
// programs that may be running each time, which adds up: a few at a time share
// the wait, and more than that gain nothing.
func closeAll(links []io.Closer) {
	const together = 4
	next := make(chan io.Closer)
	var wg sync.WaitGroup
	for range min(together, len(links)) {
		wg.Go(func() {
			for l := range next {
				l.Close()
			}
		})
	}
	for _, l := range links {
		next <- l
	}
	close(next)
	wg.Wait()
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
	var probes []goProbe
	for _, offset := range points.WriteReturns {
		probes = append(probes, goProbe{"uretprobe_go_tls_write", goTLSWrite, points.Write, offset})
	}
	probes = append(probes, goProbe{"uprobe_go_tls_write", goTLSWrite, points.Write, 0},
		goProbe{"uprobe_go_tls_read", goTLSRead, points.Read, 0})
	for _, offset := range points.ReadReturns {
		probes = append(probes, goProbe{"uretprobe_go_tls_read", goTLSRead, points.Read, offset})
	}
	if points.Close != 0 {
		probes = append(probes, goProbe{"uprobe_go_tls_close", goTLSClose, points.Close, 0})
	}
	return probes
}
