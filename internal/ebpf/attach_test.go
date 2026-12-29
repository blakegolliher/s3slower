package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKernel takes probes, except for those it is told to refuse.
type fakeKernel struct {
	refuse   func(n int, p probe) error // n counts the attempts from 0
	attempts int
	mu       sync.Mutex
	on       map[string]int // probes that are attached, by program and function
}

type fakeLink struct {
	kernel *fakeKernel
	name   string
}

func (l fakeLink) Close() error {
	l.kernel.mu.Lock()
	defer l.kernel.mu.Unlock()
	if l.kernel.on[l.name]--; l.kernel.on[l.name] == 0 {
		delete(l.kernel.on, l.name)
	}
	return nil
}

func (k *fakeKernel) attach(p probe) (io.Closer, error) {
	n := k.attempts
	k.attempts++
	if err := k.refuse(n, p); err != nil {
		return nil, err
	}
	if k.on == nil {
		k.on = map[string]int{}
	}
	k.on[p.String()]++
	return fakeLink{k, p.String()}, nil
}

func probeSets() map[string][]probeGroup {
	return map[string][]probeGroup{
		"syscalls": syscallProbes,
		"openssl":  libraryProbes(ProbeModeOpenSSL),
		"gnutls":   libraryProbes(ProbeModeGnuTLS),
		"nss":      libraryProbes(ProbeModeNSS),
		"s2n":      libraryProbes(ProbeModeS2N),
	}
}

// Whichever probe the kernel refuses, a group that goes on goes on whole, a
// failure leaves nothing of its own behind, and what was on before stays on.
func TestProbesGoOnInWholeGroups(t *testing.T) {
	for name, groups := range probeSets() {
		total := 0
		for _, g := range groups {
			total += len(g.probes) + len(g.otherwise)
		}
		for refused := 0; refused <= total; refused++ {
			t.Run(fmt.Sprintf("%s_%d", name, refused), func(t *testing.T) {
				kernel := &fakeKernel{refuse: func(n int, _ probe) error {
					if n == refused {
						return errors.New("refused")
					}
					return nil
				}}
				established := &fakeKernel{refuse: func(int, probe) error { return nil }}
				before, err := established.attach(probe{program: "before"})
				require.NoError(t, err)
				tracer := &BPFTracer{links: []io.Closer{before}}

				captureStderr(t, func() { err = tracer.attach(groups, kernel.attach) })
				if refused == total {
					require.NoError(t, err)
				}
				assert.Equal(t, map[string]int{"before to ": 1}, established.on)
				if err != nil {
					assert.Empty(t, kernel.on)
					assert.Len(t, tracer.links, 1)
					return
				}
				on := 0
				for _, g := range groups {
					inGroup := 0
					for _, p := range g.probes {
						inGroup += kernel.on[p.String()]
					}
					if g.otherwise != nil && inGroup < len(g.probes) {
						inGroup = 0
						for _, p := range g.otherwise {
							inGroup += kernel.on[p.String()]
						}
					}
					on += inGroup
					if g.optional {
						assert.Contains(t, []int{0, len(g.probes)}, inGroup, "half of %v", g.probes)
					} else {
						assert.Equal(t, len(g.probes), inGroup)
					}
				}
				assert.Len(t, tracer.links, 1+on)
				tracer.closeLinks()
				assert.Empty(t, kernel.on)
			})
		}
	}
}

// Requests alone are never reported, so probes for them alone are a failure
// and not a start with nothing to show.
func TestProbesWithoutResponsesAreAnError(t *testing.T) {
	kernel := &fakeKernel{refuse: func(_ int, p probe) error {
		if p.ret || p.syscall != "" {
			return errors.New("no return probes")
		}
		return nil
	}}
	tracer := &BPFTracer{}
	var err error
	stderr := captureStderr(t, func() { err = tracer.attach(syscallProbes, kernel.attach) })
	assert.ErrorIs(t, err, errNoResponses)
	assert.Empty(t, kernel.on)
	assert.Empty(t, tracer.links)
	assert.Contains(t, stderr, "kretprobe_sys_recvfrom to __sys_recvfrom: no return probes")

	// One way of receiving is enough.
	kernel.refuse = func(_ int, p probe) error {
		if p.ret || p.syscall != "" && p.syscall != "sys_exit_recvfrom" {
			return errors.New("refused")
		}
		return nil
	}
	captureStderr(t, func() { err = tracer.attach(syscallProbes, kernel.attach) })
	assert.NoError(t, err)
}

// Without tracepoints responses are still seen, if not all, and that is said
// once. With them, no kretprobe is on a function that 64-bit programs use: it
// makes all threads of the host that read wait for each other.
func TestKretprobesAreTheSecondBest(t *testing.T) {
	for name, tracepoints := range map[string]bool{"with_tracepoints": true, "without_tracepoints": false} {
		t.Run(name, func(t *testing.T) {
			kernel := &fakeKernel{refuse: func(_ int, p probe) error {
				if p.syscall != "" && !tracepoints {
					return fmt.Errorf("no tracefs: %w", os.ErrNotExist)
				}
				return nil
			}}
			tracer := &BPFTracer{}
			var err error
			stderr := captureStderr(t, func() { err = tracer.attach(syscallProbes, kernel.attach) })
			require.NoError(t, err)
			for _, call := range []string{"read", "recvfrom", "readv", "recvmsg"} {
				assert.Equal(t, tracepoints, kernel.on["tracepoint_exit_"+call+" to sys_exit_"+call] == 1, call)
			}
			slow := 0
			for name := range kernel.on {
				if strings.HasPrefix(name, "kretprobe") && !strings.Contains(name, " __ia32_") {
					slow++
				}
			}
			if tracepoints {
				assert.Zero(t, slow)
				assert.Empty(t, stderr)
			} else {
				assert.Equal(t, 4, slow)
				assert.Equal(t, 1, strings.Count(stderr, "\n"), stderr)
				assert.Contains(t, stderr, "responses over plain HTTP can be missed")
				assert.Contains(t, stderr, "no tracefs")
			}
		})
	}
}

// An older library lacks some functions, which is nothing to report. One that
// has them and cannot be probed there is.
func TestMissingFunctionsAreNotReported(t *testing.T) {
	for _, reason := range []error{link.ErrNoSymbol, errors.New("refused")} {
		kernel := &fakeKernel{refuse: func(_ int, p probe) error {
			if p.symbol == "SSL_read_ex" {
				return fmt.Errorf("SSL_read_ex: %w", reason)
			}
			return nil
		}}
		var err error
		stderr := captureStderr(t, func() {
			_, err = attachGroups(libraryProbes(ProbeModeOpenSSL), kernel.attach)
		})
		require.NoError(t, err)
		assert.Equal(t, reason != link.ErrNoSymbol, stderr != "", stderr)
	}
}

// Not every kernel runs 32-bit programs, or needs to. Another function that is
// not there, or a probe that is refused, is something to know about.
func TestWhatAKernelNeedNotHave(t *testing.T) {
	refused := errors.New("refused")
	absent := fmt.Errorf("not found: %w", os.ErrNotExist)
	for _, tc := range []struct {
		symbol string
		err    error
		warned bool
	}{
		{"__ia32_sys_read", absent, false},
		{"__ia32_compat_sys_recvfrom", absent, false},
		{"__ia32_compat_sys_socketcall", absent, false},
		{"__ia32_compat_sys_socketcall", refused, true},
		{"do_writev", absent, true},
	} {
		kernel := &fakeKernel{refuse: func(_ int, p probe) error {
			if p.symbol == tc.symbol {
				return tc.err
			}
			return nil
		}}
		var err error
		stderr := captureStderr(t, func() { _, err = attachGroups(syscallProbes, kernel.attach) })
		require.NoError(t, err)
		assert.Equal(t, tc.warned, stderr != "", "%s %v: %q", tc.symbol, tc.err, stderr)
	}
}

// A Go program has a probe on every return of a function.
func TestAttachAllOrNothing(t *testing.T) {
	probes := make([]goProbe, 5)
	for fail := range probes {
		var open atomic.Int32
		n := 0
		links, err := attachAll(probes, func(goProbe) (io.Closer, error) {
			if n++; n == fail+1 {
				return nil, errors.New("refused")
			}
			open.Add(1)
			return closerFunc(func() { open.Add(-1) }), nil
		})
		assert.Error(t, err)
		assert.Empty(t, links)
		assert.Zero(t, open.Load())
	}
}

// The kernel takes a while over each probe, more so on a busy host, and a host
// with many Go programs has hundreds.
func TestProbesAreClosedSideBySide(t *testing.T) {
	const together = 4
	for _, n := range []int{0, 1, 3, together, 5 * together} {
		var closed, waiting atomic.Int32
		all := make(chan struct{})
		links := make([]io.Closer, n)
		for i := range links {
			links[i] = closerFunc(func() {
				if n >= together {
					if waiting.Add(1) == together {
						close(all)
					}
					select {
					case <-all:
					case <-time.After(5 * time.Second):
						t.Error("one was closed after the other")
					}
				}
				closed.Add(1)
			})
		}
		closeAll(links)
		assert.EqualValues(t, n, closed.Load(), "all are closed when it returns")
	}
}

type closerFunc func()

func (f closerFunc) Close() error { f(); return nil }

// What the kernel had no room for is passed on, and what cannot be read does
// not end the reading.
func TestReadExecEvents(t *testing.T) {
	results := []struct {
		record perf.Record
		err    error
	}{
		{record: perf.Record{RawSample: []byte{1, 0, 0, 0}}},
		{record: perf.Record{LostSamples: 3}},
		{record: perf.Record{RawSample: []byte{1, 2}}},
		{err: errors.New("broken")},
		{record: perf.Record{RawSample: []byte{2, 1, 0, 0, 9}}},
		{record: perf.Record{LostSamples: 4}},
		{err: perf.ErrClosed},
	}
	var pids []uint32
	var lost uint64
	captureStderr(t, func() {
		readExecEvents(func() (perf.Record, error) {
			next := results[0]
			results = results[1:]
			return next.record, next.err
		}, nil, func(pid uint32) { pids = append(pids, pid) }, func(n uint64) { lost += n })
	})
	assert.Equal(t, []uint32{1, 258}, pids)
	assert.Equal(t, uint64(7), lost)
}

// Without it an upload that was given up would swallow the first request on the
// next connection that gets the handle's address.
func TestLibraryProbesSeeConnectionsEnd(t *testing.T) {
	for mode, function := range map[ProbeMode]string{
		ProbeModeOpenSSL: "SSL_free",
		ProbeModeGnuTLS:  "gnutls_deinit",
		ProbeModeNSS:     "PR_Close",
		ProbeModeS2N:     "s2n_connection_free",
	} {
		var found []string
		for _, group := range libraryProbes(mode) {
			if group.probes[0].program == "uprobe_tls_free" {
				assert.True(t, group.optional, "%v is of use without it", mode)
				found = append(found, group.probes[0].symbol)
			}
		}
		assert.Equal(t, []string{function}, found, "%v", mode)
	}
}

// What cannot be decoded is counted, a buffer that fails is read again, and
// neither fills the screen.
func TestReadEventsAccountsForEverySample(t *testing.T) {
	var valid bytes.Buffer
	require.NoError(t, binary.Write(&valid, binary.LittleEndian, &RawEvent{PID: 7}))
	reads := []func(*perf.Record) error{
		func(r *perf.Record) error { *r = perf.Record{LostSamples: 5}; return nil },
		func(*perf.Record) error { return errors.New("broken") },
		func(*perf.Record) error { return errors.New("broken") },
		func(r *perf.Record) error { *r = perf.Record{RawSample: make([]byte, 100)}; return nil },
		func(r *perf.Record) error { *r = perf.Record{RawSample: nil}; return nil },
		func(r *perf.Record) error { *r = perf.Record{RawSample: valid.Bytes()}; return nil },
		func(*perf.Record) error { return perf.ErrClosed },
	}
	var pids []uint32
	dropped := map[string]uint64{}
	tracer := &BPFTracer{
		stopCh:   make(chan struct{}),
		callback: func(e *RawEvent) { pids = append(pids, e.PID) },
		onDrop:   func(reason string, count uint64) { dropped[reason] += count },
	}
	tracer.wg.Add(1)
	stderr := captureStderr(t, func() {
		tracer.readEvents(func(r *perf.Record) error {
			next := reads[0]
			reads = reads[1:]
			return next(r)
		})
	})
	assert.Equal(t, []uint32{7}, pids)
	assert.Equal(t, map[string]uint64{"perf_lost": 5, "malformed": 2}, dropped)
	assert.Equal(t, uint64(7), tracer.Stats().EventsDropped)
	assert.Equal(t, 1, strings.Count(stderr, "perf read error: broken"), stderr)
	assert.Equal(t, 1, strings.Count(stderr, "a sample of 100 bytes"), stderr)
}

// Close has a probe if the program has the function; the linker leaves it out
// of one that does not call it.
func TestGoProbes(t *testing.T) {
	points := &GoTLSProbePoints{Write: 0x100, WriteReturns: []uint64{0x10, 0x30}, Read: 0x200, ReadReturns: []uint64{0x20, 0x40}}
	want := []goProbe{
		// Before that where it begins: see forget_write in s3slower.c.
		{"uretprobe_go_tls_write", goTLSWrite, 0x100, 0x10},
		{"uretprobe_go_tls_write", goTLSWrite, 0x100, 0x30},
		{"uprobe_go_tls_write", goTLSWrite, 0x100, 0},
		{"uprobe_go_tls_read", goTLSRead, 0x200, 0},
		{"uretprobe_go_tls_read", goTLSRead, 0x200, 0x20},
		{"uretprobe_go_tls_read", goTLSRead, 0x200, 0x40},
	}
	assert.Equal(t, want, goProbes(points))
	points.Close = 0x300
	assert.Equal(t, append(want, goProbe{"uprobe_go_tls_close", goTLSClose, 0x300, 0}), goProbes(points))
}
