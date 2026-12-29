package ebpf

import (
	"bytes"
	"encoding/binary"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProbeMode tests probe mode constants.
func TestProbeMode(t *testing.T) {
	tests := []struct {
		name string
		mode ProbeMode
		want string
	}{
		{"http", ProbeModeHTTP, "http"},
		{"openssl", ProbeModeOpenSSL, "openssl"},
		{"gnutls", ProbeModeGnuTLS, "gnutls"},
		{"nss", ProbeModeNSS, "nss"},
		{"auto", ProbeModeAuto, "auto"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, string(tt.mode))
		})
	}
}

// TestRawEvent tests the RawEvent struct.
func TestRawEvent(t *testing.T) {
	t.Run("creates_event_with_fields", func(t *testing.T) {
		event := RawEvent{
			TimestampUs:     1000000,
			LatencyUs:       5000,
			PID:             12345,
			TID:             12345,
			FD:              3,
			Comm:            [16]byte{'a', 'w', 's'},
			ReqSize:         1024,
			RespSize:        2048,
			ActualRespBytes: 2048,
			IsPartial:       0,
			ClientType:      ClientAWSCLI,
		}

		assert.Equal(t, uint64(1000000), event.TimestampUs)
		assert.Equal(t, uint64(5000), event.LatencyUs)
		assert.Equal(t, uint32(12345), event.PID)
		assert.Equal(t, uint32(3), event.FD)
		assert.Equal(t, uint32(1024), event.ReqSize)
		assert.Equal(t, uint32(2048), event.RespSize)
		assert.Equal(t, uint8(ClientAWSCLI), event.ClientType)
	})

	t.Run("comm_to_string", func(t *testing.T) {
		event := RawEvent{
			Comm: [16]byte{'p', 'y', 't', 'h', 'o', 'n', '3', 0},
		}

		// Convert comm to string
		comm := commToString(event.Comm[:])
		assert.Equal(t, "python3", comm)
	})

	t.Run("data_field", func(t *testing.T) {
		event := RawEvent{}
		copy(event.Data[:], []byte("GET /bucket/key HTTP/1.1"))

		data := string(event.Data[:24])
		assert.Equal(t, "GET /bucket/key HTTP/1.1", data)
	})
}

// TestClientTypeConstants tests client type constants.
func TestClientTypeConstants(t *testing.T) {
	tests := []struct {
		name       string
		clientType uint8
		want       uint8
	}{
		{"unknown", ClientUnknown, 0},
		{"warp", ClientWarp, 1},
		{"elbencho", ClientElbencho, 2},
		{"boto3", ClientBoto3, 3},
		{"s3cmd", ClientS3cmd, 4},
		{"awscli", ClientAWSCLI, 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.clientType)
		})
	}
}

// TestProbeStats tests the ProbeStats struct.
func TestProbeStats(t *testing.T) {
	t.Run("creates_stats", func(t *testing.T) {
		now := time.Now()
		stats := ProbeStats{
			EventsReceived: 100,
			EventsDropped:  5,
			AttachTime:     now,
			LastEventTime:  now.Add(time.Second),
			ActiveProbes:   4,
		}

		assert.Equal(t, uint64(100), stats.EventsReceived)
		assert.Equal(t, uint64(5), stats.EventsDropped)
		assert.Equal(t, now, stats.AttachTime)
		assert.Equal(t, 4, stats.ActiveProbes)
	})

	t.Run("calculates_drop_rate", func(t *testing.T) {
		stats := ProbeStats{
			EventsReceived: 95,
			EventsDropped:  5,
		}

		total := stats.EventsReceived + stats.EventsDropped
		dropRate := float64(stats.EventsDropped) / float64(total) * 100

		assert.Equal(t, float64(5), dropRate)
	})
}

// TestMockTracer tests using a mock tracer implementation.
func TestMockTracer(t *testing.T) {
	t.Run("mock_tracer_lifecycle", func(t *testing.T) {
		tracer := NewMockTracer()

		// Load
		err := tracer.Load()
		assert.NoError(t, err)
		assert.True(t, tracer.IsLoaded())

		// Attach kprobes
		err = tracer.AttachKprobes()
		assert.NoError(t, err)

		// Stats should show active probes
		stats := tracer.Stats()
		assert.True(t, stats.ActiveProbes > 0)

		// Detach
		err = tracer.DetachAll()
		assert.NoError(t, err)

		stats = tracer.Stats()
		assert.Equal(t, 0, stats.ActiveProbes)

		// Close
		err = tracer.Close()
		assert.NoError(t, err)
		assert.False(t, tracer.IsLoaded())
	})

	t.Run("mock_tracer_uprobe_attachment", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		err = tracer.AttachUprobes("/usr/lib/libssl.so", ProbeModeOpenSSL)
		assert.NoError(t, err)

		stats := tracer.Stats()
		assert.True(t, stats.ActiveProbes > 0)
	})

	t.Run("mock_tracer_event_callback", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		err = tracer.AttachKprobes()
		assert.NoError(t, err)

		eventReceived := make(chan *RawEvent, 1)
		err = tracer.Start(func(event *RawEvent) {
			eventReceived <- event
		})
		assert.NoError(t, err)

		// Inject a mock event
		tracer.InjectEvent(&RawEvent{
			PID:       12345,
			LatencyUs: 5000,
		})

		select {
		case event := <-eventReceived:
			assert.Equal(t, uint32(12345), event.PID)
			assert.Equal(t, uint64(5000), event.LatencyUs)
		case <-time.After(100 * time.Millisecond):
			t.Fatal("expected event not received")
		}

		tracer.Stop()
	})

	t.Run("mock_tracer_set_target_pid", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		assert.NoError(t, tracer.SetTargetPID(12345))
		assert.Equal(t, uint32(12345), tracer.TargetPID())
	})

	t.Run("mock_tracer_set_min_latency", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		assert.NoError(t, tracer.SetMinLatency(1000))
		assert.Equal(t, uint64(1000), tracer.MinLatency())
	})

	t.Run("mock_tracer_load_error", func(t *testing.T) {
		tracer := NewMockTracer()
		tracer.SetLoadError(assert.AnError)

		err := tracer.Load()
		assert.Error(t, err)
	})

	t.Run("mock_tracer_attach_before_load", func(t *testing.T) {
		tracer := NewMockTracer()

		err := tracer.AttachKprobes()
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "not loaded")
	})
}

// TestKprobeAttachment tests kprobe-specific functionality.
func TestKprobeAttachment(t *testing.T) {
	t.Run("attaches_read_write_probes", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		err = tracer.AttachKprobes()
		assert.NoError(t, err)

		// Should have probes for read and write syscalls
		probes := tracer.AttachedProbes()
		assert.Contains(t, probes, "sys_read")
		assert.Contains(t, probes, "sys_write")
	})
}

// TestUprobeAttachment tests uprobe-specific functionality.
func TestUprobeAttachment(t *testing.T) {
	t.Run("attaches_ssl_probes", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		err = tracer.AttachUprobes("/usr/lib/libssl.so.3", ProbeModeOpenSSL)
		assert.NoError(t, err)

		probes := tracer.AttachedProbes()
		assert.Contains(t, probes, "SSL_read")
		assert.Contains(t, probes, "SSL_write")
	})

	t.Run("attaches_gnutls_probes", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		err = tracer.AttachUprobes("/usr/lib/libgnutls.so", ProbeModeGnuTLS)
		assert.NoError(t, err)

		probes := tracer.AttachedProbes()
		assert.Contains(t, probes, "gnutls_record_recv")
		assert.Contains(t, probes, "gnutls_record_send")
	})

	t.Run("attaches_nss_probes", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		err = tracer.AttachUprobes("/usr/lib/libnss3.so", ProbeModeNSS)
		assert.NoError(t, err)

		probes := tracer.AttachedProbes()
		assert.Contains(t, probes, "PR_Read")
		assert.Contains(t, probes, "PR_Write")
	})

	t.Run("fails_with_invalid_library_path", func(t *testing.T) {
		tracer := NewMockTracer()
		tracer.SetUprobeError(assert.AnError)
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		err = tracer.AttachUprobes("/nonexistent/libssl.so", ProbeModeOpenSSL)
		assert.Error(t, err)
	})
}

// TestEventFiltering tests event filtering by PID and latency.
func TestEventFiltering(t *testing.T) {
	t.Run("filters_by_pid", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		assert.NoError(t, tracer.SetTargetPID(12345))

		err = tracer.AttachKprobes()
		assert.NoError(t, err)

		eventReceived := make(chan *RawEvent, 2)
		err = tracer.Start(func(event *RawEvent) {
			eventReceived <- event
		})
		assert.NoError(t, err)

		// Inject events for different PIDs
		tracer.InjectEvent(&RawEvent{PID: 12345, LatencyUs: 1000})
		tracer.InjectEvent(&RawEvent{PID: 99999, LatencyUs: 1000})

		// Only the matching PID event should be received
		select {
		case event := <-eventReceived:
			assert.Equal(t, uint32(12345), event.PID)
		case <-time.After(100 * time.Millisecond):
			t.Fatal("expected event not received")
		}

		// Second event should be filtered
		select {
		case <-eventReceived:
			t.Fatal("unexpected event received - PID filter not working")
		case <-time.After(50 * time.Millisecond):
			// Expected
		}

		tracer.Stop()
	})

	t.Run("filters_by_min_latency", func(t *testing.T) {
		tracer := NewMockTracer()
		defer tracer.Close()

		err := tracer.Load()
		assert.NoError(t, err)

		assert.NoError(t, tracer.SetMinLatency(5000)) // 5ms

		err = tracer.AttachKprobes()
		assert.NoError(t, err)

		eventReceived := make(chan *RawEvent, 2)
		err = tracer.Start(func(event *RawEvent) {
			eventReceived <- event
		})
		assert.NoError(t, err)

		// Inject events with different latencies
		tracer.InjectEvent(&RawEvent{PID: 12345, LatencyUs: 10000}) // 10ms - should pass
		tracer.InjectEvent(&RawEvent{PID: 12345, LatencyUs: 1000})  // 1ms - should be filtered

		// Only high latency event should pass
		select {
		case event := <-eventReceived:
			assert.Equal(t, uint64(10000), event.LatencyUs)
		case <-time.After(100 * time.Millisecond):
			t.Fatal("expected event not received")
		}

		// Low latency event should be filtered
		select {
		case <-eventReceived:
			t.Fatal("unexpected event received - latency filter not working")
		case <-time.After(50 * time.Millisecond):
			// Expected
		}

		tracer.Stop()
	})
}

// BenchmarkParseRawEvent measures the decoding of a sample from the perf ring.
func BenchmarkParseRawEvent(b *testing.B) {
	want := RawEvent{PID: 4242, LatencyUs: 5000, ReqSize: 700, RespSize: 4096}
	copy(want.Data[:], "GET /bucket/key HTTP/1.1\r\n")
	copy(want.RespData[:], "HTTP/1.1 200 OK\r\n")
	var sample bytes.Buffer
	require.NoError(b, binary.Write(&sample, binary.LittleEndian, &want))

	b.ReportAllocs()
	b.SetBytes(int64(sample.Len()))
	var got *RawEvent
	for range b.N {
		var err error
		if got, err = parseRawEvent(sample.Bytes()); err != nil {
			b.Fatal(err)
		}
	}
	require.Equal(b, want, *got)
}

// TestParseRawEvent checks the fixed-offset decoder against the
// reflection-based encoding/binary layout of the same struct.
func TestParseRawEvent(t *testing.T) {
	want := RawEvent{
		TimestampUs:     1111,
		LatencyUs:       2222,
		PID:             3333,
		TID:             4444,
		FD:              5,
		Comm:            [16]byte{'p', 'y', 't', 'h', 'o', 'n', '3'},
		ReqSize:         760,
		RespSize:        4096,
		ActualRespBytes: 4096,
		IsPartial:       1,
		ClientType:      ClientBoto3,
		ReqLength:       1 << 33,
		HasReqLength:    1,
		RespLength:      1 << 34,
		HasRespLength:   2,
		RespHeadSize:    900,
		AfterUnanswered: 3,
	}
	copy(want.Data[:], "GET /b/k HTTP/1.1\r\n")
	want.Data[len(want.Data)-1] = 'X'
	copy(want.RespData[:], "HTTP/1.1 200 OK\r\n")
	want.RespData[len(want.RespData)-1] = 'Y'

	var buf bytes.Buffer
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &want))
	buf.Write([]byte{0, 0, 0, 0}) // C struct tail padding

	got, err := parseRawEvent(buf.Bytes())
	require.NoError(t, err)
	assert.Equal(t, want, *got)

	_, err = parseRawEvent(buf.Bytes()[:100])
	assert.Error(t, err)
}

// TestRawEventMatchesBPFLayout pins RawEvent to the bpf2go-generated
// struct event_t so a change to either side fails here, not in production.
func TestRawEventMatchesBPFLayout(t *testing.T) {
	var r RawEvent
	var req bpfReqInfoT
	assert.Equal(t, unsafe.Sizeof(req.Event), unsafe.Sizeof(r))
	assert.Equal(t, unsafe.Offsetof(req.Event.Comm), unsafe.Offsetof(r.Comm))
	assert.Equal(t, unsafe.Offsetof(req.Event.ReqSize), unsafe.Offsetof(r.ReqSize))
	assert.Equal(t, unsafe.Offsetof(req.Event.ClientType), unsafe.Offsetof(r.ClientType))
	assert.Equal(t, unsafe.Offsetof(req.Event.ReqLength), unsafe.Offsetof(r.ReqLength))
	assert.Equal(t, unsafe.Offsetof(req.Event.HasReqLength), unsafe.Offsetof(r.HasReqLength))
	assert.Equal(t, unsafe.Offsetof(req.Event.RespLength), unsafe.Offsetof(r.RespLength))
	assert.Equal(t, unsafe.Offsetof(req.Event.HasRespLength), unsafe.Offsetof(r.HasRespLength))
	assert.Equal(t, unsafe.Offsetof(req.Event.RespHeadSize), unsafe.Offsetof(r.RespHeadSize))
	assert.Equal(t, unsafe.Offsetof(req.Event.AfterUnanswered), unsafe.Offsetof(r.AfterUnanswered))
	assert.Equal(t, unsafe.Offsetof(req.Event.Data), unsafe.Offsetof(r.Data))
	assert.Equal(t, unsafe.Offsetof(req.Event.RespData), unsafe.Offsetof(r.RespData))
	assert.Equal(t, len(req.Event.Data), len(r.Data))
	assert.Equal(t, len(req.Event.RespData), len(r.RespData))
}

func TestPerfBufferBytes(t *testing.T) {
	page := os.Getpagesize()
	for _, tt := range []struct {
		kb   int
		want int
	}{
		{0, DefaultPerfBufferKB * 1024}, // not set
		{64, 64 * 1024},
		{256, 256 * 1024},
		{100, 128 * 1024}, // the kernel takes powers of two only
		{257, 512 * 1024},
		{MinPerfBufferKB, MinPerfBufferKB * 1024},
		{MaxPerfBufferKB, MaxPerfBufferKB * 1024},
	} {
		got, err := PerfBufferBytes(tt.kb)
		require.NoError(t, err, "%d KiB", tt.kb)
		assert.Equal(t, tt.want, got, "%d KiB", tt.kb)
		assert.Zero(t, got%page, "whole pages")
		assert.Zero(t, (got/page)&(got/page-1), "a power of two number of pages")
	}

	// The default must itself be a size the kernel accepts as given, so
	// that what the documentation says is what gets allocated.
	def, err := PerfBufferBytes(DefaultPerfBufferKB)
	require.NoError(t, err)
	assert.Equal(t, DefaultPerfBufferKB*1024, def)

	for _, kb := range []int{-1, 1, MinPerfBufferKB - 1, MaxPerfBufferKB + 1, 1 << 30} {
		_, err := PerfBufferBytes(kb)
		assert.Error(t, err, "%d KiB", kb)
	}
}

// The plain-HTTP programs read the system call's arguments from the
// registers. A __x64_sys_* wrapper takes a pt_regs pointer instead, so a
// probe there attaches and then reports garbage; every program the BPF
// object defines for a system call must be attached, and those that take
// arguments only to functions that are given them directly.
func TestSyscallProbesAvoidSyscallWrappers(t *testing.T) {
	spec, err := loadBpf()
	require.NoError(t, err)

	attached := map[string]bool{}
	var probes []probe
	for _, group := range syscallProbes {
		probes = append(append(probes, group.probes...), group.otherwise...)
	}
	for _, p := range probes {
		attached[p.program] = true
		assert.NotEqual(t, p.syscall == "", p.symbol == "", "%s has one place to be", p)
		assert.NotContains(t, p.symbol, "__x64_", "%s must not attach to a syscall wrapper", p.program)
		assert.False(t, strings.HasPrefix(p.symbol, "sys_"), "%s: the ebpf package would try __x64_%s", p.program, p.symbol)
		if !p.ret {
			assert.NotContains(t, p.symbol, "__ia32_", "%s must not attach to a syscall wrapper", p.program)
		}
		prog, ok := spec.Programs[p.program]
		require.True(t, ok, "%s is not in the BPF object", p.program)
		assert.Equal(t, p.ret, strings.HasPrefix(prog.SectionName, "kretprobe/"), p.program)
		if p.syscall != "" {
			assert.Equal(t, "tracepoint/syscalls/"+p.syscall, prog.SectionName, "%s knows which call it is for", p.program)
		}
	}
	for name, prog := range spec.Programs {
		kind, _, _ := strings.Cut(prog.SectionName, "/sys")
		if kind == "kprobe" || kind == "kretprobe" || kind == "tracepoint/syscalls" {
			assert.True(t, attached[name], "%s is in the BPF object but is never attached", name)
		}
	}
	for _, group := range syscallProbes {
		needed := slices.ContainsFunc(group.probes, func(p probe) bool { return p.program == "kprobe_sys_write" })
		assert.Equal(t, needed, !group.optional, "the write probe is the one plain HTTP cannot work without")
	}
}

// TestUprobesHaveSmallStacks keeps the functions of the programs on uprobes off
// the private stacks that Linux 6.13 and later give to those that use 64 bytes
// or more, rounded up to a multiple of 16. There is one per CPU, and nothing
// keeps such a program from being interrupted by itself in another process: the
// two would write over each other's pointers, and that is the end of the
// kernel. (Programs on kprobes and tracepoints cannot interrupt each other.)
func TestUprobesHaveSmallStacks(t *testing.T) {
	const largest = 48
	spec, err := loadBpf()
	require.NoError(t, err)

	uprobes := 0
	for name, prog := range spec.Programs {
		kind, _, _ := strings.Cut(prog.SectionName, "/")
		if kind != "uprobe" && kind != "uretprobe" {
			continue
		}
		uprobes++
		for function, size := range stackSizes(prog.Instructions) {
			assert.LessOrEqual(t, size, int64(largest), "stack of %s in %s", function, name)
		}
	}
	assert.NotZero(t, uprobes)
}

// stackSizes returns how much stack each function in a program uses.
func stackSizes(program asm.Instructions) map[string]int64 {
	sizes := map[string]int64{}
	function := ""
	pointers := map[asm.Register]bool{} // registers that have the frame pointer in them
	for _, ins := range program {
		if symbol := ins.Symbol(); symbol != "" && !strings.HasPrefix(symbol, "LBB") {
			function = symbol
			clear(pointers)
		}
		used := int64(0)
		op := ins.OpCode
		switch class := op.Class(); {
		case class.IsLoad() && ins.Src == asm.RFP, class.IsStore() && ins.Dst == asm.RFP:
			used = -int64(ins.Offset)
		case class.IsALU() && op.ALUOp() == asm.Mov:
			pointers[ins.Dst] = op.Source() == asm.RegSource && ins.Src == asm.RFP
		case class.IsALU() && op.ALUOp() == asm.Add && pointers[ins.Dst]:
			used = -ins.Constant
			pointers[ins.Dst] = false
		}
		sizes[function] = max(sizes[function], used)
	}
	return sizes
}
