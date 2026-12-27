// Package ebpf provides eBPF program loading and management for S3 traffic tracing.
package ebpf

import (
	"errors"
	"sync"
	"time"
)

// MockTracer is a mock implementation of the Tracer interface for testing.
type MockTracer struct {
	mu sync.RWMutex

	loaded     bool
	running    bool
	targetPID  uint32
	minLatency uint64
	probes     []string
	libraries  []string // every path AttachUprobes was given, in order
	callback   EventCallback
	onDrop     func(reason string, count uint64)
	loadErr    error
	uprobeErr  error
	filterErr  error
	execErr    error
	onExec     func(pid uint32)
	onExecLoss func(count uint64)

	// calls counts the callbacks under way, which Stop waits for as the
	// real tracer does.
	calls sync.WaitGroup

	attachTime    time.Time
	eventsRecv    uint64
	eventsDrop    uint64
	lastEventTime time.Time
}

// NewMockTracer creates a new mock tracer.
func NewMockTracer() *MockTracer {
	return &MockTracer{
		probes: make([]string, 0),
	}
}

// Load loads the mock BPF program.
func (m *MockTracer) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.loadErr != nil {
		return m.loadErr
	}

	m.loaded = true
	return nil
}

// Close unloads the mock BPF program.
func (m *MockTracer) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.loaded = false
	m.running = false
	m.probes = make([]string, 0)
	return nil
}

// AttachKprobes attaches mock kprobes.
func (m *MockTracer) AttachKprobes() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.loaded {
		return errors.New("tracer not loaded")
	}

	m.probes = append(m.probes, "sys_read", "sys_write")
	m.attachTime = time.Now()
	return nil
}

// AttachUprobes attaches mock uprobes.
func (m *MockTracer) AttachUprobes(libraryPath string, mode ProbeMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.loaded {
		return errors.New("tracer not loaded")
	}

	if m.uprobeErr != nil {
		return m.uprobeErr
	}
	m.libraries = append(m.libraries, libraryPath)

	switch mode {
	case ProbeModeOpenSSL:
		m.probes = append(m.probes, "SSL_read", "SSL_write")
	case ProbeModeGnuTLS:
		m.probes = append(m.probes, "gnutls_record_recv", "gnutls_record_send")
	case ProbeModeNSS:
		m.probes = append(m.probes, "PR_Read", "PR_Write")
	case ProbeModeS2N:
		m.probes = append(m.probes, "s2n_send", "s2n_recv")
	case ProbeModeGoTLS:
		m.probes = append(m.probes, "crypto/tls.(*Conn).Write", "crypto/tls.(*Conn).Read")
	}

	m.attachTime = time.Now()
	return nil
}

// AttachGoTLSUprobes attaches mock Go TLS uprobes. The function it returns
// removes them.
func (m *MockTracer) AttachGoTLSUprobes(binaryPath string, points *GoTLSProbePoints) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.loaded {
		return nil, errors.New("tracer not loaded")
	}
	if m.uprobeErr != nil {
		return nil, m.uprobeErr
	}

	names := []string{goTLSWrite, goTLSRead}
	m.probes = append(m.probes, names...)
	m.attachTime = time.Now()
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, name := range names {
			for i, probe := range m.probes {
				if probe == name {
					m.probes = append(m.probes[:i], m.probes[i+1:]...)
					break
				}
			}
		}
	}, nil
}

// WatchExec keeps the callbacks for InjectExec and InjectExecLoss.
func (m *MockTracer) WatchExec(onExec func(pid uint32), onLost func(count uint64)) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.execErr != nil {
		return m.execErr
	}
	m.onExec, m.onExecLoss = onExec, onLost
	return nil
}

// InjectExec reports that a process has started a program, if anyone is
// watching for that. Test-only.
func (m *MockTracer) InjectExec(pid uint32) {
	m.mu.RLock()
	callback := m.onExec
	if callback != nil {
		m.calls.Add(1)
		defer m.calls.Done()
	}
	m.mu.RUnlock()
	if callback != nil {
		callback(pid)
	}
}

// InjectExecLoss reports that a number of program starts were missed.
// Test-only.
func (m *MockTracer) InjectExecLoss(count uint64) {
	m.mu.RLock()
	callback := m.onExecLoss
	if callback != nil {
		m.calls.Add(1)
		defer m.calls.Done()
	}
	m.mu.RUnlock()
	if callback != nil {
		callback(count)
	}
}

// DetachAll detaches all mock probes.
func (m *MockTracer) DetachAll() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.probes = make([]string, 0)
	return nil
}

// Start starts the mock event loop.
func (m *MockTracer) Start(callback EventCallback) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.running = true
	m.callback = callback
	return nil
}

// Stop stops the mock event loop and waits for an event that is being
// delivered.
func (m *MockTracer) Stop() {
	m.mu.Lock()
	m.running = false
	m.callback, m.onExec, m.onExecLoss = nil, nil, nil
	m.mu.Unlock()
	m.calls.Wait()
}

// Stats returns mock probe statistics.
func (m *MockTracer) Stats() ProbeStats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return ProbeStats{
		EventsReceived: m.eventsRecv,
		EventsDropped:  m.eventsDrop,
		AttachTime:     m.attachTime,
		LastEventTime:  m.lastEventTime,
		ActiveProbes:   len(m.probes),
	}
}

// SetTargetPID sets the target PID filter.
func (m *MockTracer) SetTargetPID(pid uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.filterErr != nil {
		return m.filterErr
	}
	m.targetPID = pid
	return nil
}

// SetMinLatency sets the minimum latency filter.
func (m *MockTracer) SetMinLatency(latencyUs uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.filterErr != nil {
		return m.filterErr
	}
	m.minLatency = latencyUs
	return nil
}

// SetDropCallback satisfies the Tracer interface. The mock does not emit
// perf-ring loss events, so the callback is stored but never invoked.
func (m *MockTracer) SetDropCallback(cb func(reason string, count uint64)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onDrop = cb
}

// IsLoaded returns whether the tracer is loaded. Test-only inspection hook.
func (m *MockTracer) IsLoaded() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.loaded
}

// TargetPID returns the target PID. Test-only inspection hook.
func (m *MockTracer) TargetPID() uint32 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.targetPID
}

// MinLatency returns the minimum latency. Test-only inspection hook.
func (m *MockTracer) MinLatency() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.minLatency
}

// AttachedProbes returns the list of attached probes. Test-only inspection hook.
func (m *MockTracer) AttachedProbes() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]string, len(m.probes))
	copy(result, m.probes)
	return result
}

// AttachedLibraries returns the paths AttachUprobes was called with, in
// order.
func (m *MockTracer) AttachedLibraries() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return append([]string(nil), m.libraries...)
}

// InjectEvent injects a mock event into the callback.
func (m *MockTracer) InjectEvent(event *RawEvent) {
	m.mu.RLock()
	running := m.running
	callback := m.callback
	targetPID := m.targetPID
	minLatency := m.minLatency
	if !running || callback == nil {
		m.mu.RUnlock()
		return
	}
	m.calls.Add(1) // before Stop can take the lock and start waiting
	m.mu.RUnlock()
	defer m.calls.Done()

	// Apply PID filter
	if targetPID != 0 && event.PID != targetPID {
		return
	}

	// Apply latency filter
	if event.LatencyUs < minLatency {
		return
	}

	m.mu.Lock()
	m.eventsRecv++
	m.lastEventTime = time.Now()
	m.mu.Unlock()

	callback(event)
}

// SetLoadError sets an error to return from Load. Test-only fault injection.
func (m *MockTracer) SetLoadError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.loadErr = err
}

// SetUprobeError sets an error to return from AttachUprobes. Test-only fault injection.
func (m *MockTracer) SetUprobeError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.uprobeErr = err
}

// SetExecError sets an error to return from WatchExec. Test-only fault injection.
func (m *MockTracer) SetExecError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.execErr = err
}

// SetFilterError sets an error to return from SetTargetPID and SetMinLatency,
// or none if it is nil. Test-only fault injection.
func (m *MockTracer) SetFilterError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.filterErr = err
}

// MockLibraryFinder is a mock implementation of LibraryFinder.
type MockLibraryFinder struct {
	mu sync.RWMutex

	opensslPath string
	opensslErr  error
	opensslMore []string // older versions installed beside opensslPath
	gnutlsPath  string
	gnutlsErr   error
	nssPath     string
	nssErr      error
	s2nPath     string
	s2nErr      error
	goTLSPaths  []string
}

// NewMockLibraryFinder creates a new mock library finder.
func NewMockLibraryFinder() *MockLibraryFinder {
	return &MockLibraryFinder{}
}

// FindOpenSSL returns the mock OpenSSL path.
func (m *MockLibraryFinder) FindOpenSSL() (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.opensslErr != nil {
		return "", m.opensslErr
	}
	return m.opensslPath, nil
}

// FindOpenSSLVersions returns the mock OpenSSL path and then those of the
// older versions.
func (m *MockLibraryFinder) FindOpenSSLVersions() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.opensslErr != nil || m.opensslPath == "" {
		return nil
	}
	return append([]string{m.opensslPath}, m.opensslMore...)
}

// SetOlderOpenSSLPaths sets the versions of OpenSSL that are installed
// beside the one SetOpenSSLPath names.
func (m *MockLibraryFinder) SetOlderOpenSSLPaths(paths ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.opensslMore = paths
}

// FindGnuTLS returns the mock GnuTLS path.
func (m *MockLibraryFinder) FindGnuTLS() (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.gnutlsErr != nil {
		return "", m.gnutlsErr
	}
	return m.gnutlsPath, nil
}

// FindNSS returns the mock NSS path.
func (m *MockLibraryFinder) FindNSS() (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.nssErr != nil {
		return "", m.nssErr
	}
	return m.nssPath, nil
}

// FindS2N returns the mock s2n-tls path.
func (m *MockLibraryFinder) FindS2N() (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.s2nErr != nil {
		return "", m.s2nErr
	}
	return m.s2nPath, nil
}

// FindAll returns all mock libraries.
func (m *MockLibraryFinder) FindAll() map[ProbeMode]string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make(map[ProbeMode]string)

	if m.opensslErr == nil && m.opensslPath != "" {
		result[ProbeModeOpenSSL] = m.opensslPath
	}
	if m.gnutlsErr == nil && m.gnutlsPath != "" {
		result[ProbeModeGnuTLS] = m.gnutlsPath
	}
	if m.nssErr == nil && m.nssPath != "" {
		result[ProbeModeNSS] = m.nssPath
	}
	if m.s2nErr == nil && m.s2nPath != "" {
		result[ProbeModeS2N] = m.s2nPath
	}

	return result
}

// FindGoTLS returns mock Go TLS binary paths.
func (m *MockLibraryFinder) FindGoTLS() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]string, len(m.goTLSPaths))
	copy(result, m.goTLSPaths)
	return result
}

// FindStaticBinaries returns no results in mock mode.
func (m *MockLibraryFinder) FindStaticBinaries() []string {
	return nil
}

// SetOpenSSLPath sets the mock OpenSSL path.
func (m *MockLibraryFinder) SetOpenSSLPath(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.opensslPath = path
	m.opensslErr = err
}

// SetGnuTLSPath sets the mock GnuTLS path.
func (m *MockLibraryFinder) SetGnuTLSPath(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.gnutlsPath = path
	m.gnutlsErr = err
}

// SetNSSPath sets the mock NSS path.
func (m *MockLibraryFinder) SetNSSPath(path string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.nssPath = path
	m.nssErr = err
}

// SetGoTLSPaths sets the mock Go TLS binary paths.
func (m *MockLibraryFinder) SetGoTLSPaths(paths []string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.goTLSPaths = paths
}
