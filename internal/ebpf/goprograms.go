package ebpf

// Go links crypto/tls into every program, so each Go program needs probes of
// its own. This file finds those programs (the known S3 tools that are
// installed, every process running when s3slower starts, and every program
// started after that) and takes the probes off again once a program is gone.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/s3slower/s3slower/internal/event"
)

// goTiming is how often s3slower looks after the Go programs. Tests have less
// time than the default.
type goTiming struct {
	// sweep is the time between two looks for probes on programs that are
	// gone, and for programs that were missed: a notice that a program was
	// started can be lost, and that it was lost is only known once there
	// is another one.
	sweep time.Duration

	// poll is the time between two looks for new programs if there are no
	// notices at all.
	poll time.Duration

	// spacing is the least time from one look to the next, however many
	// reasons there are for one. Many programs started at once are what
	// makes notices get lost, and no time to look through all processes
	// over and over.
	spacing time.Duration

	// retry is the time until a program that could not be given its probes
	// is tried again. It doubles with each attempt.
	retry time.Duration
}

var defaultGoTiming = goTiming{
	sweep:   30 * time.Second,
	poll:    5 * time.Second,
	spacing: time.Second,
	retry:   time.Second,
}

const (
	// goSweepsUnused is the number of looks in a row a program has to be
	// found unused before its probes are removed. Two, so that a tool run
	// every few seconds keeps its probes between runs.
	goSweepsUnused = 2

	// maxGoSkipped bounds the list of files known to need no probes, which
	// would otherwise grow with every program ever run on the host.
	maxGoSkipped = 8192

	// maxGoAttempts is how often giving a program its probes is tried, over
	// some four minutes, before it is taken to be impossible.
	maxGoAttempts = 9
)

// fileKey identifies a program file and its contents.
//
// A probe goes on a file, not on a path, and two paths can lead to one file
// (a container sees its programs under other paths than the host does) just
// as one path can lead to two files (a program is rebuilt). The size and the
// modification time tell a file from a later one that was given its inode
// number, and from itself after it was rewritten.
type fileKey struct {
	// dev is zero for a file on an overlay filesystem. Every container has
	// an overlay mount of its own, with a device number of its own, over
	// the files of its image, and a probe goes on the image file under the
	// overlay. The overlay reports that file's inode number, size and
	// modification time, so those have to identify it: going by the device
	// as well would put a further set of probes on the same file for every
	// container started from the image.
	dev     uint64
	overlay bool
	ino     uint64
	size    int64
	mtimeNs int64
}

// file is the key without what tells one state of the file's contents from
// another: what stays the same when the file is rewritten or touched. A file
// on an overlay has nothing to leave out. Without the device, its inode
// number alone could be that of a file on another filesystem.
func (k fileKey) file() fileKey {
	if !k.overlay {
		k.size, k.mtimeNs = 0, 0
	}
	return k
}

// goProgram is a Go program with crypto/tls probes on it.
type goProgram struct {
	// name is the program's path as the process it was found in sees it,
	// or the path s3slower found it installed at.
	name string

	// detach removes the probes.
	detach func()

	// unused counts the sweeps in a row that found no use for the probes.
	unused int
}

// goFailure is a Go program that uses crypto/tls and could not be given its
// probes, or could not be read to find out where they go.
type goFailure struct {
	attempts int
	next     time.Time // not to be tried again before that
}

// onExec is called by WatchExec for every newly exec'd process, so a Go
// program started after s3slower is traced too.
func (p *Pipeline) onExec(pid uint32) {
	p.forgetProcessName(pid) // first, since the rest can take a while
	p.traceProcess(pid)
}

// onExecLoss is called by WatchExec when programs were started that onExec
// was not called for. No request was lost with that, so it does not count as
// an event dropped; but one of them may be a Go program with requests to come.
func (p *Pipeline) onExecLoss(count uint64) {
	p.execsMissed.Add(count)
	p.forgetProcessNames()
	p.debugf("Missed the start of %d programs, looking through the processes", count)
	p.execsMissedAt.Do(func() {
		event.Messagef("warning: more programs are being started than can be followed. Go programs among those missed " +
			"are looked for, but not found if they ended at once; further cases are reported with --debug only")
	})
	p.requestScan()
}

// requestScan has watchGoPrograms look for programs soon. Any number of
// requests made before it does are one.
func (p *Pipeline) requestScan() {
	select {
	case p.goRescan <- struct{}{}:
	default:
	}
}

// scanGoTLS traces the Go programs that are installed at known paths or
// running, except for those that are traced already.
func (p *Pipeline) scanGoTLS() {
	for _, path := range p.libraryFinder.FindGoTLS() {
		p.traceGoBinary(path)
	}
	self := uint32(os.Getpid())
	for _, pid := range p.processIDs() {
		if pid != self {
			p.traceProcess(pid)
		}
	}
}

// processIDs lists the processes of the host.
func (p *Pipeline) processIDs() []uint32 {
	if p.procRoot == "" {
		return nil
	}
	entries, err := os.ReadDir(p.procRoot)
	if err != nil {
		return nil
	}
	var pids []uint32
	for _, entry := range entries {
		if pid, err := strconv.ParseUint(entry.Name(), 10, 32); err == nil {
			pids = append(pids, uint32(pid))
		}
	}
	return pids
}

func (p *Pipeline) exeLink(pid uint32) string {
	return filepath.Join(p.procRoot, strconv.FormatUint(uint64(pid), 10), "exe")
}

// traceProcess attaches the crypto/tls uprobes to the program a process is
// running, if it is a Go program that uses crypto/tls.
//
// The program is opened through /proc/<pid>/exe and not by its path. That
// link leads to the file itself, so it works where the path does not: for a
// program in a container, for one in a directory s3slower cannot see (as a
// service it has a /tmp of its own and an empty /home) or may not enter, and
// for one deleted since it was started.
func (p *Pipeline) traceProcess(pid uint32) {
	if p.procRoot == "" {
		return
	}
	exe := p.exeLink(pid)
	f, err := os.Open(exe)
	if err != nil {
		p.couldNotOpen(exe, err)
		return
	}
	defer f.Close()

	name, err := os.Readlink(exe)
	if err != nil {
		name = exe
	}
	p.traceFile(f, name)
}

// couldNotOpen reports a program that s3slower is not allowed to read, which
// it therefore cannot trace if it is a Go program. There may be many such
// programs and most will not be Go programs, so only the first is reported.
func (p *Pipeline) couldNotOpen(exe string, err error) {
	if !errors.Is(err, os.ErrPermission) {
		return // the process is gone already, or is a kernel thread
	}
	name, linkErr := os.Readlink(exe)
	if linkErr != nil {
		name = exe
	}
	p.debugf("Cannot read %s: %v", name, err)
	p.unreadableOnce.Do(func() {
		event.Messagef("warning: cannot read %s (%v). Go programs that cannot be read are not traced; "+
			"s3slower needs to run as root with CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH to read every program. "+
			"Others it cannot read are listed with --debug only.", name, unwrapPathError(err))
	})
}

// unwrapPathError drops the operation and path that os puts in front of an
// error, for a message that names the file in its own words.
func unwrapPathError(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

// traceGoBinary attaches the crypto/tls uprobes to the executable at path if
// it is a Go program that uses crypto/tls.
func (p *Pipeline) traceGoBinary(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	p.traceFile(f, path)
}

// traceFile attaches the crypto/tls uprobes to an open program file, if it
// is a Go program that uses crypto/tls. Each file is examined, attached and
// reported once, however many processes run it and under whatever paths.
func (p *Pipeline) traceFile(f *os.File, name string) {
	key, err := keyOfFile(f)
	if err != nil {
		return
	}

	// Held to the end, so that a program is not attached twice, and so
	// that the sweep cannot remove probes a process has just come to need.
	p.goMu.Lock()
	defer p.goMu.Unlock()

	if prog, ok := p.goTraced[key]; ok {
		prog.unused = 0
		return
	}
	if _, ok := p.goSkipped[key]; ok {
		return
	}
	if failure, ok := p.goFailed[key]; ok && time.Now().Before(failure.next) {
		return
	}

	// The file is read and attached through the descriptor, which leads to
	// it wherever it is. The kernel keeps hold of the file once the probes
	// are on, so the descriptor is not needed after that.
	fdPath := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	points, err := analyzeGoTLSBinary(fdPath)
	if errors.Is(err, errNoGoTLS) {
		p.skipGoFile(key)
		return
	}
	// From here on the program does use crypto/tls, or may, so not tracing
	// it is a blind spot the operator should hear about, once.
	if err != nil {
		var unreadable syscall.Errno
		if errors.As(err, &unreadable) {
			p.retryGoFile(key, name, err)
			return
		}
		// What is in the file will not change with time.
		event.Messagef("warning: HTTPS requests from %s will not be traced: %v", name, err)
		p.skipGoFile(key)
		return
	}

	detach, err := p.tracer.AttachGoTLSUprobes(fdPath, points)
	if err != nil {
		p.retryGoFile(key, name, err)
		return
	}
	if _, ok := p.goFailed[key]; ok {
		delete(p.goFailed, key)
		event.Messagef("HTTPS requests from %s are traced now", name)
	}

	// The same file with other contents was rewritten in place, and the
	// probes it has are where the old code was. They come off now rather
	// than at a later sweep, but after the new ones are on and without
	// being waited for: the kernel takes long enough over removing them
	// for the program to have made its requests in the meantime.
	for old, prog := range p.goTraced {
		if old.file() == key.file() {
			p.debugf("%s has changed: removing the probes it had", name)
			p.work.Add(1)
			go func() {
				defer p.work.Done()
				prog.detach()
			}()
			delete(p.goTraced, old)
		}
	}
	if p.goTraced == nil {
		p.goTraced = make(map[fileKey]*goProgram)
	}
	p.goTraced[key] = &goProgram{name: name, detach: detach}
	p.debugf("Tracing Go crypto/tls in %s", name)
}

// retryGoFile has a program tried again that could not be read or given its
// probes, for a reason that may pass: the kernel was short of memory, say, or
// s3slower of file descriptors. The caller holds goMu.
func (p *Pipeline) retryGoFile(key fileKey, name string, err error) {
	failure, ok := p.goFailed[key]
	if !ok {
		if p.goFailed == nil || len(p.goFailed) >= maxGoSkipped {
			p.goFailed = make(map[fileKey]*goFailure)
		}
		failure = &goFailure{}
		p.goFailed[key] = failure
	}
	failure.attempts++
	if failure.attempts >= maxGoAttempts {
		event.Messagef("warning: HTTPS requests from %s will not be traced: %v", name, err)
		delete(p.goFailed, key)
		p.skipGoFile(key)
		return
	}
	if failure.attempts == 1 {
		event.Messagef("warning: HTTPS requests from %s are not traced for now: %v. Trying again", name, err)
	} else {
		p.debugf("Attempt %d to trace %s: %v", failure.attempts, name, err)
	}
	wait := p.goTiming.retry << (failure.attempts - 1)
	failure.next = time.Now().Add(wait)
	time.AfterFunc(wait, p.requestScan)
}

// skipGoFile remembers that a file needs no probes. The caller holds goMu.
func (p *Pipeline) skipGoFile(key fileKey) {
	// Starting over when the list is full costs one more look at each
	// program that is still in use.
	if p.goSkipped == nil || len(p.goSkipped) >= maxGoSkipped {
		p.goSkipped = make(map[fileKey]struct{})
	}
	p.goSkipped[key] = struct{}{}
}

// watchGoPrograms finds the Go programs that onExec was not called for or
// that could not be traced at first, and removes the probes of those that are
// gone, until stop is closed.
func (p *Pipeline) watchGoPrograms(stop <-chan struct{}, scanEvery time.Duration) {
	scan := time.NewTicker(scanEvery)
	defer scan.Stop()
	sweep := time.NewTicker(p.goTiming.sweep)
	defer sweep.Stop()
	for {
		select {
		case <-stop:
			return
		case <-sweep.C:
			p.releaseUnusedGoPrograms()
			continue
		case <-scan.C:
		case <-p.goRescan:
		}
		p.scanGoTLS()
		select {
		case <-stop:
			return
		case <-time.After(p.goTiming.spacing):
		}
	}
}

// releaseUnusedGoPrograms is one sweep: it removes the probes of the Go
// programs that it finds without a use for the second time in a row.
//
// A probe keeps hold of its file. The space of a deleted program is not given
// back, and the filesystem of a container that has exited is not released,
// for as long as the probes are on. So a program keeps its probes only while
// they have a use: while it is still to be found at its path, where it can be
// started again at any moment, or else while a process is running it.
func (p *Pipeline) releaseUnusedGoPrograms() {
	p.goMu.Lock()
	names := make(map[fileKey]string, len(p.goTraced))
	for key, prog := range p.goTraced {
		names[key] = prog.name
	}
	p.goMu.Unlock()

	// The files are looked at without the lock: a lookup can take as long
	// as the filesystem it lands on, and programs go on being started.
	atPath := make(map[fileKey]bool, len(names))
	for key, name := range names {
		found, err := keyOfPath(name)
		atPath[key] = err == nil && found == key
	}
	// The processes are only gone through if a program depends on it.
	var running map[fileKey]bool
	for _, there := range atPath {
		if !there {
			running = p.runningPrograms()
			break
		}
	}

	var detach []func()
	p.goMu.Lock()
	for key := range names {
		prog, ok := p.goTraced[key]
		if !ok {
			continue
		}
		// A process that started the program since the files were looked
		// at has set the count back to zero, so the program is safe from
		// this sweep at least.
		if atPath[key] || running[key.file()] {
			prog.unused = 0
			continue
		}
		prog.unused++
		if prog.unused < goSweepsUnused {
			continue
		}
		p.debugf("No longer tracing Go crypto/tls in %s: it is not at that path and no process is running it", prog.name)
		detach = append(detach, prog.detach)
		delete(p.goTraced, key)
	}
	p.goMu.Unlock()

	// Not under the lock either: the kernel can take a while to remove a
	// probe, and a program started meanwhile must not wait for its own.
	for _, fn := range detach {
		fn()
	}
}

// runningPrograms identifies the program file of every process on the host:
// the file, whatever has happened to its modification time since.
func (p *Pipeline) runningPrograms() map[fileKey]bool {
	running := make(map[fileKey]bool)
	for _, pid := range p.processIDs() {
		if key, err := keyOfPath(p.exeLink(pid)); err == nil {
			running[key.file()] = true
		}
	}
	return running
}
