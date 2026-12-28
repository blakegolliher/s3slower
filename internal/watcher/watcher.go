// Package watcher finds the processes that match the configured targets and
// keeps track of which target each of them matches.
package watcher

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/s3slower/s3slower/internal/config"
)

// scanInterval is how often the processes are gone through.
const scanInterval = time.Second

// AttachCallback is called when a process is found to match a target, and
// again if the target it matches changes. The new target takes the place of
// the one before.
type AttachCallback func(pid int, comm string, target *config.TargetConfig)

// DetachCallback is called when a process no longer matches any target, or is
// gone.
type DetachCallback func(pid int)

// TargetWatcher watches for processes that match a list of targets. The first
// target in the list that a process matches is its target.
//
// Every change to what is attached is made by one goroutine at a time, which
// holds work from looking at a process until the callback has returned. So
// callbacks come one at a time and in order. They run without mu: one may call
// GetAttached and UpdateTargets, but not Start, Stop, OnExec or CleanupExited,
// which wait for it.
type TargetWatcher struct {
	proc procFS

	work sync.Mutex

	mu             sync.RWMutex // guards the fields below
	targets        []config.TargetConfig
	generation     uint64 // of targets
	attached       map[int]attachment
	attachCallback AttachCallback
	detachCallback DetachCallback

	running bool
	stopCh  chan struct{}
	doneCh  chan struct{}
	wake    chan struct{} // holds a request for a scan before the next tick
}

// attachment is a process that matches a target.
type attachment struct {
	target     config.TargetConfig
	generation uint64 // of the targets it was last checked against
	startTime  uint64 // 0 if it could not be read
}

// NewTargetWatcher creates a watcher. The list may be empty: a watcher
// without targets does nothing until UpdateTargets gives it some.
func NewTargetWatcher(targets []config.TargetConfig, callback AttachCallback) *TargetWatcher {
	return &TargetWatcher{
		proc:           hostProc,
		targets:        targets,
		attachCallback: callback,
		attached:       make(map[int]attachment),
		wake:           make(chan struct{}, 1),
	}
}

// SetDetachCallback sets a callback for processes that no longer match.
func (w *TargetWatcher) SetDetachCallback(callback DetachCallback) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.detachCallback = callback
}

// Start goes through the processes once, so that the callbacks for those that
// are running have been made when it returns, and then keeps watching. It
// has no effect on a watcher that is running.
func (w *TargetWatcher) Start() error {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return nil
	}
	w.running = true
	stop, done := make(chan struct{}), make(chan struct{})
	w.stopCh, w.doneCh = stop, done
	w.mu.Unlock()

	err := w.scan()
	go w.run(stop, done)
	return err
}

// Stop ends the watching and waits for a scan that is under way: no callback
// is made after it returns, also if another Stop was first.
func (w *TargetWatcher) Stop() {
	w.mu.Lock()
	if w.running {
		w.running = false
		close(w.stopCh)
	}
	done := w.doneCh
	w.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (w *TargetWatcher) run(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(scanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		case <-w.wake:
		}
		// An error is that the process list cannot be read, which Start
		// has reported if it was so from the beginning.
		_ = w.scan()
	}
}

// UpdateTargets replaces the targets. It returns at once; the processes,
// also those attached already, are checked against the new targets by a scan
// that starts right away.
func (w *TargetWatcher) UpdateTargets(targets []config.TargetConfig) {
	w.mu.Lock()
	w.targets = targets
	w.generation++
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default: // one is asked for already, and will use these targets
	}
}

// GetAttached returns the PIDs of the processes that match a target.
func (w *TargetWatcher) GetAttached() map[int]bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	result := make(map[int]bool, len(w.attached))
	for pid := range w.attached {
		result[pid] = true
	}
	return result
}

// OnExec checks one process, with the name comm, against the targets.
func (w *TargetWatcher) OnExec(pid int, comm string) {
	w.work.Lock()
	defer w.work.Unlock()
	w.check(pid, comm)
}

// scan checks every process against the targets.
func (w *TargetWatcher) scan() error {
	w.work.Lock()
	defer w.work.Unlock()

	w.mu.RLock()
	generation := w.generation
	idle := len(w.targets) == 0 && len(w.attached) == 0
	w.mu.RUnlock()
	if idle {
		return nil
	}

	pids, err := w.proc.pids()
	if err != nil {
		return err
	}
	for _, pid := range pids {
		if comm, err := w.proc.comm(pid); err == nil {
			w.check(pid, comm)
		}
	}

	// What is left with an older generation is gone and cannot be checked.
	// Its target may have been changed or removed.
	w.detachIf(func(_ int, a attachment) bool { return a.generation < generation })
	return nil
}

// CleanupExited detaches the processes that are gone. Scans leave that to
// this function, for the caller to say when: requests of a process can still
// be on their way when it has exited.
func (w *TargetWatcher) CleanupExited() {
	w.work.Lock()
	defer w.work.Unlock()
	w.detachIf(func(pid int, a attachment) bool {
		stat, err := w.proc.stat(pid)
		if err != nil {
			return errors.Is(err, os.ErrNotExist)
		}
		return stat.startTime != a.startTime
	})
}

// check brings what is known of one process up to date. The caller holds work.
func (w *TargetWatcher) check(pid int, comm string) {
	// The targets are read anew for each process, so that a scan does not
	// go on with a list that has been replaced.
	w.mu.RLock()
	targets, generation := w.targets, w.generation
	old, attached := w.attached[pid]
	w.mu.RUnlock()

	target := w.proc.classify(pid, comm, targets)
	if target == nil && !attached {
		return
	}
	stat, _ := w.proc.stat(pid) // a start time of 0 says that it could not be read
	start := stat.startTime
	if attached && start == 0 && old.startTime != 0 {
		return // it has exited since it was listed
	}
	if attached && start == old.startTime && stat.zombie && hasTarget(targets, old.target) {
		// Most of what the rules go by is gone. It was this target's.
		target = &old.target
	}

	// A PID that now belongs to another process is detached first, so that
	// nothing of the old one is left on the new.
	another := attached && start != old.startTime
	if another || target == nil {
		w.detach(pid)
		attached = false
	}
	if target == nil {
		return
	}
	w.mu.Lock()
	w.attached[pid] = attachment{target: *target, generation: generation, startTime: start}
	callback := w.attachCallback
	w.mu.Unlock()
	if callback != nil && !(attached && reflect.DeepEqual(old.target, *target)) {
		callback(pid, comm, target)
	}
}

func hasTarget(targets []config.TargetConfig, target config.TargetConfig) bool {
	return slices.ContainsFunc(targets, func(t config.TargetConfig) bool { return reflect.DeepEqual(t, target) })
}

// detachIf detaches the processes that match a condition. The caller holds
// work.
func (w *TargetWatcher) detachIf(condition func(pid int, a attachment) bool) {
	w.mu.RLock()
	all := make(map[int]attachment, len(w.attached))
	for pid, a := range w.attached {
		all[pid] = a
	}
	w.mu.RUnlock()
	for pid, a := range all {
		if condition(pid, a) {
			w.detach(pid)
		}
	}
}

// detach forgets a process and makes the callback. The caller holds work.
func (w *TargetWatcher) detach(pid int) {
	w.mu.Lock()
	delete(w.attached, pid)
	callback := w.detachCallback
	w.mu.Unlock()
	if callback != nil {
		callback(pid)
	}
}
