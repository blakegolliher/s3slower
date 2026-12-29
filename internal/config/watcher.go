package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// Poll the configured path so we see symlink swaps, replaced directories and
// updates from another host.
const lookInterval = 250 * time.Millisecond

// Saving a file is not one event: it is emptied, then written, perhaps in
// parts. So a file is used once it looks the same twice. One that never does
// is used every maxSettle; it is no guarantee either way, so what does not
// parse is not used.
const maxSettle = 2 * time.Second

// ConfigWatcher watches configuration files for changes and reloads them.
// The settings it holds are always ones that were read successfully: a file
// that cannot be used is reported and leaves them as they were.
type ConfigWatcher struct {
	configPath  string
	targetsPath string

	// Used by NewConfigWatcher, then by the goroutine that Start starts.
	configFile  watchedFile
	targetsFile watchedFile

	mu        sync.RWMutex
	appConfig *AppConfig
	targets   []TargetConfig

	// Callback functions for when config changes
	onAppConfigChange func(*AppConfig)
	onTargetsChange   func([]TargetConfig)

	startOnce sync.Once
	stopOnce  sync.Once
	stopCh    chan struct{}
	doneCh    chan struct{}
}

// NewConfigWatcher reads the files and prepares to watch them. Either path may
// be empty.
//
// The watcher can be used whatever the error. An error says which file could
// not be read or used; the settings of the other are there, and once the file
// has been corrected its own are too, as after any change.
func NewConfigWatcher(configPath, targetsPath string) (*ConfigWatcher, error) {
	cw := &ConfigWatcher{
		configPath:  configPath,
		targetsPath: targetsPath,
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}

	// An empty file is no error. It may be just being saved, and is looked at
	// again later. Most callers have read the config file before, and what they
	// read is not to be undone.
	var problems []error
	if configPath != "" {
		cw.configFile = watch(configPath)
		cfg, err := appConfigIn(cw.configFile.loaded)
		if err != nil && !errors.Is(err, errEmptyFile) {
			problems = append(problems, fmt.Errorf("config file: %s: %w", configPath, err))
		}
		cw.appConfig = cfg
	}
	if targetsPath != "" {
		cw.targetsFile = watch(targetsPath)
		targets, err := targetsIn(cw.targetsFile.loaded)
		if err != nil && !errors.Is(err, errEmptyFile) && !errors.Is(err, errNoList) {
			problems = append(problems, fmt.Errorf("targets file: %s: %w", targetsPath, err))
		}
		cw.targets = targets
	}
	return cw, errors.Join(problems...)
}

// Start begins watching for file changes. Calling it again has no effect.
func (cw *ConfigWatcher) Start() {
	cw.startOnce.Do(func() { go cw.run() })
}

// Stop stops the watcher and waits for it to finish; no callback is made
// after it returns, so it must not be called from one. It is safe to call
// more than once, and on a watcher that was never started.
func (cw *ConfigWatcher) Stop() {
	cw.stopOnce.Do(func() {
		// Claim startOnce so a watcher that never ran is not waited for
		// (and cannot be started after it has been stopped).
		started := true
		cw.startOnce.Do(func() { started = false })

		close(cw.stopCh)
		if started {
			<-cw.doneCh
		}
	})
}

// AppConfig returns the current app configuration, or nil if there is none:
// the file was empty, or could not be used, whenever it was looked at.
func (cw *ConfigWatcher) AppConfig() *AppConfig {
	cw.mu.RLock()
	defer cw.mu.RUnlock()
	return cw.appConfig
}

// Targets returns the current target configurations.
func (cw *ConfigWatcher) Targets() []TargetConfig {
	cw.mu.RLock()
	defer cw.mu.RUnlock()
	return cw.targets
}

// OnAppConfigChange sets a callback for when the app config file was saved.
// It is also called if the settings in it are the same as before.
func (cw *ConfigWatcher) OnAppConfigChange(fn func(*AppConfig)) {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	cw.onAppConfigChange = fn
}

// OnTargetsChange sets a callback for when the targets file was saved.
func (cw *ConfigWatcher) OnTargetsChange(fn func([]TargetConfig)) {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	cw.onTargetsChange = fn
}

// run looks at the files until Stop. The callbacks run on its goroutine, one
// at a time.
func (cw *ConfigWatcher) run() {
	defer close(cw.doneCh)
	ticker := time.NewTicker(lookInterval)
	defer ticker.Stop()
	for {
		select {
		case <-cw.stopCh:
			return
		case now := <-ticker.C:
			if cw.configFile.changed(now) {
				cw.reloadAppConfig(cw.configFile.loaded)
			}
			if cw.targetsFile.changed(now) {
				cw.reloadTargets(cw.targetsFile.loaded)
			}
		}
	}
}

// watchedFile is a file that is looked at again and again. Without a path it
// never changes.
type watchedFile struct {
	path   string
	loaded fileState // when it was last used for its settings
	last   fileState // when it was last looked at
	since  time.Time // when it was first seen to have changed since loaded
}

func watch(path string) watchedFile {
	now := look(path)
	return watchedFile{path: path, loaded: now, last: now}
}

// changed looks at the file and reports whether it is time to use it again,
// which is then in loaded.
func (f *watchedFile) changed(now time.Time) bool {
	if f.path == "" {
		return false
	}
	current := look(f.path)
	settled := current == f.last
	f.last = current
	if current == f.loaded {
		f.since = time.Time{}
		return false
	}
	if f.since.IsZero() {
		f.since = now
	}
	if !settled && now.Sub(f.since) < maxSettle {
		return false
	}
	f.loaded, f.since = current, time.Time{}
	return true
}

// fileState is one version of a file, or why there was none. The settings are
// taken from the content here: the file is not opened again for them, since it
// could be another one by then, or something that is no file.
//
// The time alone does not tell two versions apart, since two saves can fall
// within one tick of the clock that sets it. But it shows that a file was saved
// again as it was, which the user may do to have it applied again.
type fileState struct {
	modTime int64
	content string
	err     string // why it cannot be read; the file may come back
}

func look(path string) fileState {
	state, err := readFile(path)
	if err != nil {
		// The path is known, and the message says it.
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return fileState{err: err.Error()}
	}
	return state
}

var errNotAFile = errors.New("not a regular file")

// readFile does not wait for anybody. Opening a pipe does, for a writer, and
// what is read from it is meant for others.
func readFile(path string) (fileState, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileState{}, err
	}
	if !info.Mode().IsRegular() {
		return fileState{}, errNotAFile
	}
	// Something else may have taken its place since.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fileState{}, err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return fileState{}, err
	}
	if !info.Mode().IsRegular() {
		return fileState{}, errNotAFile
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return fileState{}, err
	}
	return fileState{modTime: info.ModTime().UnixNano(), content: string(data)}, nil
}

// yaml returns the content of the file. An empty one is an error: it is what a
// file looks like while it is being saved, and taking it for one that sets
// nothing would reset every setting for a moment.
func (s fileState) yaml() ([]byte, error) {
	if s.err != "" {
		return nil, errors.New(s.err)
	}
	data := []byte(s.content)
	empty, err := isEmpty(data)
	if err != nil {
		return nil, err
	}
	if empty {
		return nil, errEmptyFile
	}
	return data, nil
}

func appConfigIn(s fileState) (*AppConfig, error) {
	data, err := s.yaml()
	if err != nil {
		return nil, err
	}
	return parseAppConfig(data)
}

func targetsIn(s fileState) ([]TargetConfig, error) {
	data, err := s.yaml()
	if err != nil {
		return nil, err
	}
	return parseTargets(data)
}

// reloadAppConfig uses a new version of the config file.
func (cw *ConfigWatcher) reloadAppConfig(file fileState) {
	cfg, err := appConfigIn(file)
	if err != nil {
		reloadFailed(cw.configPath, "{}", err)
		return
	}

	cw.mu.Lock()
	cw.appConfig = cfg
	callback := cw.onAppConfigChange
	cw.mu.Unlock()

	fmt.Fprintf(os.Stderr, "Reloaded app config from %s\n", cw.configPath)
	if callback != nil {
		callback(cfg)
	}
}

// reloadTargets uses a new version of the targets file.
func (cw *ConfigWatcher) reloadTargets(file fileState) {
	targets, err := targetsIn(file)
	if err != nil {
		reloadFailed(cw.targetsPath, "targets: []", err)
		return
	}

	cw.mu.Lock()
	cw.targets = targets
	callback := cw.onTargetsChange
	cw.mu.Unlock()

	fmt.Fprintf(os.Stderr, "Reloaded %d targets from %s\n", len(targets), cw.targetsPath)
	if callback != nil {
		callback(targets)
	}
}

// reloadFailed reports a file that is not used. reset is what to write in it
// to say deliberately what an empty file does not.
func reloadFailed(path, reset string, err error) {
	if errors.Is(err, errEmptyFile) || errors.Is(err, errNoList) {
		err = fmt.Errorf("%w; to clear it, write %q", err, reset)
	}
	fmt.Fprintf(os.Stderr, "Failed to reload %s, keeping the settings from before: %v\n", path, err)
}
