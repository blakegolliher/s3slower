package config

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// The files are looked at every lookInterval, and read again when one has
// changed. Being told of changes by the kernel would be quicker by a quarter
// of a second, but it is told of names in directories. The file at a path can
// change without any there being touched: through a symbolic link, as every
// mounted Kubernetes ConfigMap is one, by its directory being replaced, or on
// another host.
const lookInterval = 250 * time.Millisecond

// Saving a file is not one event: it is emptied, then written, perhaps in
// parts. So a file is read once it looks the same twice. One that never does
// is read every maxSettle; it is no guarantee either way, so what does not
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

	// A file is looked at before it is read for its settings. A change made
	// in between is then one that is still to be noticed.
	var problems []error
	if configPath != "" {
		cw.configFile = watch(configPath)
		cfg, err := loadAppConfigAtStart(configPath)
		if err != nil {
			problems = append(problems, fmt.Errorf("failed to load app config %s: %w", configPath, err))
		}
		cw.appConfig = cfg
	}
	if targetsPath != "" {
		cw.targetsFile = watch(targetsPath)
		targets, err := LoadTargets(targetsPath)
		if err != nil {
			problems = append(problems, fmt.Errorf("failed to load targets %s: %w", targetsPath, err))
		}
		cw.targets = targets
	}
	return cw, errors.Join(problems...)
}

// loadAppConfigAtStart loads the app config, or returns nil if the file is
// empty. It may be just being saved, and is looked at again later. Most callers
// have read it before, and what they read is not to be undone.
func loadAppConfigAtStart(path string) (*AppConfig, error) {
	data, err := readForReload(path)
	if errors.Is(err, errEmptyFile) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseAppConfig(data)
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
				cw.reloadAppConfig()
			}
			if cw.targetsFile.changed(now) {
				cw.reloadTargets()
			}
		}
	}
}

// watchedFile is a file that is looked at again and again. Without a path it
// never changes.
type watchedFile struct {
	path   string
	loaded fileState // when it was last read for its settings
	last   fileState // when it was last looked at
	since  time.Time // when it was first seen to have changed since loaded
}

func watch(path string) watchedFile {
	now := look(path)
	return watchedFile{path: path, loaded: now, last: now}
}

// changed looks at the file and reports whether it is time to load it again.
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

// fileState is what tells one version of a file from another. The time is not
// enough, since two saves can fall within one tick of the clock that sets it.
// But it shows that a file was saved again as it was, which the user may do
// to have it applied again.
type fileState struct {
	modTime int64
	content string
	err     string // why it cannot be read; the file may come back
}

func look(path string) fileState {
	info, err := os.Stat(path)
	if err != nil {
		return fileState{err: err.Error()}
	}
	if !info.Mode().IsRegular() {
		return fileState{err: "not a file"} // reading a pipe may block, or take what is meant for others
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileState{err: err.Error()}
	}
	return fileState{modTime: info.ModTime().UnixNano(), content: string(data)}
}

// reloadAppConfig reloads the application configuration.
func (cw *ConfigWatcher) reloadAppConfig() {
	if cw.configPath == "" {
		return
	}
	data, err := readForReload(cw.configPath)
	var cfg *AppConfig
	if err == nil {
		cfg, err = parseAppConfig(data)
	}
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

// reloadTargets reloads the targets configuration.
func (cw *ConfigWatcher) reloadTargets() {
	if cw.targetsPath == "" {
		return
	}
	data, err := readForReload(cw.targetsPath)
	var targets []TargetConfig
	if err == nil {
		targets, err = parseTargets(data)
	}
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
	if errors.Is(err, errEmptyFile) {
		err = fmt.Errorf("%w; to clear it, write %q", err, reset)
	}
	fmt.Fprintf(os.Stderr, "Failed to reload %s, keeping the settings from before: %v\n", path, err)
}
