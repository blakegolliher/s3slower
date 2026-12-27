package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// settleTime is how long a file has to be left alone before it is read again.
// Saving a file is not one event: it is emptied, then written, perhaps in
// parts. This makes one reload of them, of the finished file. It is no
// guarantee, so a file that does not parse is not used either way.
const settleTime = 100 * time.Millisecond

// ConfigWatcher watches configuration files for changes and reloads them.
// The settings it holds are always ones that were read successfully: a file
// that cannot be used is reported and leaves them as they were.
type ConfigWatcher struct {
	watcher     *fsnotify.Watcher // nil if the files cannot be watched
	watchErr    error             // why not all of them are
	configPath  string
	targetsPath string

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
// be empty. It fails if a file cannot be read or used. If a file can be read
// and not watched, its settings are there and WatchError says why changes to
// it will go unnoticed.
func NewConfigWatcher(configPath, targetsPath string) (*ConfigWatcher, error) {
	cw := &ConfigWatcher{
		configPath:  configPath,
		targetsPath: targetsPath,
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}

	// Before the files are read, so that a change made in between is seen.
	cw.watchDirectories()

	if configPath != "" {
		cfg, err := LoadAppConfig(configPath)
		if err != nil {
			cw.Stop()
			return nil, fmt.Errorf("failed to load app config: %w", err)
		}
		cw.appConfig = cfg
	}
	if targetsPath != "" {
		targets, err := LoadTargets(targetsPath)
		if err != nil {
			cw.Stop()
			return nil, fmt.Errorf("failed to load targets: %w", err)
		}
		cw.targets = targets
	}
	return cw, nil
}

// watchDirectories registers the directories the files are in. An editor
// often saves by putting a new file in the old one's place, which a watch on
// the file itself would not survive.
func (cw *ConfigWatcher) watchDirectories() {
	var dirs []string
	for _, path := range []string{cw.configPath, cw.targetsPath} {
		if dir := filepath.Dir(path); path != "" && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	if len(dirs) == 0 {
		return
	}
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		cw.watchErr = err
		return
	}
	cw.watcher = watcher
	for _, dir := range dirs {
		if err := watcher.Add(dir); err != nil {
			cw.watchErr = errors.Join(cw.watchErr, fmt.Errorf("%s: %w", dir, err))
		}
	}
}

// WatchError returns why changes to some or all of the files will not be
// noticed, or nil if they will.
func (cw *ConfigWatcher) WatchError() error {
	return cw.watchErr
}

// Start begins watching for file changes. Calling it again has no effect.
func (cw *ConfigWatcher) Start() {
	cw.startOnce.Do(func() { go cw.watch() })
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
		if cw.watcher != nil {
			cw.watcher.Close()
		}
	})
}

// AppConfig returns the current app configuration.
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

// watch handles file system events. The callbacks run on its goroutine, one
// at a time.
func (cw *ConfigWatcher) watch() {
	defer close(cw.doneCh)
	if cw.watcher == nil {
		<-cw.stopCh
		return
	}

	// Each fires once its file has settled; nil while there is no change.
	var configSettled, targetsSettled <-chan time.Time
	for {
		select {
		case <-cw.stopCh:
			return

		case event, ok := <-cw.watcher.Events:
			if !ok {
				return
			}
			if !event.Has(fsnotify.Write) && !event.Has(fsnotify.Create) {
				continue
			}
			if samePath(event.Name, cw.configPath) {
				configSettled = time.After(settleTime)
			}
			if samePath(event.Name, cw.targetsPath) {
				targetsSettled = time.After(settleTime)
			}

		case <-configSettled:
			configSettled = nil
			cw.reloadAppConfig()

		case <-targetsSettled:
			targetsSettled = nil
			cw.reloadTargets()

		case err, ok := <-cw.watcher.Errors:
			if !ok {
				return
			}
			fmt.Fprintf(os.Stderr, "Config watcher error: %v\n", err)
			if errors.Is(err, fsnotify.ErrEventOverflow) {
				// Events were lost, and may have been these files'.
				configSettled, targetsSettled = time.After(settleTime), time.After(settleTime)
			}
		}
	}
}

// samePath reports whether an event is about the file at path.
func samePath(event, path string) bool {
	return path != "" && filepath.Clean(event) == filepath.Clean(path)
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
