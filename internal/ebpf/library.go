// Package ebpf provides eBPF program loading and management for S3 traffic tracing.
package ebpf

import (
	"debug/elf"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// DefaultLibraryFinder implements LibraryFinder for finding TLS libraries.
type DefaultLibraryFinder struct{}

// NewLibraryFinder creates a new library finder.
func NewLibraryFinder() *DefaultLibraryFinder {
	return &DefaultLibraryFinder{}
}

// FindOpenSSL returns the path to libssl.so: the newest version installed.
func (f *DefaultLibraryFinder) FindOpenSSL() (string, error) {
	return findLibrary(ProbeModeOpenSSL)
}

// FindOpenSSLVersions returns the path of every version of libssl that is
// installed, newest first. The first is the one FindOpenSSL returns.
//
// Two can be in use on one host. Fedora 45 builds curl and Python against
// OpenSSL 4 and Node.js against OpenSSL 3; Enterprise Linux 9 has an
// OpenSSL 1.1 for programs built on its predecessor. A program is traced
// through the one it loads, so each needs its probes.
func (f *DefaultLibraryFinder) FindOpenSSLVersions() []string {
	return findLibraryVersions(ProbeModeOpenSSL)
}

// FindGnuTLS returns the path to libgnutls.so.
func (f *DefaultLibraryFinder) FindGnuTLS() (string, error) {
	return findLibrary(ProbeModeGnuTLS)
}

// FindNSS returns the path to libnspr4.so.
func (f *DefaultLibraryFinder) FindNSS() (string, error) {
	return findLibrary(ProbeModeNSS)
}

// awsCRTCandidates lists the copies of the AWS Common Runtime that are
// installed for every program on the host, under root ("" for the host
// itself): the one the AWS CLI v2 installer brings, then those that pip
// or a distribution package put into Python's packages directory. The
// file is _awscrt.abi3.so or, from older builds, a name such as
// _awscrt.cpython-39-x86_64-linux-gnu.so, and it sits in the packages
// directory or in awscrt/ under it.
func awsCRTCandidates(root string) []string {
	patterns := []string{
		"/usr/local/aws-cli/v2/current/dist/_awscrt*.so",
		"/usr/local/aws-cli/v2/*/dist/_awscrt*.so",
	}
	for _, lib := range []string{"/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64"} {
		for _, packages := range []string{"site-packages", "dist-packages"} {
			dir := lib + "/python3*/" + packages
			patterns = append(patterns, dir+"/_awscrt*.so", dir+"/awscrt/_awscrt*.so")
		}
	}
	var found []string
	seen := map[string]bool{}
	for _, pattern := range patterns {
		matches, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			continue
		}
		for _, path := range matches {
			if !seen[path] {
				seen[path] = true
				found = append(found, path)
			}
		}
	}
	return found
}

// FindS2N returns the path to an s2n-tls library: the first copy of the
// AWS Common Runtime that has s2n in it, or else the system's libs2n.
func (f *DefaultLibraryFinder) FindS2N() (string, error) {
	for _, path := range awsCRTCandidates("") {
		if hasS2NSymbols(path) {
			return path, nil
		}
	}

	// Check for system libs2n.so
	if paths := findViaLdconfig("libs2n.so*"); len(paths) > 0 {
		return paths[0], nil
	}

	for _, dir := range getCommonLibraryPaths() {
		if path := findLibraryByPattern(dir, "libs2n.so*"); path != "" {
			return path, nil
		}
	}

	return "", errors.New("s2n-tls library not found")
}

// FindAll returns all available TLS libraries.
func (f *DefaultLibraryFinder) FindAll() map[ProbeMode]string {
	result := make(map[ProbeMode]string)

	if path, err := f.FindOpenSSL(); err == nil {
		result[ProbeModeOpenSSL] = path
	}
	if path, err := f.FindGnuTLS(); err == nil {
		result[ProbeModeGnuTLS] = path
	}
	if path, err := f.FindNSS(); err == nil {
		result[ProbeModeNSS] = path
	}
	if path, err := f.FindS2N(); err == nil {
		result[ProbeModeS2N] = path
	}

	return result
}

// knownGoS3Binaries lists S3 client tools written in Go. Those installed are
// probed when s3slower starts, so that a short run of one is traced from its
// first request; any other Go program is picked up when it is started.
var knownGoS3Binaries = []string{
	"mc",
	"mcli", // the MinIO client where "mc" is Midnight Commander
	"rclone",
	"s5cmd",
	"warp",
	"s3-benchmark",
}

// FindGoTLS returns the paths of the known S3 tools that are installed and
// built with Go. They get their probes when s3slower starts, so that their
// first request is not missed. Every other Go program is found through the
// process running it: see Pipeline.traceProcess.
func (f *DefaultLibraryFinder) FindGoTLS() []string {
	var results []string
	for _, name := range knownGoS3Binaries {
		if path := findExecutable(name); path != "" && isGoBinary(path) {
			results = append(results, path)
		}
	}
	return results
}

// hasDefinedSymbols reports whether the ELF file at path defines (Value != 0)
// all of the named symbols. When includeDynamic is set, the dynamic symbol
// table is consulted first (shared libraries export there), falling back to
// the regular symbol table either way.
func hasDefinedSymbols(path string, includeDynamic bool, names ...string) bool {
	f, err := elf.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	if includeDynamic {
		if syms, err := f.DynamicSymbols(); err == nil && allDefined(syms, names) {
			return true
		}
	}
	syms, err := f.Symbols()
	if err != nil {
		return false
	}
	return allDefined(syms, names)
}

// allDefined reports whether every name appears in syms with a nonzero value.
func allDefined(syms []elf.Symbol, names []string) bool {
	remaining := make(map[string]bool, len(names))
	for _, n := range names {
		remaining[n] = true
	}
	for _, s := range syms {
		if s.Value != 0 && remaining[s.Name] {
			delete(remaining, s.Name)
			if len(remaining) == 0 {
				return true
			}
		}
	}
	return false
}

// knownStaticBinaries lists S3 client tools that are commonly statically linked.
var knownStaticBinaries = []string{
	"elbencho",
	"warp",
	"mc",
}

// extraSearchDirs are checked in addition to PATH when looking for
// statically-linked binaries.  sudo typically strips /usr/local/* from PATH.
var extraSearchDirs = []string{
	"/usr/local/bin",
	"/usr/local/sbin",
	"/opt/bin",
}

// FindStaticBinaries returns paths to executables and shared libraries that
// contain SSL_write/SSL_read symbols. These need their own uprobe attachment
// since they don't use the system's shared libssl.
func (f *DefaultLibraryFinder) FindStaticBinaries() []string {
	var results []string

	for _, name := range knownStaticBinaries {
		path := findExecutable(name)
		if path == "" {
			continue
		}
		if hasStaticSSLSymbols(path) {
			results = append(results, path)
		}
	}

	// Find bundled Python SSL modules (e.g. AWS CLI v2 ships its own OpenSSL
	// inside _ssl.cpython-*.so, which doesn't link the system libssl.so).
	results = append(results, findBundledSSLModules()...)

	return results
}

// bundledSSLSearchPaths are directories known to bundle their own OpenSSL
// inside a Python _ssl extension module.
var bundledSSLSearchPaths = []string{
	"/usr/local/aws-cli/v2/*/dist/lib-dynload",
}

// findBundledSSLModules finds Python _ssl modules that statically embed OpenSSL.
func findBundledSSLModules() []string {
	var results []string
	for _, pattern := range bundledSSLSearchPaths {
		dirs, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, dir := range dirs {
			matches, err := filepath.Glob(filepath.Join(dir, "_ssl.cpython-*.so"))
			if err != nil {
				continue
			}
			for _, path := range matches {
				if hasStaticSSLSymbols(path) {
					results = append(results, path)
				}
			}
		}
	}
	return results
}

// findExecutable searches PATH and common extra directories for a binary.
func findExecutable(name string) string {
	// Try PATH first
	if path, err := exec.LookPath(name); err == nil {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			return resolved
		}
		return path
	}

	// Fall back to extra directories (handles restricted sudo PATH)
	for _, dir := range extraSearchDirs {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0111 != 0 { // executable
			if resolved, err := filepath.EvalSymlinks(path); err == nil {
				return resolved
			}
			return path
		}
	}

	return ""
}

// hasStaticSSLSymbols checks whether an ELF binary contains SSL_write and
// SSL_read as defined (non-UND) symbols, indicating a statically-linked
// OpenSSL. We only need the symbol table, not debug info.
func hasStaticSSLSymbols(path string) bool {
	return hasDefinedSymbols(path, false, "SSL_write", "SSL_read")
}

// hasS2NSymbols checks whether an ELF binary contains s2n_send and s2n_recv
// as defined symbols, indicating embedded s2n-tls (e.g. AWS CRT). The dynamic
// symbol table is checked first since shared libraries export there.
func hasS2NSymbols(path string) bool {
	return hasDefinedSymbols(path, true, "s2n_send", "s2n_recv")
}

// findLibrary finds a TLS library by mode. Patterns are ordered by
// preference (newest ABI first); the first hit wins. This avoids the
// fragile "parse major version and sort" path that could reorder ordered
// patterns and pick the wrong ABI on non-numeric versions (libnspr4.so
// etc. all parse as major-version 0).
func findLibrary(mode ProbeMode) (string, error) {
	patterns := getLibraryPatterns(mode)
	if len(patterns) == 0 {
		return "", errors.New("unknown library mode")
	}

	for _, pattern := range patterns {
		if paths := findViaLdconfig(pattern); len(paths) > 0 {
			return paths[0], nil
		}
	}

	searchPaths := append(getCommonLibraryPaths(), getArchSpecificPaths()...)
	for _, pattern := range patterns {
		for _, dir := range searchPaths {
			if path := findLibraryByPattern(dir, pattern); path != "" {
				return path, nil
			}
		}
	}

	return "", errors.New("library not found: " + string(mode))
}

// findLibraryVersions finds every version of a TLS library that is
// installed: the first hit for each pattern, in the patterns' order, with a
// file that two patterns name (libssl.so* and libssl.so.3) listed once.
func findLibraryVersions(mode ProbeMode) []string {
	var found []string
	var files []os.FileInfo
	add := func(path string) {
		info, err := os.Stat(path)
		if err != nil {
			return
		}
		for _, have := range files {
			if os.SameFile(have, info) {
				return
			}
		}
		found, files = append(found, path), append(files, info)
	}

	searchPaths := append(getCommonLibraryPaths(), getArchSpecificPaths()...)
	for _, pattern := range getLibraryPatterns(mode) {
		if paths := findViaLdconfig(pattern); len(paths) > 0 {
			add(paths[0])
			continue
		}
		for _, dir := range searchPaths {
			if path := findLibraryByPattern(dir, pattern); path != "" {
				add(path)
				break
			}
		}
	}
	return found
}

// getLibraryPatterns returns search patterns for a TLS library mode.
func getLibraryPatterns(mode ProbeMode) []string {
	switch mode {
	case ProbeModeOpenSSL:
		return []string{
			"libssl.so.4",
			"libssl.so.3",
			"libssl.so.1.1",
			"libssl.so.1.0.0",
			"libssl.so*",
		}
	case ProbeModeGnuTLS:
		return []string{
			"libgnutls.so.30",
			"libgnutls.so.28",
			"libgnutls.so*",
		}
	case ProbeModeNSS:
		return []string{
			"libnspr4.so",
			"libnss3.so",
			"libssl3.so",
		}
	default:
		return nil
	}
}

// getCommonLibraryPaths returns common library search paths.
func getCommonLibraryPaths() []string {
	return []string{
		"/lib",
		"/lib64",
		"/usr/lib",
		"/usr/lib64",
		"/usr/local/lib",
		"/usr/local/lib64",
	}
}

// getArchSpecificPaths returns architecture-specific library paths.
func getArchSpecificPaths() []string {
	arch := runtime.GOARCH

	var paths []string

	switch arch {
	case "amd64":
		paths = append(paths,
			"/usr/lib/x86_64-linux-gnu",
			"/lib/x86_64-linux-gnu",
		)
	case "arm64":
		paths = append(paths,
			"/usr/lib/aarch64-linux-gnu",
			"/lib/aarch64-linux-gnu",
		)
	case "386":
		paths = append(paths,
			"/usr/lib/i386-linux-gnu",
			"/lib/i386-linux-gnu",
		)
	}

	// Also add multiarch paths
	paths = append(paths,
		"/usr/lib/"+arch+"-linux-gnu",
		"/lib/"+arch+"-linux-gnu",
	)

	return paths
}

// findLibraryByPattern returns the first file in a directory that matches a
// pattern.
func findLibraryByPattern(dir, pattern string) string {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return ""
	}
	for _, path := range matches {
		if validateLibraryPath(path) == nil {
			return path
		}
	}
	return ""
}

// findViaLdconfig returns the paths ldconfig knows for a library, without those
// that lead nowhere: its list is of the time it was last run as root.
// The pattern is as for parseLdConfigOutput.
func findViaLdconfig(pattern string) []string {
	// Try to run ldconfig -p
	cmd := exec.Command("ldconfig", "-p")
	output, err := cmd.Output()
	if err != nil {
		return nil
	}

	return slices.DeleteFunc(parseLdConfigOutput(string(output), pattern), func(path string) bool {
		return validateLibraryPath(path) != nil
	})
}

// parseLdConfigOutput finds the paths of a library in what ldconfig -p prints:
//
//	libssl.so.3 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libssl.so.3
//
// The pattern is that of the whole name in front, as for filepath.Match.
// libssl.so.3 is neither libssl.so.30 nor a library in /opt/libssl.so.3.d.
func parseLdConfigOutput(output, pattern string) []string {
	var paths []string
	for line := range strings.Lines(output) {
		entry, path, ok := strings.Cut(line, " => ")
		if !ok {
			continue // a heading
		}
		name, _, _ := strings.Cut(strings.TrimSpace(entry), " (")
		path = strings.TrimSpace(path)
		if matched, err := filepath.Match(pattern, name); err == nil && matched && path != "" {
			paths = append(paths, path)
		}
	}
	return paths
}

// validateLibraryPath validates that a library path exists and is a file.
func validateLibraryPath(path string) error {
	if path == "" {
		return errors.New("empty library path")
	}

	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	if info.IsDir() {
		return errors.New("path is a directory, not a file")
	}

	return nil
}
