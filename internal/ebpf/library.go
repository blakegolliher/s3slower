// Package ebpf provides eBPF program loading and management for S3 traffic tracing.
package ebpf

import (
	"debug/elf"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// DefaultLibraryFinder implements LibraryFinder for finding TLS libraries.
type DefaultLibraryFinder struct{}

// NewLibraryFinder creates a new library finder.
func NewLibraryFinder() *DefaultLibraryFinder {
	return &DefaultLibraryFinder{}
}

// FindOpenSSL returns the path to libssl.so.
func (f *DefaultLibraryFinder) FindOpenSSL() (string, error) {
	return findLibrary(ProbeModeOpenSSL)
}

// FindGnuTLS returns the path to libgnutls.so.
func (f *DefaultLibraryFinder) FindGnuTLS() (string, error) {
	return findLibrary(ProbeModeGnuTLS)
}

// FindNSS returns the path to libnspr4.so.
func (f *DefaultLibraryFinder) FindNSS() (string, error) {
	return findLibrary(ProbeModeNSS)
}

// FindS2N returns the path to an s2n-tls library (AWS CRT or system libs2n).
func (f *DefaultLibraryFinder) FindS2N() (string, error) {
	// AWS CLI v2 bundles s2n inside _awscrt.abi3.so
	awsCRTPaths := []string{
		"/usr/local/aws-cli/v2/current/dist/_awscrt.abi3.so",
	}

	// Check versioned AWS CLI installs
	if matches, err := filepath.Glob("/usr/local/aws-cli/v2/*/dist/_awscrt.abi3.so"); err == nil {
		awsCRTPaths = append(awsCRTPaths, matches...)
	}

	// Check pip-installed awscrt
	pipPatterns := []string{
		"/usr/lib/python*/site-packages/awscrt/_awscrt.abi3.so",
		"/usr/lib64/python*/site-packages/awscrt/_awscrt.abi3.so",
		"/usr/local/lib/python*/site-packages/awscrt/_awscrt.abi3.so",
		"/usr/local/lib/python*/dist-packages/awscrt/_awscrt.abi3.so",
	}
	for _, pattern := range pipPatterns {
		if matches, err := filepath.Glob(pattern); err == nil {
			awsCRTPaths = append(awsCRTPaths, matches...)
		}
	}

	for _, path := range awsCRTPaths {
		if hasS2NSymbols(path) {
			return path, nil
		}
	}

	// Check for system libs2n.so
	if paths := findViaLdconfig("libs2n"); len(paths) > 0 {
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

// FindGoTLS returns paths to Go binaries that may use crypto/tls: the known
// S3 tools that are installed, and every Go program running now. Each needs
// its own uprobes, since Go links crypto/tls statically; the caller works
// out which of them actually use it (analyzeGoTLSBinary).
func (f *DefaultLibraryFinder) FindGoTLS() []string {
	var results []string
	seen := make(map[string]bool)

	// Check known Go-based S3 tools
	for _, name := range knownGoS3Binaries {
		path := findExecutable(name)
		if path == "" {
			continue
		}
		if isGoBinary(path) {
			results = append(results, path)
			seen[path] = true
		}
	}

	// Scan /proc for running Go processes, other than this one
	self := strconv.Itoa(os.Getpid())
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return results
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == self {
			continue
		}
		// Only look at numeric (PID) directories
		if len(entry.Name()) == 0 || entry.Name()[0] < '0' || entry.Name()[0] > '9' {
			continue
		}
		exePath := filepath.Join("/proc", entry.Name(), "exe")
		resolved, err := os.Readlink(exePath)
		if err != nil {
			continue
		}
		if seen[resolved] {
			continue
		}
		if isGoBinary(resolved) {
			results = append(results, resolved)
			seen[resolved] = true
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

// getLibraryPatterns returns search patterns for a TLS library mode.
func getLibraryPatterns(mode ProbeMode) []string {
	switch mode {
	case ProbeModeOpenSSL:
		return []string{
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

// findLibraryByPattern finds a library in a directory matching a pattern.
func findLibraryByPattern(dir, pattern string) string {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil || len(matches) == 0 {
		return ""
	}

	// Return the first match (patterns are ordered by preference)
	return matches[0]
}

// findViaLdconfig uses ldconfig to find library paths.
func findViaLdconfig(libName string) []string {
	// Try to run ldconfig -p
	cmd := exec.Command("ldconfig", "-p")
	output, err := cmd.Output()
	if err != nil {
		return nil
	}

	return parseLdConfigOutput(string(output), libName)
}

// parseLdConfigOutput parses ldconfig -p output to find library paths.
func parseLdConfigOutput(output, libName string) []string {
	var paths []string

	lines := strings.Split(output, "\n")
	for _, line := range lines {
		// Format: "	libssl.so.3 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libssl.so.3"
		if !strings.Contains(line, libName) {
			continue
		}

		parts := strings.Split(line, "=>")
		if len(parts) != 2 {
			continue
		}

		path := strings.TrimSpace(parts[1])
		if path != "" {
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
