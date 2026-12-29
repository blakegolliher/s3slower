# S3Slower - eBPF-based S3 Client Latency Tracer
#
# Build targets:
#   make build       - Build the binary
#   make test        - Run all tests
#   make rpm         - Build RPM package
#   make deb         - Build DEB package
#   make install     - Install to PREFIX (default /usr/local)
#   make clean       - Clean build artifacts
#
# Requirements:
#   - Go 1.25+ (see go.mod)
#   - For packaging: nfpm (auto-installed if missing)
#   - For BPF generation: clang, llvm-strip, libbpf headers (see generate)

BINARY_NAME := s3slower
VERSION := $(shell cat version.txt 2>/dev/null || echo "0.1.0")
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
BUILD_TS := $(shell date -u +"%Y%m%d%H%M%S")
GOBIN := $(shell go env GOPATH 2>/dev/null)/bin
NFPM := $(GOBIN)/nfpm

# Go build flags
LDFLAGS := -ldflags "-X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE) -s -w"
GOFLAGS := -trimpath

# The linter's version is part of what it finds, so it is fixed here and the
# program is kept apart from any other that is installed.
LINT_VERSION := v1.64.8
LINT := build/tools/$(LINT_VERSION)/golangci-lint

# Where install puts things. DESTDIR goes before all of it, for a staged
# install; the paths written into the unit do not have it.
PREFIX ?= /usr/local
SYSCONFDIR ?= /etc
UNITDIR ?= /usr/lib/systemd/system
STATEDIR ?= /var/lib/s3slower
LOGDIR ?= /var/log/s3slower

# Directories
BUILD_DIR := build
DIST_DIR := dist

.PHONY: all build test test-race test-cover test-clients test-validator test-install test-privileged test-kernels \
        test-validate test-stress lint fmt fmt-check vet tidy deps \
        rpm deb packages install uninstall clean generate version dev ci help \
        monitoring-up monitoring-down monitoring-logs dashboard demo-boto3 demo-awscli

# Default target
all: build

# Build the binary. What has changed is for go build to find out. It uses the
# BPF object that is checked in; after a change to the source of that, run make
# generate (TestObjectIsOfThisSource fails until then).
build:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build $(GOFLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/s3slower

# Run tests
test:
	go test -v ./...

# Run tests with race detection
test-race:
	go test -race -v ./...

# Test the Go client of the runtime tests, which is a module of its own
test-clients:
	cd validation_test/runtimes/clients/go && go vet . && go test -race .

# Test what make test-validate checks the metrics with
test-validator:
	python3 validation_test/test_validate_prometheus.py

# Install to a temporary directory, twice, and uninstall again
test-install: build
	packaging/test_install.sh

# Ask this machine's kernel whether it takes the BPF programs, and watch real
# clients with them, and s3slower end. Requires root, and Python for some of the
# clients: the output lists what ran and what was skipped.
test-privileged:
	go test -count=1 -exec sudo -run 'TestKernelAcceptsPrograms|TestLive' -v ./internal/ebpf ./cmd/s3slower

# The same on other kernels, in virtual machines. Requires Docker and /dev/kvm;
# the script says which kernels, and how to choose others.
test-kernels:
	validation_test/kernels/run.sh

# Run E2E validation tests (requires root, S3 endpoint, AWS credentials)
test-validate: build
	@echo "Running validation tests (requires root, S3 endpoint, AWS credentials)..."
	sudo -E S3SLOWER_BIN=$(BUILD_DIR)/$(BINARY_NAME) validation_test/run_validation.sh

# Run long-running stress test (requires root, S3 endpoint, AWS credentials)
test-stress: build
	@echo "Running stress test (requires root, S3 endpoint, AWS credentials)..."
	sudo -E S3SLOWER_BIN=$(BUILD_DIR)/$(BINARY_NAME) validation_test/stress/run_stress_test.sh

# Start Prometheus + Grafana monitoring stack
monitoring-up:
	cd monitoring && podman-compose up -d

# Stop Prometheus + Grafana monitoring stack
monitoring-down:
	cd monitoring && podman-compose down

# Tail monitoring container logs
monitoring-logs:
	cd monitoring && podman-compose logs -f

# Regenerate the Grafana dashboard JSON from its generator
dashboard:
	python3 monitoring/grafana/generate_dashboard.py monitoring/grafana/dashboards/s3slower.json

# Demo workloads (see demo/README.md). Need S3_ENDPOINT, S3_BUCKET and AWS
# credentials in the environment; pass extra flags with DEMO_ARGS=...
demo-boto3:
	python3 demo/ai_pipeline_workload.py $(DEMO_ARGS)

demo-awscli:
	demo/awscli_workload.sh

# Run tests with coverage
test-cover:
	@mkdir -p $(BUILD_DIR)
	go test -coverprofile=$(BUILD_DIR)/coverage.out ./...
	go tool cover -html=$(BUILD_DIR)/coverage.out -o $(BUILD_DIR)/coverage.html
	@echo "Coverage report: $(BUILD_DIR)/coverage.html"
	@go tool cover -func=$(BUILD_DIR)/coverage.out | tail -1

$(LINT):
	GOBIN=$(abspath $(dir $(LINT))) go install github.com/golangci/golangci-lint/cmd/golangci-lint@$(LINT_VERSION)

# Run linter
lint: $(LINT)
	$(LINT) run ./...

vet:
	go vet ./...

# Format code
fmt:
	gofmt -s -w .

# Fail if there is code to format, and leave it as it is
fmt-check:
	@unformatted=$$(gofmt -s -l .); [ -z "$$unformatted" ] || { echo "not formatted (make fmt):"; echo "$$unformatted"; exit 1; }

# Tidy dependencies
tidy:
	go mod tidy

# Download dependencies
deps:
	go mod download

# Generate BPF program. Requires clang, llvm-strip and libbpf headers, and
# bpftool only if the checked-in vmlinux.h is removed.
KERNEL_VERSION := $(shell uname -r)
# Kernel source/headers tree providing libbpf headers: RHEL-family
# (/usr/src/kernels/<ver>) or Debian/Ubuntu (/usr/src/linux-headers-<ver>).
# Override with `make generate KERNEL_SRC=...`.
KERNEL_SRC ?= $(shell for d in /usr/src/kernels/$(KERNEL_VERSION) /usr/src/linux-headers-$(KERNEL_VERSION) $$(ls -d /usr/src/kernels/* /usr/src/linux-headers-* 2>/dev/null); do \
	if [ -f $$d/tools/bpf/resolve_btfids/libbpf/include/bpf/bpf_helpers.h ] || [ -f $$d/tools/lib/bpf/bpf_helpers.h ]; then echo $$d; break; fi; done)
LIBBPF_INCLUDE := -I$(KERNEL_SRC)/tools/lib/bpf -I$(KERNEL_SRC)/tools/bpf/resolve_btfids/libbpf/include
# Removes the debug information. GNU strip will do if it knows BPF objects
# (strip --help lists elf64-bpfle): make generate BPF_STRIP=strip
BPF_STRIP ?= llvm-strip

generate:
	@echo "Generating BPF program..."
	@[ -f internal/ebpf/bpf/vmlinux.h ] || which bpftool > /dev/null || (echo "bpftool required for vmlinux.h generation" && exit 1)
	@which clang > /dev/null || (echo "clang required for BPF compilation" && exit 1)
	@which $(BPF_STRIP) > /dev/null || (echo "$(BPF_STRIP) required to strip the BPF object (see BPF_STRIP in the Makefile)" && exit 1)
	@[ -f internal/ebpf/bpf/vmlinux.h ] || bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/ebpf/bpf/vmlinux.h
	@echo "Using libbpf headers from: $(KERNEL_SRC)"
	cd internal/ebpf && GOPACKAGE=ebpf go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -strip $(BPF_STRIP) -cflags "-O2 -g -Wall -Werror -D__TARGET_ARCH_x86" -target amd64 bpf bpf/s3slower.c -- $(LIBBPF_INCLUDE) -Ibpf
	cd internal/ebpf && { echo "# What bpf_x86_bpfel.o was made of, by make generate with:"; echo "# $$(clang --version | head -1)"; \
		sha256sum bpf/s3slower.c bpf/vmlinux.h bpf_x86_bpfel.o; } > bpf_x86_bpfel.sha256

# Build RPM package (timestamped to the second)
rpm: build $(NFPM)
	VERSION=$(VERSION) RELEASE=$(BUILD_TS) $(NFPM) package --config nfpm.yaml --packager rpm --target .

# Build DEB package (timestamped to the second)
deb: build $(NFPM)
	VERSION=$(VERSION) RELEASE=$(BUILD_TS) $(NFPM) package --config nfpm.yaml --packager deb --target .

$(NFPM):
	go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.41.1

# Build all packages
packages: rpm deb

# Install binary, unit and configuration. A configuration that is there stays.
# Under sudo there is often no Go in the PATH: what was built before is
# installed then. The paths are written into the unit and the configuration, so
# they have to be plain ones.
install:
	@case '$(value PREFIX)$(value SYSCONFDIR)$(value STATEDIR)$(value LOGDIR)' in *[!A-Za-z0-9/._+@:,=-]*) \
		echo "PREFIX, SYSCONFDIR, STATEDIR and LOGDIR can have letters, digits and / . _ + @ : , = - in them"; exit 1;; esac
	@if command -v go > /dev/null; then $(MAKE) --no-print-directory build; \
	elif [ -x $(BUILD_DIR)/$(BINARY_NAME) ]; then echo "no go in the PATH: installing $(BUILD_DIR)/$(BINARY_NAME) as it is"; \
	else echo "no go in the PATH, and nothing built: run make build first"; exit 1; fi
	install -Dm755 $(BUILD_DIR)/$(BINARY_NAME) "$(DESTDIR)$(PREFIX)/bin/$(BINARY_NAME)"
	install -d "$(DESTDIR)$(UNITDIR)" "$(DESTDIR)$(STATEDIR)"
	install -d -m 750 "$(DESTDIR)$(LOGDIR)"
	sed -e 's|/usr/bin/$(BINARY_NAME)|$(PREFIX)/bin/$(BINARY_NAME)|' -e 's|/etc/s3slower/|$(SYSCONFDIR)/s3slower/|' \
		-e 's|/var/lib/s3slower|$(STATEDIR)|' systemd/s3slower.service > "$(DESTDIR)$(UNITDIR)/s3slower.service"
	chmod 644 "$(DESTDIR)$(UNITDIR)/s3slower.service"
	@if [ -e "$(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml" ] || [ -L "$(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml" ]; then \
		echo "kept $(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml; the default is s3slower.yaml here"; \
	else \
		install -d "$(DESTDIR)$(SYSCONFDIR)/s3slower" && \
		{ sed -e 's|/var/log/s3slower/|$(LOGDIR)/|' s3slower.yaml > "$(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml.new" && \
		chmod 644 "$(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml.new" && \
		mv "$(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml.new" "$(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml" || \
		{ rm -f "$(DESTDIR)$(SYSCONFDIR)/s3slower/s3slower.yaml.new"; exit 1; }; }; \
	fi
	@[ -n "$(DESTDIR)" ] || echo "To start it: systemctl daemon-reload && systemctl enable --now s3slower"

# Uninstall what install put there, except the configuration and the logs
uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/$(BINARY_NAME)"
	rm -f "$(DESTDIR)$(UNITDIR)/s3slower.service"
	@echo "left in place: $(DESTDIR)$(SYSCONFDIR)/s3slower $(DESTDIR)$(STATEDIR) $(DESTDIR)$(LOGDIR)"

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR)
	rm -rf $(DIST_DIR)
	rm -f *.rpm *.deb
	go clean

# Show version
version:
	@echo "Version: $(VERSION)"
	@echo "Commit:  $(COMMIT)"
	@echo "Date:    $(BUILD_DATE)"

# Development workflow
dev: deps fmt lint test build

# CI pipeline. It changes no file that is checked in.
ci: deps fmt-check vet lint test-race test-cover test-clients test-validator build test-install

# Help
help:
	@echo "S3Slower Build System"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Build:"
	@echo "  build        Build the binary"
	@echo "  clean        Clean build artifacts"
	@echo ""
	@echo "Test:"
	@echo "  test          Run all tests"
	@echo "  test-race     Run tests with race detection"
	@echo "  test-cover    Run tests with coverage report"
	@echo "  test-clients  Test the Go client of the runtime tests"
	@echo "  test-validator Test the check of the metrics in test-validate"
	@echo "  test-install  Test make install in a temporary directory"
	@echo "  test-privileged Test the BPF programs on this kernel (requires root)"
	@echo "  test-kernels  Test them on other kernels, in virtual machines (requires Docker, KVM)"
	@echo "  test-validate Run E2E validation (requires root + S3)"
	@echo "  test-stress   Run long-running stress test (requires root + S3)"
	@echo ""
	@echo "Package:"
	@echo "  rpm          Build RPM package"
	@echo "  deb          Build DEB package"
	@echo "  packages     Build all packages (RPM and DEB)"
	@echo ""
	@echo "Install:"
	@echo "  install      Install to PREFIX (/usr/local), with a unit that runs it from there"
	@echo "  uninstall    Remove the binary and the unit, not the configuration"
	@echo ""
	@echo "Monitoring:"
	@echo "  monitoring-up   Start Prometheus + Grafana"
	@echo "  monitoring-down Stop Prometheus + Grafana"
	@echo "  monitoring-logs Tail monitoring container logs"
	@echo "  dashboard       Regenerate the Grafana dashboard JSON"
	@echo "  demo-boto3      Run the boto3 AI-pipeline demo workload"
	@echo "  demo-awscli     Run the AWS CLI AI-pipeline demo workload"
	@echo ""
	@echo "Development:"
	@echo "  fmt          Format code"
	@echo "  fmt-check    Fail if there is code to format"
	@echo "  lint         Run linter"
	@echo "  deps         Download dependencies"
	@echo "  tidy         Tidy go.mod"
	@echo "  generate     Generate BPF program (requires clang, llvm-strip, libbpf headers)"
	@echo "  dev          Development workflow (deps, fmt, lint, test, build)"
	@echo "  ci           CI pipeline (all checks that need no root)"
	@echo ""
	@echo "Info:"
	@echo "  version      Show version info"
	@echo "  help         Show this help"
