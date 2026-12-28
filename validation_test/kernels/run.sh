#!/bin/bash
# Runs the tests of "make test-privileged" on other kernels than the one here,
# each in a virtual machine of its own: a kernel that refuses the BPF programs
# keeps s3slower from starting, and which ones do is not to be told from the
# source.
#
#   validation_test/kernels/run.sh [KERNEL...]
#
# It needs Go, Docker and /dev/kvm. A kernel is a version in Ubuntu's mainline
# archive (https://kernel.ubuntu.com/mainline/), from which it is downloaded
# once, to $KERNELS. The clients are those that need nothing but a kernel: Go,
# and 32-bit programs.
set -euo pipefail

cd "$(dirname "$0")/../.."
KERNELS=${KERNELS:-${XDG_CACHE_HOME:-$HOME/.cache}/s3slower-kernels}
# Programs that interrupt each other whenever they can are the hardest case.
# Kernels before 5.12 do not know this and ignore it.
PARAMETERS=${PARAMETERS-preempt=full}
JOBS=${JOBS:-4} # virtual machines at a time, of 4 CPUs and 4 GB each

# The oldest that is supported, those that distributions have used for long,
# and the newest.
[ $# -gt 0 ] || set -- 5.6.19 5.10.276 5.15.227 6.1.196 6.6.166 6.8.12 6.12.123 6.18.71 7.4

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$KERNELS" "$work/tests" "$work/log"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
go test -c -o "$work/tests/ebpf.test" ./internal/ebpf
go test -c -o "$work/tests/s3slower.test" ./cmd/s3slower
image=$(docker build -q validation_test/kernels)

boot() {
    docker run --rm --device /dev/kvm -v "$KERNELS:/kernels" -v "$work/tests:/tests:ro" "$image" \
        "$1" "$PARAMETERS" './ebpf.test -test.v -test.run "TestKernelAcceptsPrograms|TestLive" &&
            ./s3slower.test -test.v -test.run TestLive' > "$work/log/$1" 2>&1 &&
        echo "ok      $1" || { echo "FAILED  $1"; touch "$work/failed"; }
}
running=0
for kernel in "$@"; do
    boot "$kernel" &
    running=$((running + 1))
    if [ "$running" -ge "$JOBS" ]; then
        wait -n
        running=$((running - 1))
    fi
done
wait

echo
for kernel in "$@"; do
    grep -m 1 '^== kernel' "$work/log/$kernel" || echo "== kernel $kernel did not start"
    grep -E '^ *--- (FAIL|SKIP)|BUG:|refused|too large' "$work/log/$kernel" | sort | uniq -c | head -20 || true
    [ ! -e "$work/failed" ] || grep -q '^exit status 0$' "$work/log/$kernel" || tail -5 "$work/log/$kernel"
done
[ ! -e "$work/failed" ]
