# What run.sh boots kernels with.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    qemu-system-x86 busybox-static cpio curl ca-certificates zstd >/dev/null
COPY boot.sh init /
ENTRYPOINT ["/boot.sh"]
