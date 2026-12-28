#!/bin/bash
# boot.sh KERNEL PARAMETERS COMMAND: runs COMMAND in the directory /tests,
# on a kernel of Ubuntu's mainline archive that is kept in /kernels.
set -euo pipefail
kernel=$1 parameters=$2 command=$3
image=/kernels/$kernel
if [ ! -s "$image" ]; then
    archive=https://kernel.ubuntu.com/mainline/v$kernel/amd64
    package=$(curl -fsSL "$archive/" | grep -oE 'linux-image-unsigned-[^"<>]*-generic_[^"<>]*_amd64\.deb' | head -1)
    work=$(mktemp -d)
    curl -fsSL -o "$work/package" "$archive/$package"
    dpkg-deb --fsys-tarfile "$work/package" | tar -xO --wildcards './boot/vmlinuz-*' > "$work/image"
    mv "$work/image" "$image"
fi

root=$(mktemp -d)
mkdir -p "$root"/{bin,proc,sys,dev,tmp,tests}
cp /bin/busybox "$root/bin/"
cp /init "$root/init"
cp -r /tests/. "$root/tests/"
printf '%s\n' "$command" > "$root/tests/command"
(cd "$root" && find . | cpio -o -H newc --quiet) > /initramfs

timeout "${LIMIT:-150}" qemu-system-x86_64 -enable-kvm -cpu host -smp "${CPUS:-4}" -m 4G \
    -nographic -no-reboot -kernel "$image" -initrd /initramfs \
    -append "console=ttyS0 quiet panic=-1 $parameters" < /dev/null | tr -d '\r' > /console || true
# The first line comes after what the BIOS printed.
sed -n '/== kernel [0-9]/,$p' /console | sed 's/^.*== kernel/== kernel/'
grep -q '^exit status 0$' /console || { tail -3 /console; exit 1; }
