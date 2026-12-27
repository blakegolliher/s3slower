#!/bin/sh
# Tests make install and make uninstall in a temporary directory. Nothing
# outside of it is touched: every path is under DESTDIR.
set -eu
cd "$(dirname "$0")/.."
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
failed=0
check() { # check <what> <command...>
    what=$1
    shift
    if "$@"; then echo "ok    $what"; else echo "WRONG $what"; failed=1; fi
}
to() { "${MAKE:-make}" --no-print-directory "$1" DESTDIR="$stage" PREFIX="$prefix" > /dev/null; }

for prefix in /usr/local /opt/s3slower; do
    config=$stage/etc/s3slower/s3slower.yaml
    unit=$stage/usr/lib/systemd/system/s3slower.service
    rm -rf "${stage:?}/etc" "$stage/usr" "$stage/opt" "$stage/var"

    to install
    program=$(sed -n 's/^ExecStart=\([^ ]*\) .*/\1/p' "$unit")
    check "$prefix: the unit runs the installed program" test "$program" = "$prefix/bin/s3slower" -a -x "$stage$program"
    check "$prefix: the configuration it names is there" test -f "$stage$(sed -n 's/^ExecStart=.*--config \([^ ]*\).*/\1/p' "$unit")"
    check "$prefix: its working directory is there" test -d "$stage$(sed -n 's/^WorkingDirectory=//p' "$unit")"

    echo "debug: true # mine" > "$config"
    to install
    check "$prefix: installing again keeps the configuration" grep -q '# mine' "$config"
    to uninstall
    check "$prefix: uninstalling keeps the configuration" grep -q '# mine' "$config"
    check "$prefix: uninstalling removes the program and the unit" test ! -e "$stage$program" -a ! -e "$unit"
done
exit $failed
