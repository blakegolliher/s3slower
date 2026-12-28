#!/bin/sh
# Tests make install and make uninstall in a temporary directory. Nothing
# outside of it is touched: every path is under DESTDIR.
set -eu
cd "$(dirname "$0")/.."
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
failed=0
rm -f build/s3slower # with Go there, install builds it
check() { # check <what> <command...>
    what=$1
    shift
    if "$@"; then echo "ok    $what"; else echo "WRONG $what"; failed=1; fi
}
to() { "${MAKE:-make}" --no-print-directory "$1" DESTDIR="$stage" PREFIX="$prefix" LOGDIR="$logs" > /dev/null; }
logs=/var/log/s3slower

for prefix in /usr/local /opt/s3slower; do
    config=$stage/etc/s3slower/s3slower.yaml
    unit=$stage/usr/lib/systemd/system/s3slower.service
    rm -rf "${stage:?}/etc" "$stage/usr" "$stage/opt" "$stage/var"

    to install
    program=$(sed -n 's/^ExecStart=\([^ ]*\) .*/\1/p' "$unit")
    check "$prefix: the unit runs the installed program" test "$program" = "$prefix/bin/s3slower" -a -x "$stage$program"
    check "$prefix: the configuration it names is there" test -f "$stage$(sed -n 's/^ExecStart=.*--config \([^ ]*\).*/\1/p' "$unit")"
    check "$prefix: its working directory is there" test -d "$stage$(sed -n 's/^WorkingDirectory=//p' "$unit")"
    log=$(sed -n 's/^ *samples_path: *\([^ ]*\).*/\1/p' "$config")
    check "$prefix: the directory for the log is there" test "${log%/*}" = "$logs" -a -d "$stage${log%/*}"

    echo "debug: true # mine" > "$config"
    to install
    check "$prefix: installing again keeps the configuration" grep -q '# mine' "$config"
    to uninstall
    check "$prefix: uninstalling keeps the configuration" grep -q '# mine' "$config"
    check "$prefix: uninstalling removes the program and the unit" test ! -e "$stage$program" -a ! -e "$unit"
    logs=/srv/logs/s3slower
done

# An install that fails must not leave half a configuration, which the next one
# would keep. sed takes some of these for more than a path, and so does systemd.
rm -rf "${stage:?}/etc"
prefix=/usr/local
config=$stage/etc/s3slower/s3slower.yaml
for logs in '/srv/a|b' '/srv/a&b' '/srv/a\b' '/srv/a b' '/srv/%h' '/srv/$HOME/logs'; do
    check "LOGDIR=$logs is refused" sh -c '! "$@" 2> /dev/null' - "${MAKE:-make}" -s install DESTDIR="$stage" PREFIX="$prefix" LOGDIR="$logs"
    check "LOGDIR=$logs leaves no configuration" test ! -e "$config"
done
for path in PREFIX SYSCONFDIR STATEDIR; do
    check "$path=/a b is refused" sh -c '! "$@" 2> /dev/null' - "${MAKE:-make}" -s install DESTDIR="$stage" "$path=/a b"
done
tools=$(mktemp -d)
trap 'rm -rf "$stage" "$tools"' EXIT
cat > "$tools/sed" << END
#!/bin/sh
case "\$*" in *s3slower.yaml) head -c 100 s3slower.yaml; exit 1;; esac # the disk is full
exec "$(command -v sed)" "\$@"
END
chmod 755 "$tools/sed"
logs=/var/log/s3slower
check "a configuration that cannot be written is an error" sh -c '! PATH=$1:$PATH "$2" -s install DESTDIR="$3" > /dev/null 2>&1' - "$tools" "${MAKE:-make}" "$stage"
check "and is not left behind" test -z "$(ls "$stage/etc/s3slower")"
to install
check "the next install puts it there" grep -q '^ *samples_path: */var/log/s3slower/' "$config"

# To a file that is to be there later, say.
ln -sf nowhere "$config"
to install
check "a configuration that is a link stays one" test -L "$config"

# What sudo does on many systems: the PATH of root has no Go in it.
bare=$(mktemp -d)
trap 'rm -rf "$stage" "$tools" "$bare"' EXIT
for tool in sh make install sed chmod cat date dirname mkdir mv rm uname; do
    ln -s "$(command -v "$tool")" "$bare/$tool"
done
without_go() { PATH=$bare "$bare/make" --no-print-directory install DESTDIR="$stage" PREFIX=/usr/local > /dev/null 2> "$bare/said"; }
check "without Go: what was built before is installed" without_go
check "without Go: the program is there" test -x "$stage/usr/local/bin/s3slower"
check "without Go: there is no error to wonder about" test ! -s "$bare/said"
exit $failed
