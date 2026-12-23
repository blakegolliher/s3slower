#!/bin/bash
# Runtime tests: are the S3 requests of Java, Node.js, Rust, Go, Python and
# the usual tools reported, over http and over https, on this host and in
# other distributions? See README.md beside this file.
#
# usage: run.sh [--host] [--images "IMAGE ..."] [--deb FILE] [--rpm FILE] [--rebuild] [--down]
#
#   --host      test on this host, with $S3SLOWER_BIN (default: build/s3slower)
#   --images    test in these container images, with the package installed in
#               each (default: none; "default" for the list below)
#   --deb/--rpm the packages to install (default: the newest in the repository)
#   --rebuild   build the test clients again
#   --down      only stop the test S3 server and remove what a run left
#
# Needs podman (or ENGINE=docker) and sudo: the tracer needs root, and so
# do the containers it runs in. Nothing here needs credentials: the S3
# server is a local one, started for the test.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
BUILD=$HERE/.build
ENGINE=${ENGINE:-podman}
SUDO=${SUDO-sudo -n}
S3_IMAGE=${S3_IMAGE:-docker.io/versity/versitygw:latest}
MAVEN_IMAGE=${MAVEN_IMAGE:-docker.io/library/maven:3.9-eclipse-temurin-21}
DEFAULT_IMAGES="docker.io/library/debian:12 docker.io/library/debian:13 docker.io/library/ubuntu:22.04 docker.io/library/ubuntu:24.04 docker.io/library/fedora:latest docker.io/library/almalinux:10 docker.io/library/amazonlinux:2023"
# The local test server's own key. It opens nothing else.
ACCESS=s3slower-test
SECRET=s3slower-test-secret
HTTP_PORT=19000
HTTPS_PORT=19443
BUCKET=runtimes

host=0 images="" deb="" rpm="" rebuild=0 down=0
while [ $# -gt 0 ]; do
    case $1 in
        --host) host=1 ;;
        --images) images=$2; shift ;;
        --deb) deb=$2; shift ;;
        --rpm) rpm=$2; shift ;;
        --rebuild) rebuild=1 ;;
        --down) down=1 ;;
        *) sed -n '2,18p' "$0"; exit 2 ;;
    esac
    shift
done
[ "$images" = default ] && images=$DEFAULT_IMAGES

server_down() {
    $ENGINE rm -f s3slower-rt-http s3slower-rt-https > /dev/null 2>&1
}
if [ $down = 1 ]; then
    server_down
    $SUDO $ENGINE ps -a --format '{{.Names}}' 2> /dev/null | grep '^s3slower-rt-' | xargs -r $SUDO $ENGINE rm -f > /dev/null
    exit 0
fi

# --- the test clients ---------------------------------------------------------
build_clients() {
    mkdir -p "$BUILD/go" "$BUILD/java" "$BUILD/m2"
    if [ $rebuild = 1 ] || [ ! -x "$BUILD/go/s3go" ]; then
        echo "building the Go client"
        (cd "$HERE/clients/go" && CGO_ENABLED=0 go build -trimpath -o "$BUILD/go/s3go" .) || return 1
    fi
    if [ $rebuild = 1 ] || [ ! -d "$HERE/clients/node/node_modules" ]; then
        echo "installing the Node.js client's SDK"
        (cd "$HERE/clients/node" && npm ci --no-audit --no-fund > /dev/null) || return 1
    fi
    if [ $rebuild = 1 ] || [ ! -x "$BUILD/rust-target/release/s3rust" ]; then
        echo "building the Rust client (several minutes the first time)"
        (cd "$HERE/clients/rust" && CARGO_TARGET_DIR="$BUILD/rust-target" cargo build --release --locked 2>&1 | tail -3) || return 1
    fi
    if [ $rebuild = 1 ] || [ ! -f "$BUILD/java/s3java.jar" ]; then
        echo "building the Java client"
        if command -v mvn > /dev/null; then
            (cd "$HERE/clients/java" && mvn -q -B -Dproject.build.directory="$BUILD/java-target" package &&
                cp "$BUILD/java-target/s3java.jar" "$BUILD/java/") || return 1
        else
            $ENGINE run --rm --security-opt label=disable -v "$HERE/clients/java:/src:ro" -v "$BUILD/java:/out" \
                -v "$BUILD/m2:/root/.m2" "$MAVEN_IMAGE" \
                sh -c 'mkdir /work && cp -r /src/. /work && cd /work && mvn -q -B package && cp target/s3java.jar /out/' || return 1
        fi
    fi
}

# --- the test S3 server: one over http, one over https ----------------------------
make_certs() {
    local c=$BUILD/certs
    [ -f "$c/server.crt" ] && return 0
    mkdir -p "$c"
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=s3slower runtime test CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
        -keyout "$c/ca.key" -out "$c/ca.crt" 2> /dev/null || return 1
    openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout "$c/server.key" -out "$c/server.csr" 2> /dev/null || return 1
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$c/server.ext"
    openssl x509 -req -in "$c/server.csr" -CA "$c/ca.crt" -CAkey "$c/ca.key" -CAcreateserial -days 30 \
        -extfile "$c/server.ext" -out "$c/server.crt" 2> /dev/null || return 1
    chmod 644 "$c/server.key" # read by the server's container, and good for nothing but this test
}
server_up() {
    server_down
    local scheme port tls
    for scheme in http https; do
        mkdir -p "$BUILD/s3data-$scheme/$BUCKET"
        [ $scheme = http ] && port=$HTTP_PORT tls=() || port=$HTTPS_PORT tls=(--cert /certs/server.crt --key /certs/server.key)
        $ENGINE run -d --name s3slower-rt-$scheme --network host --security-opt label=disable \
            -v "$BUILD/s3data-$scheme:/data" -v "$BUILD/certs:/certs:ro" "$S3_IMAGE" \
            --access $ACCESS --secret $SECRET --port 127.0.0.1:$port "${tls[@]}" posix /data > /dev/null || return 1
    done
    for _ in $(seq 1 40); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$HTTP_PORT/)" != 000 ] &&
            [ "$(curl -s -o /dev/null --cacert "$BUILD/certs/ca.crt" -w '%{http_code}' https://127.0.0.1:$HTTPS_PORT/)" != 000 ] && return 0
        sleep 0.5
    done
    echo "the test S3 server did not come up:"
    $ENGINE logs s3slower-rt-http 2>&1 | tail -5
    $ENGINE logs s3slower-rt-https 2>&1 | tail -5
    return 1
}

# The variables run_clients.sh reads, as arguments for env or for -e. The
# server is named by address: Node.js 18 looks "localhost" up as ::1 alone.
client_env() { # client_env <results> <build> <tests> <prefix>
    echo "RESULTS=$1" "BUILD=$2" "CA_FILE=$2/certs/ca.crt" "S3_HTTP=http://127.0.0.1:$HTTP_PORT" \
        "S3_HTTPS=https://127.0.0.1:$HTTPS_PORT" "S3_BUCKET=$BUCKET" "S3_PREFIX=$4" \
        "AWS_ACCESS_KEY_ID=$ACCESS" "AWS_SECRET_ACCESS_KEY=$SECRET" "RESULTS_OWNER=$(id -u):$(id -g)"
}
# A node with its own copy of OpenSSL, as nodejs.org and NodeSource build it.
node_official() {
    local node
    node=$(command -v node) || return 0
    ldd "$node" 2> /dev/null | grep -q libssl || echo "$node"
}
fresh() { # an empty result directory
    local dir=$BUILD/results/$1
    case $dir in "$BUILD"/results/?*) $SUDO rm -rf "$dir" ;; esac
    mkdir -p "$dir"
    echo "$dir"
}
probes() { # what the tracer with this pid has probes on
    command -v bpftool > /dev/null || return 0
    $SUDO bpftool perf list 2> /dev/null | awk -v p="pid $1 " 'index($0, p)' | grep -o 'filename [^ ]*' | sort | uniq -c |
        awk '{print $3 " (" $1 ")"}'
}

run_host() {
    local results bin=${S3SLOWER_BIN:-$REPO/build/s3slower}
    results=$(fresh host)
    echo "== this host, with $bin"
    # The tracer is started as root; the clients run as whoever runs this.
    # shellcheck disable=SC2046
    env $(client_env "$results" "$BUILD" "$HERE" "run-$(date +%s)-host") S3SLOWER_BIN="$bin" TRACER_SUDO="$SUDO" \
        NODE_OFFICIAL="$(node_official)" bash "$HERE/run_clients.sh" &
    local runner=$!
    for _ in $(seq 1 80); do [ -f "$results/tracer.pid" ] && break; sleep 0.5; done
    [ -f "$results/tracer.pid" ] && probes "$(cat "$results/tracer.pid")" > "$results/probes.txt"
    wait $runner
    $SUDO chown -R "$(id -u):$(id -g)" "$results"
}

run_image() {
    local image=$1 name family pkg results node mount=()
    name=$(basename "$image" | tr ':/' '--')
    case $image in *debian* | *ubuntu*) family=apt pkg=$deb ;; *) family=dnf pkg=$rpm ;; esac
    echo "== $image, with $(basename "$pkg")"
    results=$(fresh "$name")
    rm -rf "$BUILD/pkg-$family" && mkdir -p "$BUILD/pkg-$family" && cp "$pkg" "$BUILD/pkg-$family/" || return 1
    $SUDO $ENGINE build -q -t "s3slower-rt:$name" --build-arg "BASE=$image" -f "$HERE/distros/Containerfile.$family" \
        "$HERE/distros" > "$results/image-build.log" 2>&1 || { echo "   could not build the image:"; tail -5 "$results/image-build.log"; return 1; }
    node=$(node_official)
    [ -n "$node" ] && mount=(-v "$node:/opt/node-official/node:ro" -e NODE_OFFICIAL=/opt/node-official/node)
    # Privileged, in the host's PID namespace and with the kernel's tracefs,
    # as a tracer installed on that distribution would be: it loads eBPF
    # programs, reads /proc and learns of new programs from a tracepoint.
    # shellcheck disable=SC2046
    $SUDO $ENGINE run -d --name "s3slower-rt-$name" --privileged --pid=host --network host \
        -v /sys/kernel/tracing:/sys/kernel/tracing \
        -v "$HERE:/tests:ro" -v "$BUILD:/build:ro" -v "$results:/results" -v "$BUILD/pkg-$family:/pkg:ro" "${mount[@]}" \
        $(client_env /results /build /tests "run-$(date +%s)-$name" | sed 's/[^ ]*=[^ ]*/-e &/g') \
        "s3slower-rt:$name" bash /tests/run_clients.sh > /dev/null || return 1
    for _ in $(seq 1 120); do
        [ -f "$results/tracer.pid" ] && break
        [ "$($SUDO $ENGINE inspect -f '{{.State.Running}}' "s3slower-rt-$name" 2> /dev/null)" = true ] || break
        sleep 0.5
    done
    [ -f "$results/tracer.pid" ] && probes "$(cat "$results/tracer.pid")" > "$results/probes.txt"
    $SUDO $ENGINE wait "s3slower-rt-$name" > /dev/null
    $SUDO $ENGINE logs "s3slower-rt-$name" 2>&1 | sed 's/^/   /'
    $SUDO $ENGINE rm -f "s3slower-rt-$name" > /dev/null
    $SUDO chown -R "$(id -u):$(id -g)" "$results"
}

[ $host = 0 ] && [ -z "$images" ] && { sed -n '2,18p' "$0"; exit 2; }
[ -n "$deb" ] || deb=$(/bin/ls -t "$REPO"/s3slower_*.deb 2> /dev/null | head -1)
[ -n "$rpm" ] || rpm=$(/bin/ls -t "$REPO"/s3slower-*.rpm 2> /dev/null | head -1)
build_clients || { echo "could not build the test clients"; exit 1; }
make_certs || { echo "could not make the test certificate"; exit 1; }
trap server_down EXIT
server_up || exit 1
echo "test S3 server: $($ENGINE run --rm "$S3_IMAGE" --version 2> /dev/null | head -1 | tr -s ' ')"

names=()
if [ $host = 1 ]; then
    run_host
    names+=(host)
fi
for image in $images; do
    run_image "$image"
    names+=("$(basename "$image" | tr ':/' '--')")
done
echo
python3 "$HERE/check.py" "$BUILD/results" "${names[@]}"
