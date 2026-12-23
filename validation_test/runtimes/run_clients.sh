#!/bin/bash
# Runs every test client against the test S3 server while s3slower traces,
# and files, for each client and for http and https, what the client did
# and what the tracer reported meanwhile. check.py reads the result.
#
# run.sh starts it and sets its variables: in a container for a
# distribution, as root and with the s3slower package to install in /pkg,
# or on the host itself as the user who ran run.sh, with S3SLOWER_BIN
# naming the binary to test and TRACER_SUDO how to start it as root. The
# clients need no privilege and run as whoever runs this.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
: "${RESULTS:?}" "${BUILD:?}" "${S3_HTTP:?}" "${S3_HTTPS:?}" "${S3_BUCKET:?}" "${S3_PREFIX:?}" "${CA_FILE:?}"
TRACER_PORT=${TRACER_PORT:-19105}
unset AWS_PROFILE AWS_SESSION_TOKEN AWS_DEFAULT_PROFILE
export AWS_REGION=${AWS_REGION:-us-east-1} AWS_EC2_METADATA_DISABLED=true
mkdir -p "$RESULTS"
say() { echo "$*" | tee -a "$RESULTS/run.log"; }

# --- the package, if there is one to install -------------------------------
if [ -d /pkg ] && [ -z "${S3SLOWER_BIN:-}" ]; then
    if command -v dpkg > /dev/null; then
        dpkg -i /pkg/*.deb > "$RESULTS/install.log" 2>&1
    else
        dnf -y install /pkg/*.rpm > "$RESULTS/install.log" 2>&1
    fi
    installed=$?
    say "package install: exit $installed"
    if [ $installed != 0 ]; then
        tail -5 "$RESULTS/install.log" | tee -a "$RESULTS/run.log"
        exit 3
    fi
fi
BIN=${S3SLOWER_BIN:-s3slower}
say "system: $(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r)"
say "tracer: $("$BIN" --version 2>&1)"
say "TLS libraries here: $(ldconfig -p 2> /dev/null | grep -o -E 'lib(ssl|gnutls|nspr4)\.so[.0-9]*' | sort -u | tr '\n' ' ')"

# --- the tracer -------------------------------------------------------------
AS_ROOT=${TRACER_SUDO:-}
# shellcheck disable=SC2086
$AS_ROOT "$BIN" run --prometheus --host 127.0.0.1 --port "$TRACER_PORT" --output json --log-dir "$RESULTS/tracer-logs" \
    > "$RESULTS/events.jsonl" 2> "$RESULTS/tracer.stderr" &
STARTED=$!
for _ in $(seq 1 60); do
    grep -q 'tracer started' "$RESULTS/tracer.stderr" && break
    kill -0 $STARTED 2> /dev/null || [ -n "$AS_ROOT" ] || break
    sleep 0.5
done
if ! grep -q 'tracer started' "$RESULTS/tracer.stderr"; then
    say "the tracer did not start:"
    tee -a "$RESULTS/run.log" < "$RESULTS/tracer.stderr"
    exit 3
fi
# Started through sudo, the tracer is sudo's child.
TRACER=$STARTED
[ -n "$AS_ROOT" ] && TRACER=$(pgrep -P $STARTED -x "$(basename "$BIN" | cut -c1-15)" | head -1)
echo "$TRACER" > "$RESULTS/tracer.pid"
sleep 3 # run.sh lists the probes meanwhile

# --- the clients --------------------------------------------------------------
# step <name> <scheme> <command...> runs one client and keeps its account
# of what it did (.client) and what the tracer reported meanwhile (.events).
step() {
    local name=$1 scheme=$2
    shift 2
    local out=$RESULTS/$name-$scheme before
    before=$(wc -l < "$RESULTS/events.jsonl")
    "$@" > "$out.client" 2> "$out.stderr"
    echo $? > "$out.exit"
    sleep 2
    tail -n +$((before + 1)) "$RESULTS/events.jsonl" > "$out.events"
    say "  $name over $scheme: exit $(cat "$out.exit"), $(grep -c '"op"' "$out.client") requests by its own account, $(wc -l < "$out.events") reported"
}
# fetch <tool> <url...> fetches each URL with curl or wget, one process each,
# and prints the line of JSON the workload programs print for a request.
fetch() {
    local tool=$1 url status
    shift
    for url in "$@"; do
        if [ "$tool" = curl ]; then
            status=$(curl -s -o /dev/null --cacert "$CA_FILE" -w '%{http_code}' "$url")
        else
            # The status of the last response wget prints with -S.
            status=$(wget -S -O /dev/null --ca-certificate="$CA_FILE" "$url" 2>&1 |
                awk '$1 ~ /^HTTP\// {s = $2} END {print s + 0}')
        fi
        echo "{\"op\":\"GET_OBJECT\",\"status\":$status}"
    done
}
# awscli does the four things people do with it; how many requests that is
# depends on its version, so its lines are not counted against the tracer's.
awscli() {
    local s3=(aws --endpoint-url "$S3_ENDPOINT" s3) at=s3://$S3_BUCKET/$S3_PREFIX/awscli
    head -c 4096 /dev/zero > "$RESULTS/awscli.upload"
    "${s3[@]}" cp --only-show-errors "$RESULTS/awscli.upload" "$at/object" &&
        "${s3[@]}" ls "$at/" > /dev/null &&
        "${s3[@]}" cp --only-show-errors "$at/object" "$RESULTS/awscli.download" &&
        "${s3[@]}" rm --only-show-errors "$at/object"
}

node_major() { "$1" -p 'process.versions.node.split(".")[0]' 2> /dev/null || echo 0; }
have() { command -v "$1" > /dev/null 2>&1; }

# Each runtime's own way of being told to trust the test server's certificate.
export AWS_CA_BUNDLE=$CA_FILE NODE_EXTRA_CA_CERTS=$CA_FILE SSL_CERT_FILE=$CA_FILE
JAVA_TRUST=()
if have java && have keytool; then
    rm -f "$RESULTS/trust.jks"
    keytool -importcert -noprompt -alias s3slower-test -file "$CA_FILE" -keystore "$RESULTS/trust.jks" \
        -storetype JKS -storepass changeit > /dev/null 2>&1
    JAVA_TRUST=(-Djavax.net.ssl.trustStore="$RESULTS/trust.jks" -Djavax.net.ssl.trustStorePassword=changeit)
fi

for scheme in http https; do
    [ $scheme = http ] && export S3_ENDPOINT=$S3_HTTP || export S3_ENDPOINT=$S3_HTTPS
    say "$scheme ($S3_ENDPOINT)"
    if have python3 && python3 -c 'import boto3' 2> /dev/null; then
        step boto3 $scheme python3 "$HERE/clients/python/workload.py"
        mapfile -t URLS < <(python3 "$HERE/clients/python/workload.py" --presign 3 2> "$RESULTS/presign-$scheme.stderr")
        sleep 1
    else
        say "  no boto3 here: the clients that fetch presigned URLs are left out too"
        URLS=()
    fi
    if [ ${#URLS[@]} -gt 0 ]; then
        have curl && step curl $scheme fetch curl "${URLS[@]}"
        have wget && step wget $scheme fetch wget "${URLS[@]}"
        [ -x "$BUILD/go/s3go" ] && step go $scheme "$BUILD/go/s3go" "${URLS[@]}"
        # Over http, each pair of system calls a request can travel by.
        if [ $scheme = http ]; then
            for calls in write sendto writev sendmsg; do
                step $calls $scheme python3 "$HERE/clients/python/syscalls.py" $calls "${URLS[@]}"
            done
        fi
    fi
    have aws && step awscli $scheme awscli
    have java && [ -f "$BUILD/java/s3java.jar" ] && step java $scheme java "${JAVA_TRUST[@]}" -jar "$BUILD/java/s3java.jar"
    if have node && [ "$(node_major node)" -ge 18 ]; then
        step node $scheme node "$HERE/clients/node/workload.mjs"
    fi
    if [ -n "${NODE_OFFICIAL:-}" ] && [ -x "$NODE_OFFICIAL" ] && [ "$(node_major "$NODE_OFFICIAL")" -ge 18 ]; then
        step node-official $scheme "$NODE_OFFICIAL" "$HERE/clients/node/workload.mjs"
    fi
    [ -x "$BUILD/rust-target/release/s3rust" ] && step rust $scheme "$BUILD/rust-target/release/s3rust"
done

# --- what the runtimes are, for the report ----------------------------------------
{
    have java && echo "java: $(java -version 2>&1 | head -1)"
    have node && echo "node: $(node --version), OpenSSL $(node -p process.versions.openssl), linked to the system's libssl: $(ldd "$(command -v node)" 2> /dev/null | grep -c libssl)"
    [ -n "${NODE_OFFICIAL:-}" ] && [ -x "$NODE_OFFICIAL" ] && echo "node-official: $("$NODE_OFFICIAL" --version), linked to the system's libssl: $(ldd "$NODE_OFFICIAL" 2> /dev/null | grep -c libssl)"
    have curl && echo "curl: $(curl --version | head -1 | cut -d' ' -f1-5)"
    have wget && echo "wget: $(wget --version | head -1), linked to: $(ldd "$(command -v wget)" 2> /dev/null | grep -o -E 'lib(ssl|gnutls)[^ ]*' | tr '\n' ' ')"
    have aws && echo "awscli: $(aws --version 2>&1 | cut -d' ' -f1-2)"
    have python3 && echo "python: $(python3 -c 'import ssl, sys, boto3; print(sys.version.split()[0], ssl.OPENSSL_VERSION, "boto3", boto3.__version__)' 2>&1)"
} > "$RESULTS/runtimes.txt"

curl -s "http://127.0.0.1:$TRACER_PORT/metrics" > "$RESULTS/metrics.txt" 2> /dev/null
# shellcheck disable=SC2086
$AS_ROOT kill -INT "$TRACER"
wait $STARTED 2> /dev/null
say "tracer stopped; events dropped: $(awk '/^s3slower_events_dropped_total/ {s += $NF} END {print s + 0}' "$RESULTS/metrics.txt")"
# In a container this ran as root; the results go back to who asked for them.
[ "$(id -u)" = 0 ] && [ -n "${RESULTS_OWNER:-}" ] && chown -R "$RESULTS_OWNER" "$RESULTS"
exit 0
