#!/usr/bin/env python3
"""Holds what each test client did against what s3slower reported, for every
result directory run_clients.sh left, and says where that is not what is
expected of the client's runtime.

usage: check.py <results-dir> [name...]"""
import collections
import json
import os
import sys

# What is expected over https. Over plain http every client is traced: the
# tracer reads the request from the system call. Over https it reads it
# from the TLS library, so it sees the clients that use one it has probes
# for: the system's OpenSSL, GnuTLS or NSS, Go's crypto/tls, the AWS CRT.
HTTPS = {
    "boto3": ("all", "Python's ssl module uses the system's OpenSSL"),
    "curl": ("all", "the system's OpenSSL or GnuTLS"),
    "wget": ("all", "the system's GnuTLS or OpenSSL"),
    "go": ("all", "Go's crypto/tls, found in the program itself"),
    "awscli": ("some", "Python and the system's OpenSSL, when it is the distribution's package"),
    "java": ("none", "the JVM's own TLS (JSSE)"),
    "node": (None, "Node.js built against the system's OpenSSL is traced; one with its own copy is not"),
    "node-official": ("none", "Node.js with its own copy of OpenSSL"),
    "rust": ("none", "rustls, compiled into the program"),
}
# Clients that are run over plain http alone: one for each pair of system
# calls a request can be sent and its response received with.
HTTP_ONLY = {
    "write": "write() and read()",
    "sendto": "sendto() and recvfrom()",
    "writev": "writev() and readv()",
    "sendmsg": "sendmsg() and recvmsg()",
}
ORDER = list(HTTPS) + list(HTTP_ONLY)


def lines(path):
    if not os.path.exists(path):
        return []
    out = []
    for line in open(path, errors="replace"):
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def outcome(directory, client, scheme):
    """Returns (verdict, text) for one client over one scheme."""
    base = os.path.join(directory, f"{client}-{scheme}")
    if not os.path.exists(base + ".client"):
        return None, "not run"
    said = lines(base + ".client")
    events = lines(base + ".events")
    pids = {row["pid"] for row in said if "pid" in row}
    if pids:
        events = [e for e in events if e.get("pid") in pids]
    sent = collections.Counter((r["op"], r["status"]) for r in said if "op" in r)
    traced = collections.Counter((e.get("operation"), e.get("status_code")) for e in events)
    code = open(base + ".exit").read().strip() if os.path.exists(base + ".exit") else "?"
    if client == "awscli":
        if code != "0":
            return "failed", f"client failed (exit {code})"
        n = sum(traced.values())
        return ("some" if n >= 4 else "none" if n == 0 else "partial"), f"{n} reported"
    if not sent or code != "0" or any(status == 0 for _, status in sent):
        return "failed", f"client failed (exit {code})"
    n, m = sum((sent & traced).values()), sum(sent.values())
    if traced == sent:
        return "all", f"{m} of {m}"
    if not traced:
        return "none", f"0 of {m}"
    extra = traced - sent
    text = f"{n} of {m}"
    if extra:
        text += ", and " + ", ".join(f"{op} {status} x{k}" for (op, status), k in sorted(extra.items(), key=str)) + " not sent"
    return "partial", text


def expected(directory, client, scheme):
    if scheme == "http":
        return "some" if client == "awscli" else "all"
    want = HTTPS[client][0]
    if client == "node":
        # The test asks the node it ran whether it links the system's libssl.
        for line in open(os.path.join(directory, "runtimes.txt"), errors="replace"):
            if line.startswith("node:"):
                want = "all" if line.rstrip().endswith("libssl: 1") else "none"
    return want


def report(directory, name):
    wrong = 0
    log = os.path.join(directory, "run.log")
    head = [l.rstrip() for l in open(log, errors="replace")][:4] if os.path.exists(log) else []
    print(f"== {name}")
    for line in head:
        print("   " + line)
    if not os.path.exists(os.path.join(directory, "tracer.pid")):
        print("   NO RESULT: the tracer did not run")
        return 1
    print(f"   {'client':14s} {'http':28s} {'https':28s} what carries its requests over https")
    for client in ORDER:
        cells = []
        for scheme in ("http", "https"):
            verdict, text = outcome(directory, client, scheme)
            if verdict is None:
                cells.append("-")
                continue
            want = expected(directory, client, scheme)
            ok = verdict == want
            wrong += not ok
            cells.append(f"{text} {'ok' if ok else 'NOT AS EXPECTED (' + str(want) + ')'}")
        if cells != ["-", "-"]:
            note = HTTPS[client][1] if client in HTTPS else "(not run: over http, " + HTTP_ONLY[client] + ")"
            print(f"   {client:14s} {cells[0]:28s} {cells[1]:28s} {note}")
    # A client that is not installed is passed over when the test runs, so what
    # did not run is said here: "all as expected" is of the others.
    ran = [c for c in ORDER if any(outcome(directory, c, s)[0] for s in ("http", "https"))]
    print(f"   ran: {', '.join(ran) or 'nothing'}")
    missing = [c for c in ORDER if c not in ran]
    if missing:
        print(f"   DID NOT RUN: {', '.join(missing)}")
    wrong += not ran
    dropped = 0
    for line in open(os.path.join(directory, "metrics.txt"), errors="replace") if os.path.exists(os.path.join(directory, "metrics.txt")) else []:
        if line.startswith("s3slower_events_dropped_total"):
            dropped += float(line.split()[-1])
    print(f"   events dropped: {int(dropped)}")
    wrong += dropped > 0
    for extra in ("probes.txt", "runtimes.txt"):
        path = os.path.join(directory, extra)
        if os.path.exists(path):
            for line in open(path, errors="replace"):
                print(f"   [{extra[:-4]}] {line.rstrip()}")
    return wrong


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    root = sys.argv[1]
    names = sys.argv[2:] or sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))
    wrong = sum(report(os.path.join(root, name), name) for name in names)
    print(f"\n{'all as expected' if not wrong else str(wrong) + ' result(s) not as expected'} in {len(names)} run(s)")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
