#!/usr/bin/env python3
"""Fetches plain-http URLs with one named pair of system calls, and prints
each fetch as a line of JSON. It is the client of s3slower's runtime tests
that shows which system calls the tracer sees a request through:

    write    write() and read()
    sendto   sendto() and recvfrom(), as send() and recv() are
    writev   writev() and readv()
    sendmsg  sendmsg() and recvmsg()

usage: syscalls.py write|sendto|writev|sendmsg URL..."""
import json
import os
import socket
import sys
from urllib.parse import urlsplit


def fetch(calls, url):
    u = urlsplit(url)
    target = u.path + ("?" + u.query if u.query else "")
    head = f"GET {target} HTTP/1.1\r\nHost: {u.netloc}\r\nConnection: close\r\n\r\n".encode()
    with socket.create_connection((u.hostname, u.port or 80)) as sock:
        fd = sock.fileno()
        # A vector of two, as a client with a body sends: the head, then the rest.
        if calls == "write":
            os.write(fd, head)
        elif calls == "sendto":
            sock.send(head)
        elif calls == "writev":
            os.writev(fd, [head, b""])
        else:
            sock.sendmsg([head, b""])
        answer = b""
        while True:
            # The vector reads are given a small first buffer, so that the
            # response runs on into the second.
            small, large = bytearray(64), bytearray(65536)
            if calls == "write":
                got = os.read(fd, 65536)
            elif calls == "sendto":
                got = sock.recv(65536)
            elif calls == "writev":
                n = os.readv(fd, [small, large])
                got = (bytes(small) + bytes(large))[:n]
            else:
                n = sock.recvmsg_into([small, large])[0]
                got = (bytes(small) + bytes(large))[:n]
            if not got:
                break
            answer += got
    return int(answer.split(b" ", 2)[1])


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("write", "sendto", "writev", "sendmsg"):
        sys.exit(__doc__)
    calls = sys.argv[1]
    print(json.dumps({"client": calls, "pid": os.getpid(), "runtime": "Python " + sys.version.split()[0], "tls": "none"}))
    failed = 0
    for url in sys.argv[2:]:
        try:
            status = fetch(calls, url)
        except Exception as e:  # not sent, or no answer
            status = 0
            print(e, file=sys.stderr)
        failed += status != 200
        print(json.dumps({"op": "GET_OBJECT", "status": status}))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
