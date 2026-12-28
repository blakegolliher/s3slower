#!/usr/bin/env python3
"""Tests validate_prometheus.py: it accepts metrics that agree with what was
captured, whatever labels they have, and no others."""

import collections
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("validate_prometheus.py")
CLIENTS = {100: "awscli", 101: "boto3", 102: "elbencho"}
# operation, method, bytes sent, bytes received
REQUESTS = [("PUT_OBJECT", "PUT", 1024, 0), ("PUT_OBJECT", "PUT", 2048, 0),
            ("GET_OBJECT", "GET", 0, 1024), ("HEAD_BUCKET", "HEAD", 0, 0)]
LABELS = [(), ("bucket",), ("endpoint",), ("bucket", "endpoint")]


def events(clients):
    return [{"pid": pid, "operation": op, "client_type": client, "bucket": f"b-{client}",
             "endpoint": f"10.0.0.{i % 2}", "request_size": sent, "response_size": received}
            for pid, client in clients.items() for i, (op, _, sent, received) in enumerate(REQUESTS)]


def series(captured, labels):
    """What s3slower counts for these events: labels -> [requests, sent, received]."""
    counts = collections.defaultdict(lambda: [0, 0, 0])
    for e in captured:
        key = (("comm", e["client_type"]), ("s3_operation", e["operation"]), *((x, e[x]) for x in labels))
        for i, n in enumerate((1, e["request_size"], e["response_size"])):
            counts[key][i] += n
    return counts


def validate(captured, metrics, labels):
    workload = [{"pid": pid, "operation": op, "method": method, "bucket": f"b-{client}",
                 "size": sent or received, "exit_code": 0}
                for pid, client in CLIENTS.items() for op, method, sent, received in REQUESTS]
    lines = []
    for key, values in metrics.items():
        names = ",".join(f'{k}="{v}"' for k, v in key)
        for metric, value in zip(("requests_total", "request_bytes_total", "response_bytes_total"), values):
            lines.append(f"s3slower_{metric}{{{names}}} {value}")
        lines.append(f"s3slower_request_duration_ms_count{{{names}}} {values[0]}")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        (tmp / "metrics").write_text("\n".join(lines) + "\n")
        for name, rows in (("capture", captured), ("workload", workload)):
            (tmp / name).write_text("".join(json.dumps(r) + "\n" for r in rows))
        done = subprocess.run(
            [sys.executable, SCRIPT, "--metrics-file", tmp / "metrics", "--capture", tmp / "capture",
             "--workload", tmp / "workload", "--output", tmp / "report", *(["--labels", ",".join(labels)] if labels else [])],
            capture_output=True, text=True, check=False)
    return done.returncode, done.stdout + done.stderr


def pick(metrics, operation, n=0):
    return [k for k in metrics if ("s3_operation", operation) in k][n]


def relabel(metrics, change):
    """The same counts under other labels."""
    changed = collections.defaultdict(lambda: [0, 0, 0])
    for key, values in metrics.items():
        for i, n in enumerate(values):
            changed[tuple(change(key))][i] += n
    return changed


class Validator(unittest.TestCase):
    def check(self, want, captured, metrics, labels):
        code, said = validate(captured, metrics, labels)
        self.assertEqual(code, want, said)

    def test_metrics_that_agree(self):
        for labels in LABELS:
            with self.subTest(labels=labels):
                captured = events(CLIENTS)
                self.check(0, captured, series(captured, labels), labels)

    def test_another_client_at_work(self):
        for labels in LABELS:
            for name in ("warp", "boto3"):  # one of its own name, and one more of these
                with self.subTest(labels=labels, client=name):
                    captured = events({**CLIENTS, 999: name})
                    metrics = series(captured, labels)
                    self.check(0, captured, metrics, labels)
                    # The capture goes on after the metrics are read.
                    late = [e for e in captured if e["pid"] == 999 and e["operation"] == "HEAD_BUCKET"]
                    self.check(0, captured + late, metrics, labels)
                    metrics[tuple((k, name if k == "comm" else v) for k, v in pick(series(
                        events({999: name}), labels), "HEAD_BUCKET"))][0] += 1
                    self.check(1, captured, metrics, labels)

    def test_wrong_counts(self):
        def fewer(m): m[pick(m, "HEAD_BUCKET")][0] -= 1
        def more(m): m[pick(m, "PUT_OBJECT")][0] += 1
        def nothing_sent(m): [v.__setitem__(1, 0) for v in m.values()]
        def nothing_received(m): [v.__setitem__(2, 0) for v in m.values()]

        def another_client(m):
            m[pick(m, "HEAD_BUCKET")][0] -= 1
            m[pick(m, "HEAD_BUCKET", 1)][0] += 1

        def never_captured(m):
            m[tuple((k, "java" if k == "comm" else v) for k, v in pick(m, "HEAD_BUCKET"))] = [1, 0, 0]

        for labels in LABELS:
            for spoil in (fewer, more, nothing_sent, nothing_received, another_client, never_captured):
                with self.subTest(labels=labels, wrong=spoil.__name__):
                    captured = events(CLIENTS)
                    metrics = series(captured, labels)
                    spoil(metrics)
                    self.check(1, captured, metrics, labels)

    def test_another_client_makes_up_for_it(self):
        captured = events({**CLIENTS, 999: "warp"})
        for labels in LABELS:
            with self.subTest(labels=labels, wrong="fewer"):
                metrics = series(captured, labels)
                metrics[pick(metrics, "HEAD_BUCKET")][0] -= 1
                self.check(1, captured, metrics, labels)
        for n, wrong in ((1, "nothing sent"), (2, "nothing received")):
            with self.subTest(wrong=wrong):
                metrics = series(captured, ("bucket",))
                for key, values in metrics.items():
                    if ("comm", "warp") not in key:
                        values[n] = 0
                self.check(1, captured, metrics, ("bucket",))

    def test_wrong_labels(self):
        captured = events(CLIENTS)
        for labels in LABELS[1:]:
            for label in labels:
                metrics = series(captured, labels)
                victim = pick(metrics, "HEAD_BUCKET")
                with self.subTest(labels=labels, wrong=f"one {label}"):
                    self.check(1, captured, relabel(metrics, lambda key: [
                        (k, "other" if k == label and key == victim else v) for k, v in key]), labels)
                with self.subTest(labels=labels, wrong=f"the same {label} for all"):
                    self.check(1, captured, relabel(metrics, lambda key: [
                        (k, "10.0.0.1" if k == label else v) for k, v in key]), labels)
                with self.subTest(labels=labels, wrong=f"no {label}"):
                    self.check(1, captured, relabel(metrics, lambda key: [
                        (k, v) for k, v in key if k != label]), labels)
            with self.subTest(labels=labels, wrong="not asked for"):
                self.check(1, captured, series(captured, labels), ())


if __name__ == "__main__":
    unittest.main()
