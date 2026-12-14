"""Measure identical successful responses, on fixed local lab endpoints."""
import argparse
import csv
import http.client
import math
import os
import random
import ssl
import statistics
import time
from pathlib import Path
from client import CERTS, HOST

MODES = ("http", "https", "mtls")
PORTS = dict(zip(MODES, (18080, 8443, 9443)))
PAYLOAD = b"LAB_BENCHMARK_DATA"


def context(mode):
    if mode == "http":
        return None
    ctx = ssl.create_default_context(cafile=str(CERTS / "lab-ca.crt"))
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if mode == "mtls":
        ctx.load_cert_chain(CERTS / "client.crt", CERTS / "client.key")
    return ctx


def connection(mode, ctx):
    host = HOST or f"{mode}-server"
    if ctx is None:
        return http.client.HTTPConnection(host, PORTS[mode], timeout=5)
    return http.client.HTTPSConnection(host, PORTS[mode], context=ctx, timeout=5)


def request(conn):
    conn.request("GET", "/benchmark")
    response = conn.getresponse()
    if response.status != 200 or response.read() != PAYLOAD:
        raise RuntimeError("Unexpected benchmark response")


def now():
    return time.perf_counter_ns() / 1e6


def collect(mode, policy, count, trial, ctx):
    rows = []
    conn = None
    try:
        for i in range(count):
            setup = None
            if conn is None:
                conn = connection(mode, ctx)
                start = now()
                conn.connect()
                setup = now() - start
            sock = conn.sock
            if sock is None:
                raise RuntimeError("Missing socket")
            reused_session = getattr(sock, "session_reused", False)
            if reused_session:
                raise RuntimeError("Unexpected TLS session resumption")
            start = now()
            request(conn)
            elapsed = now() - start
            if conn.sock is not sock:
                raise RuntimeError("Unexpected connection replacement/close")
            rows.append(dict(mode=mode, policy=policy, trial=trial, request=i+1,
                             setup_ms=setup, request_ms=elapsed,
                             total_ms=elapsed+(setup or 0),
                             tls_version=sock.version() if ctx else "none",
                             cipher=sock.cipher()[0] if ctx else "none"))
            if policy == "new":
                conn.close()
                conn = None
    finally:
        if conn:
            conn.close()
    return rows


def p95(values):
    return sorted(values)[math.ceil(.95*len(values))-1]


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--requests", type=int, default=100)
    p.add_argument("--trials", type=int, default=5)
    p.add_argument("--out", type=Path, default=Path("/results"))
    args = p.parse_args()
    if args.requests < 2 or args.trials < 1:
        p.error("At least 2 requests and 1 trial required")
    args.out.mkdir(parents=True, exist_ok=True)
    contexts = {mode: context(mode) for mode in MODES}
    combos = [(mode, policy) for mode in MODES for policy in ("new", "persistent")]
    rng = random.Random(2026)
    for mode, policy in combos:
        collect(mode, policy, 5, 0, contexts[mode])
    rows = []
    for trial in range(1, args.trials+1):
        rng.shuffle(combos)
        for mode, policy in combos:
            rows.extend(collect(mode, policy, args.requests, trial, contexts[mode]))
            print(f"Trial {trial}: {mode}/{policy} OK", flush=True)
    summary = []
    for mode in MODES:
        for policy in ("new", "persistent"):
            group = [r for r in rows if r['mode']==mode and r['policy']==policy]
            for metric in ("setup_ms", "request_ms", "total_ms"):
                values = [r[metric] for r in group if r[metric] is not None]
                summary.append(dict(mode=mode, policy=policy, metric=metric, n=len(values), median_ms=round(statistics.median(values),5), p95_ms=round(p95(values),5), mean_ms=round(statistics.mean(values),5)))
            if policy == "persistent":
                values = [r["request_ms"] for r in group if r["request"] > 1]
                summary.append(dict(mode=mode, policy=policy, metric="steady_request_ms", n=len(values), median_ms=round(statistics.median(values),5), p95_ms=round(p95(values),5), mean_ms=round(statistics.mean(values),5)))
    write_csv(args.out/"benchmark_raw.csv", rows)
    write_csv(args.out/"benchmark_summary.csv", summary)
    print("CSV files saved in", args.out)


if __name__ == "__main__":
    main()
