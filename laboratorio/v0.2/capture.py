"""Capture only the client's own lab traffic (no TLS secrets exported)."""
import argparse
import signal
import subprocess
import time
from pathlib import Path
from client import request


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=("http", "https", "mtls"))
    p.add_argument("--out", type=Path, default=Path("/results"))
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"{args.mode}.pcap"
    port = {"http": 18080, "https": 8443, "mtls": 9443}[args.mode]
    proc = subprocess.Popen(["tcpdump", "-i", "eth0", "-p", "-n", "-s", "0", "-U", "-w", str(path), "tcp", "port", str(port)])
    try:
        time.sleep(1)
        if proc.poll() is not None:
            raise RuntimeError("tcpdump failed to start")
        status, body = request(args.mode, "client" if args.mode == "mtls" else None)
        if status != 200:
            raise RuntimeError(f"Unexpected HTTP status: {status}")
        print(status, body, flush=True)
        time.sleep(1)
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=10)
    if proc.returncode != 0 or not path.exists() or path.stat().st_size <= 24:
        raise RuntimeError("Empty or unsuccessful capture")
    print("Saved", path)


if __name__ == "__main__":
    main()
