"""Functional security tests; only fixed local lab endpoints by default."""
import http.client
import os
import ssl
from pathlib import Path

CERTS = Path(os.environ.get("CERT_DIR", "/certs"))
HOST = os.environ.get("LAB_TEST_HOST")  # localhost override for local development


def request(mode, identity=None, trust=True):
    host = HOST or f"{mode}-server"
    port = {"http": 18080, "https": 8443, "mtls": 9443}[mode]
    if mode == "http":
        conn = http.client.HTTPConnection(host, port, timeout=5)
    else:
        ctx = ssl.create_default_context(cafile=str(CERTS / "lab-ca.crt") if trust else None)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        if identity:
            ctx.load_cert_chain(CERTS / f"{identity}.crt", CERTS / f"{identity}.key")
        conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=5)
    try:
        conn.request("GET", "/demo")
        response = conn.getresponse()
        return response.status, response.read().decode()
    finally:
        conn.close()


def main():
    cases = [
        ("HTTP", "http", None, True, 200),
        ("HTTPS trusted CA", "https", None, True, 200),
        ("HTTPS unknown CA", "https", None, False, "TLS_ERROR"),
        ("mTLS without client certificate", "mtls", None, True, "TLS_ERROR"),
        ("mTLS foreign certificate", "mtls", "foreign-client", True, "TLS_ERROR"),
        ("mTLS trusted client", "mtls", "client", True, 200),
        ("mTLS trusted but unauthorized guest", "mtls", "guest", True, 403),
    ]
    failures = 0
    for label, mode, identity, trust, expected in cases:
        try:
            actual, detail = request(mode, identity, trust)
        except ssl.SSLError as exc:
            actual, detail = "TLS_ERROR", str(exc)
        except OSError as exc:
            actual, detail = "CONNECTION_ERROR", str(exc)
        ok = actual == expected
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'} | {label} | expected={expected} actual={actual} | {detail}")
    print(f"{len(cases)-failures}/{len(cases)} passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
