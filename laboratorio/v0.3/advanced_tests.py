"""Additional negative tests on the isolated SecureNet lab only."""
import http.client
import socket
import ssl
from client import CERTS, HOST, request


def probe(mode, *, wrong_name=False, version=ssl.TLSVersion.TLSv1_3):
    host = HOST or f"{mode}-server"
    port = {"https": 8443, "mtls": 9443}[mode]
    ctx = ssl.create_default_context(cafile=str(CERTS / "lab-ca.crt"))
    ctx.minimum_version = ctx.maximum_version = version
    if mode == "mtls":
        ctx.load_cert_chain(CERTS / "client.crt", CERTS / "client.key")
    with socket.create_connection((host, port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="wrong.lab.invalid" if wrong_name else host) as tls:
            tls.sendall(f"GET /demo HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            response = http.client.HTTPResponse(tls)
            response.begin()
            response.read()
            return response.status


def main():
    cases = [
        ("HTTPS wrong hostname", lambda: probe("https", wrong_name=True), lambda e: isinstance(e, ssl.SSLCertVerificationError) and e.verify_code == 62),
        ("HTTPS TLS 1.2 only", lambda: probe("https", version=ssl.TLSVersion.TLSv1_2), lambda e: "PROTOCOL_VERSION" in str(e)),
        ("mTLS TLS 1.2 only", lambda: probe("mtls", version=ssl.TLSVersion.TLSv1_2), lambda e: "PROTOCOL_VERSION" in str(e)),
        ("mTLS expired certificate", lambda: request("mtls", "expired-client"), lambda e: "CERTIFICATE_EXPIRED" in str(e)),
    ]
    passed = 0
    for label, fn, check in cases:
        try:
            actual = fn()
            ok, detail = False, repr(actual)
        except ssl.SSLError as exc:
            ok, detail = check(exc), str(exc)
        except OSError as exc:
            ok, detail = False, str(exc)
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'} | {label} | {detail}")
    print(f"{passed}/{len(cases)} passed")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
