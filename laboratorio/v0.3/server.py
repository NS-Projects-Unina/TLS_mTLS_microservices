"""Same application over HTTP, TLS and mutual TLS."""
import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MODE = sys.argv[1]
PORT = {"http": 18080, "https": 8443, "mtls": 9443}[MODE]
CRL_ENABLED = MODE == "mtls" and os.environ.get("LAB_CRL") == "1"
if CRL_ENABLED:
    PORT = 9444
CERTS = Path(os.environ.get("CERT_DIR", "/certs"))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_GET(self):
        if self.path not in ("/demo", "/benchmark"):
            self.send_error(404)
            return
        identity = None
        if MODE == "mtls":
            cert = self.connection.getpeercert()
            identity = next((value for rdn in cert["subject"] for key, value in rdn if key == "commonName"), None)
        # Authentication and application authorization are separate decisions.
        allowed = MODE != "mtls" or identity == "client"
        payload = {"scenario": MODE, "client_identity": identity, "message": "LAB_ONLY_DEMO_DATA" if allowed else "forbidden"}
        body = (b"LAB_BENCHMARK_DATA" if allowed else b"forbidden") if self.path == "/benchmark" else json.dumps(payload).encode()
        self.send_response(200 if allowed else 403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
if MODE != "http":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(CERTS / "server.crt", CERTS / "server.key")
    if MODE == "mtls":
        ctx.load_verify_locations(cafile=str(CERTS / "lab-ca.crt"))
        ctx.verify_mode = ssl.CERT_REQUIRED
        if CRL_ENABLED:
            ctx.load_verify_locations(cafile=str(CERTS / "lab-ca.crl.pem"))
            ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
print(f"Listening: {MODE} {PORT}", flush=True)
server.serve_forever()
