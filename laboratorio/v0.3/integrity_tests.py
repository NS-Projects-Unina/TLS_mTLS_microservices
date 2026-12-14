"""SecureNet Lab v0.3: controlled record-integrity tests on fixed lab services.
No proxy, packet interception, external destination or server changes.
"""
import http.client
import os
import socket
import ssl
from pathlib import Path

CERTS = Path(os.environ.get('CERT_DIR', '/certs'))
# Local-only switch for development outside Docker.
LOCAL = os.environ.get('LAB_TEST_HOST') == 'localhost'
SERVICES = {'http': 18080, 'https': 8443, 'mtls': 9443}


def endpoint(mode):
    return ('localhost' if LOCAL else mode + '-server', SERVICES[mode])


def request_bytes(host):
    return f'GET /demo HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode('ascii')


def http_probe(altered):
    host, port = endpoint('http')
    data = request_bytes(host)
    if altered:
        data = data.replace(b'GET /demo ', b'GET /benchmark ', 1)
    with socket.create_connection((host, port), timeout=5) as raw:
        raw.sendall(data)
        response = http.client.HTTPResponse(raw)
        response.begin()
        body = response.read()
        expected = b'LAB_BENCHMARK_DATA' if altered else b'LAB_ONLY_DEMO_DATA'
        if response.status != 200 or expected not in body:
            raise AssertionError(f'Unexpected HTTP response: {response.status} {body!r}')
        return f'200 OK | path={"/benchmark" if altered else "/demo"} | body={body.decode()}'


def tls_probe(mode, altered):
    host, port = endpoint(mode)
    ctx = ssl.create_default_context(cafile=str(CERTS / 'lab-ca.crt'))
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if mode == 'mtls':
        ctx.load_cert_chain(CERTS / 'client.crt', CERTS / 'client.key')
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=host)
    with socket.create_connection((host, port), timeout=5) as raw:
        def flush():
            while outgoing.pending:
                raw.sendall(outgoing.read())

        def drive(operation):
            while True:
                try:
                    result = operation()
                    flush()
                    return result
                except ssl.SSLWantReadError:
                    flush()
                    data = raw.recv(65536)
                    if not data:
                        raise EOFError('TCP closed without explicit TLS alert')
                    incoming.write(data)
                except ssl.SSLWantWriteError:
                    flush()

        drive(tls.do_handshake)
        negotiated = f'{tls.version()} {tls.cipher()[0]}'
        if outgoing.pending:
            raise AssertionError('Unexpected pending handshake data')
        # Short application request: verify exactly one complete TLS record.
        request = request_bytes(host)
        if tls.write(request) != len(request):
            raise AssertionError('Incomplete application write')
        record = bytearray(outgoing.read())
        if len(record) < 22 or record[0] != 23 or int.from_bytes(record[3:5], 'big') != len(record) - 5:
            raise AssertionError('Expected exactly one complete protected record')
        evidence = ''
        if altered:
            # Fault injection at the lab client's own transport boundary.
            # First encrypted payload octet, not the header or tag.
            before = record[5]
            record[5] ^= 1
            evidence = f'ciphertext byte {before:02x}->{record[5]:02x}; '
        raw.sendall(record)
        response = bytearray()
        try:
            while True:
                data = drive(lambda: tls.read(65536))
                if not data:
                    raise EOFError('No complete HTTP response or explicit TLS alert')
                response.extend(data)
                head, sep, body = response.partition(b'\r\n\r\n')
                if sep:
                    lengths = [int(x.split(b':', 1)[1]) for x in head.split(b'\r\n') if x.lower().startswith(b'content-length:')]
                    if lengths and len(body) >= lengths[0]:
                        break
        except ssl.SSLError as exc:
            if altered and 'ALERT_BAD_RECORD_MAC' in str(exc) and not response:
                return f'{negotiated} | {evidence}{exc}'
            raise
        if altered:
            raise AssertionError('Altered record produced an application response')
        if not head.startswith(b'HTTP/1.1 200 ') or b'LAB_ONLY_DEMO_DATA' not in body:
            raise AssertionError('Control did not return expected application response')
        return f'{negotiated} | 200 OK | {body.decode()}'


def main():
    tests = [
        ('T16 HTTP control', lambda: http_probe(False)),
        ('T17 HTTP altered request', lambda: http_probe(True)),
        ('T18 HTTPS control', lambda: tls_probe('https', False)),
        ('T19 HTTPS altered record', lambda: tls_probe('https', True)),
        ('T20 mTLS control', lambda: tls_probe('mtls', False)),
        ('T21 mTLS altered record', lambda: tls_probe('mtls', True)),
    ]
    passed = 0
    for label, fn in tests:
        try:
            detail = fn()
            passed += 1
            print(f'PASS | {label} | {detail}', flush=True)
        except Exception as exc:
            print(f'FAIL | {label} | {type(exc).__name__}: {exc}', flush=True)
    print(f'{passed}/{len(tests)} passed')
    return int(passed != len(tests))


if __name__ == '__main__':
    raise SystemExit(main())
