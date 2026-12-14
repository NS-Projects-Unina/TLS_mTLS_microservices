"""Compare identical client certificates with and without CRL enforcement."""
import http.client
import ssl
from client import CERTS, HOST


def probe(crl, identity):
    host = HOST or ('mtls-crl-server' if crl else 'mtls-server')
    ctx = ssl.create_default_context(cafile=str(CERTS / 'lab-ca.crt'))
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(CERTS / f'{identity}.crt', CERTS / f'{identity}.key')
    conn = http.client.HTTPSConnection(host, 9444 if crl else 9443, context=ctx, timeout=5)
    try:
        conn.request('GET', '/demo')
        res = conn.getresponse()
        return res.status, res.read().decode()
    except ssl.SSLError as exc:
        return 'REVOKED' if 'certificate revoked' in str(exc).lower() else 'OTHER_TLS_ERROR', str(exc)
    finally:
        conn.close()


def main():
    cases = [
        ('Same revoked certificate, no CRL check', False, 'client', 200),
        ('Same revoked certificate, CRL check', True, 'client', 'REVOKED'),
        ('Unrevoked certificate, same CN', True, 'backup-client', 200),
        ('Unrevoked guest, application authorization', True, 'guest', 403),
    ]
    passed = 0
    for label, crl, identity, expected in cases:
        actual, detail = probe(crl, identity)
        ok = actual == expected
        passed += ok
        print(f'{"PASS" if ok else "FAIL"} | {label} | expected={expected} actual={actual} | {detail}')
    print(f'{passed}/{len(cases)} passed')
    return int(passed != len(cases))

if __name__ == '__main__':
    raise SystemExit(main())
