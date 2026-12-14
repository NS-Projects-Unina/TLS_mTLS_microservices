"""Generate a disposable lab PKI. Never use these credentials in production."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def issue(work, name, ca, extensions, expired=False, subject=None):
    key, csr, crt, ext = (work / f"{name}.{suffix}" for suffix in ("key", "csr", "crt", "ext"))
    ext.write_text(extensions, encoding="ascii")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={subject or name}", "-keyout", key, "-out", csr)
    if expired:
        (work / "index.txt").touch()
        (work / "serial").write_text("1000\n")
        config = work / "expired.cnf"
        config.write_text(f"[ca]\ndefault_ca=issuer\n[issuer]\ndatabase={work / 'index.txt'}\nserial={work / 'serial'}\nnew_certs_dir={work}\ncertificate={work / (ca + '.crt')}\nprivate_key={work / (ca + '.key')}\ndefault_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n")
        run("ca", "-batch", "-config", config, "-startdate", "20200101000000Z", "-enddate", "20200102000000Z", "-in", csr, "-out", crt, "-notext", "-extfile", ext)
        return
    run("x509", "-req", "-in", csr, "-CA", work / f"{ca}.crt", "-CAkey", work / f"{ca}.key", "-CAcreateserial", "-days", "30", "-sha256", "-extfile", ext, "-out", crt)


def main(server_dir, client_dir):
    server_dir, client_dir = Path(server_dir), Path(client_dir)
    for dest in (server_dir, client_dir):
        dest.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for ca in ("lab-ca", "foreign-ca"):
            run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-sha256", "-subj", f"/CN={ca}", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", work / f"{ca}.key", "-out", work / f"{ca}.crt")
        issue(work, "server", "lab-ca", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:https-server,DNS:mtls-server,DNS:mtls-crl-server,DNS:localhost\n")
        for name, ca in (("client", "lab-ca"), ("foreign-client", "foreign-ca"), ("guest", "lab-ca")):
            issue(work, name, ca, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        issue(work, "expired-client", "lab-ca", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n", expired=True)
        # Issue a second certificate for the same authorized application identity.
        issue(work, "backup-client", "lab-ca", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n", subject="client")
        # Independent CA database for this disposable revocation experiment.
        (work / "crl-index.txt").touch()
        (work / "crl-serial").write_text("2000\n")
        (work / "crlnumber").write_text("01\n")
        config = work / "crl.cnf"
        config.write_text(f"[ca]\ndefault_ca=issuer\n[issuer]\ndatabase={work / 'crl-index.txt'}\nserial={work / 'crl-serial'}\ncrlnumber={work / 'crlnumber'}\nnew_certs_dir={work}\ncertificate={work / 'lab-ca.crt'}\nprivate_key={work / 'lab-ca.key'}\ndefault_md=sha256\ndefault_crl_days=7\npolicy=policy\n[policy]\ncommonName=supplied\n")
        run("ca", "-batch", "-config", config, "-revoke", work / "client.crt", "-crl_reason", "keyCompromise")
        run("ca", "-batch", "-config", config, "-gencrl", "-out", work / "lab-ca.crl.pem")
        for dest, names in ((server_dir, ("lab-ca.crt", "server.crt", "server.key", "lab-ca.crl.pem")), (client_dir, ("lab-ca.crt", "client.crt", "client.key", "foreign-client.crt", "foreign-client.key", "guest.crt", "guest.key", "expired-client.crt", "expired-client.key", "backup-client.crt", "backup-client.key"))):
            for name in names:
                shutil.copyfile(work / name, dest / name)
                (dest / name).chmod(0o600 if name.endswith(".key") else 0o644)
    print("Lab certificates generated. CA private keys were not distributed.")


if __name__ == "__main__":
    main(*sys.argv[1:])
