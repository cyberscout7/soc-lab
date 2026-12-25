"""Creates the certificates the SIEM's parts use to recognise each other."""
import os
import subprocess
import tempfile

SUBJECT = "/C=US/L=California/O=Wazuh/OU=Wazuh/CN={}"  # the indexer's configuration expects these names
HOSTS = ["wazuh.indexer", "wazuh.manager", "wazuh.dashboard"]


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def create(out):
    if os.path.exists(f"{out}/root-ca.pem"):
        print("Certificates already exist.")
        return
    with tempfile.TemporaryDirectory() as d:
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", SUBJECT.format("lab-root-ca"),
                "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.pem")
        for name in HOSTS + ["admin"]:
            with open(f"{d}/ext", "w") as f:
                f.write("basicConstraints=CA:FALSE\n" + (f"subjectAltName=DNS:{name}\n" if name in HOSTS else ""))
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", SUBJECT.format(name), "-keyout", f"{out}/{name}-key.pem", "-out", f"{d}/csr")
            openssl("x509", "-req", "-in", f"{d}/csr", "-CA", f"{d}/ca.pem", "-CAkey", f"{d}/ca.key", "-days", "3650",
                    "-extfile", f"{d}/ext", "-out", f"{out}/{name}.pem")
        with open(f"{d}/ca.pem") as f:
            ca = f.read()
    for name in ("root-ca-manager.pem", "root-ca.pem"):  # root-ca.pem last: it marks completion
        with open(f"{out}/{name}", "w") as f:
            f.write(ca)
    for name in os.listdir(out):
        os.chmod(f"{out}/{name}", 0o644)  # each part of the SIEM runs as a different user
    print("Certificates created.")
