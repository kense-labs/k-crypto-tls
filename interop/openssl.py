"""Use OpenSSL's HTTPS server as an independent TLS 1.3 peer."""
from pathlib import Path
import os
import re
import selectors
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OPENSSL = os.environ.get("OPENSSL", "openssl")


def issue(d):
    def run(*args):
        subprocess.run([OPENSSL, *args], cwd=d, capture_output=True, check=True, timeout=15)

    run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-x509", "-sha256", "-days", "1", "-subj", "/CN=Kense Interop CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem")
    for name in ("server", "client"):
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=localhost", "-keyout", name+".key", "-out", name+".csr")
        (d / "cert.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={name}Auth\nsubjectAltName=DNS:localhost\n")
        run("x509", "-req", "-in", name+".csr", "-days", "1", "-sha256", "-CA", "ca.pem",
            "-CAkey", "ca.key", "-CAcreateserial", "-extfile", "cert.ext", "-out", name+".pem")
    for name in ("ca", "client"):
        run("x509", "-in", name+".pem", "-outform", "DER", "-out", name+".der")
    run("ec", "-in", "client.key", "-outform", "DER", "-out", "client-key.der")


def run_case(d, mode):
    options = [OPENSSL, "s_server", "-accept", "127.0.0.1:0", "-naccept", "1", "-tls1_3",
               "-cert", "server.pem", "-key", "server.key", "-CAfile", "ca.pem", "-WWW",
               "-groups", "X25519", "-no_ticket", "-verify_return_error"]
    if mode in ("mtls", "missing_client"):
        options.extend(["-Verify", "1"])
    with subprocess.Popen(options, cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0) as server:
        try:
            banner = b""
            with selectors.DefaultSelector() as sel:
                sel.register(server.stdout, selectors.EVENT_READ)
                while not (match := re.search(rb"ACCEPT 127\.0\.0\.1:([0-9]+)\s", banner)):
                    if not sel.select(10):
                        raise TimeoutError(banner[-250:])
                    block = server.stdout.read(1024)
                    if not block or len(banner) > 4096:
                        raise RuntimeError(banner[-250:])
                    banner += block
            port = int(match[1])
            hostname = "invalid.test" if mode == "wrong_host" else "localhost"
            result = subprocess.run([d / "client", str(port), hostname, mode], cwd=d,
                                    text=True, capture_output=True, timeout=30)
            stream = server.communicate(timeout=12)[0].decode(errors="replace")
            if result.returncode:
                raise RuntimeError((mode, result.stderr[-300:], stream[-700:]))
            if mode in ("tls", "mtls") and (server.returncode or "authenticated HTTP response" not in result.stdout):
                raise RuntimeError((mode, server.returncode, stream[-300:]))
            if mode == "mtls" and "verify return:1" not in stream:
                raise RuntimeError(("client certificate not verified", stream[-400:]))
            if mode == "missing_client" and "peer did not return a certificate" not in stream:
                raise RuntimeError(("wrong rejection reason", stream[-500:]))
            if mode == "wrong_host" and "hostname rejected" not in result.stdout:
                raise RuntimeError("missing hostname rejection")
            with socket.socket() as sock:
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    raise RuntimeError("OpenSSL listener survived")
            print("PASS", mode, result.stdout.strip(), "listener closed", flush=True)
        finally:
            if server.poll() is None:
                server.kill()
                server.wait(timeout=10)


def main():
    with tempfile.TemporaryDirectory(prefix="k-tls-interop-") as tmp:
        d = Path(tmp)
        issue(d)
        (d / "hello.txt").write_text("kense-interop-ok\n")
        subprocess.run(["k", "build", "--offline", "--locked", "--debug", "-o", d / "client",
                        "interop/client.k"], cwd=ROOT, check=True)
        for mode in ("tls", "mtls", "missing_client", "wrong_host"):
            run_case(d, mode)


if __name__ == "__main__":
    main()
