"""Verify RFC 8446 mTLS Session Ticket / PSK resumption with real OpenSSL."""
from pathlib import Path
import http.client
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
OPENSSL = os.environ.get("OPENSSL", "openssl")
K = os.environ.get("K", "k")


def issue(d):
    def run(*args):
        subprocess.run([OPENSSL, *args], cwd=d, capture_output=True, check=True, timeout=15)

    run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-x509", "-sha256", "-days", "1", "-subj", "/CN=Kense Resume CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem")
    for name, subj, ext in (
        ("server", "/CN=127.0.0.1", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"),
        ("client", "/O=system:masters/CN=admin", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"),
    ):
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", subj, "-keyout", name + ".key", "-out", name + ".csr")
        (d / "cert.ext").write_text(ext)
        run("x509", "-req", "-in", name + ".csr", "-days", "1", "-sha256", "-CA", "ca.pem",
            "-CAkey", "ca.key", "-CAcreateserial", "-extfile", "cert.ext", "-out", name + ".pem")
    for name in ("ca", "server"):
        run("x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    run("ec", "-in", "server.key", "-outform", "DER", "-out", "server-key.der")


def wait_port(path):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if path.exists() and path.read_text().strip():
            return int(path.read_text().strip())
        time.sleep(0.02)
    raise TimeoutError("server port file not written")


def fetch(port, ctx, session):
    t0 = time.perf_counter()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1", session=session) as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            with http.client.HTTPResponse(tls) as resp:
                resp.begin()
                body = resp.read().decode()
                assert resp.status == 200, resp.status
            return body.strip(), tls.session_reused, tls.session, (time.perf_counter() - t0) * 1000


def main():
    with tempfile.TemporaryDirectory(prefix="k-tls-resume-") as tmp:
        d = Path(tmp)
        issue(d)
        (d / "tkey1.bin").write_bytes(secrets.token_bytes(32))
        (d / "tkey2.bin").write_bytes(secrets.token_bytes(32))
        srv_bin = d / "server"
        subprocess.run([K, "build", "--offline", "--locked", "-O2", "-o", srv_bin,
                        "interop/server_resumption.k"], cwd=ROOT, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=str(d / "ca.pem"))
        ctx.load_cert_chain(certfile=str(d / "client.pem"), keyfile=str(d / "client.key"))

        port_file = d / "port1"
        proc = subprocess.Popen([srv_bin, d / "server.der", d / "server-key.der",
                                 d / "ca.der", d / "tkey1.bin", port_file])
        try:
            port = wait_port(port_file)
            body, reused, session, full_ms = fetch(port, ctx, None)
            assert body == "cn=admin org=system:masters", body
            assert not reused, "first handshake cannot be resumed"
            assert session is not None and session.has_ticket, "server did not issue NewSessionTicket"
            res_ms = []
            for i in range(10):
                body, reused, session, ms = fetch(port, ctx, session)
                assert body == "cn=admin org=system:masters", (i, body)
                assert reused, f"handshake {i+1} was not resumed"
                assert session is not None and session.has_ticket
                res_ms.append(ms)
            saved_session = session
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # Second server with a different ticket key MUST reject old ticket and fall back to full mTLS.
        port_file2 = d / "port2"
        proc2 = subprocess.Popen([srv_bin, d / "server.der", d / "server-key.der",
                                  d / "ca.der", d / "tkey2.bin", port_file2])
        try:
            port2 = wait_port(port_file2)
            body, reused, session2, _ = fetch(port2, ctx, saved_session)
            assert body == "cn=admin org=system:masters", body
            assert not reused, "stale ticket key must not resume"
            assert session2 is not None and session2.has_ticket
            body, reused, _, _ = fetch(port2, ctx, session2)
            assert body == "cn=admin org=system:masters", body
            assert reused, "new ticket from server2 should resume"
        finally:
            proc2.terminate()
            proc2.wait(timeout=5)

        print(f"PASS mTLS TLS 1.3 resumption full={full_ms:.2f}ms resumed_med={sorted(res_ms)[len(res_ms)//2]:.2f}ms (10/10 resumed, wrong-key fallback verified)")


if __name__ == "__main__":
    main()
