import std;
import net;
import os;
import crypto_tls from "..";

fn load(path: const u8[:], out: u8[>..]&) -> bool {
    return read_file(path, out) && out.len > 0;
}

async fn handle(fd: i64, id: crypto_tls::TlsServerIdentity, srv_der: const u8[:], srv_key: const u8[:], ca_der: const u8[:], tkey: const u8[:]) {
    defer net::close(fd);
    var ch = crypto_tls::Channel { .. };
    var cn: u8[>..] = [];
    var org: u8[>..] = [];
    if !(await crypto_tls::tls13_server_handshake_async(fd, srv_der, srv_key, ca_der, ch, cn, org, 5000, "", "", tkey, id)) {
        return;
    }
    var req: u8[>..] = [];
    if !(await crypto_tls::receive_app_async(fd, ch, req, 5000)) { return; }
    var body: u8[>..] = [];
    body.append("cn="); body.append(cn[..]); body.append(" org="); body.append(org[..]); body.append("\n");
    var resp: u8[>..] = [];
    format(resp, "HTTP/1.1 200 OK\r\nContent-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
    resp.append(body[..]);
    let _ = await crypto_tls::send_async(fd, ch, resp[..], 5000);
    await crypto_tls::shutdown_async(fd, ch, 1000);
}

async fn main() {
    let av = args();
    assert(av.len == 6);
    var srv_der: u8[>..] = []; assert(load(av[1], srv_der));
    var srv_key: u8[>..] = []; assert(load(av[2], srv_key));
    var ca_der: u8[>..] = []; assert(load(av[3], ca_der));
    var tkey: u8[>..] = []; assert(load(av[4], tkey));
    var id = crypto_tls::TlsServerIdentity { .. };
    assert(crypto_tls::tls_server_identity_init(srv_der[..], srv_key[..], ca_der[..], id));
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    assert(write_file(av[5], str(port, "\n")[..]));
    for _ in 32 {
        let fd = await net::accept_async(lfd, 5000);
        if fd < 0 { break; }
        await handle(fd, id, srv_der[..], srv_key[..], ca_der[..], tkey[..]);
    }
    net::close(lfd);
}
