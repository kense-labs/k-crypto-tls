import std;
import os;
import net;
import crypto_tls from "..";

fn main() {
    let argv = args();
    assert(argv.len == 4);
    let port, parsed = parse_int(argv[1]);
    assert(parsed && port > 0 && port <= 65535);
    let host = argv[2];
    let mode = argv[3];
    var ca: u8[>..] = [];
    assert(read_file("ca.der", ca));
    let fd = net::connect_tcp("127.0.0.1", port as! i32, 2000);
    assert(fd > 0);
    defer net::close(fd);
    assert(net::set_timeout(fd, 5000, 5000));
    var channel = crypto_tls::Channel { .. };
    var ok = false;
    if mode == "mtls" {
        var cert: u8[>..] = [];
        var key: u8[>..] = [];
        assert(read_file("client.der", cert) && read_file("client-key.der", key));
        ok = crypto_tls::tls13_client_handshake_mtls(fd, host, ca[..], cert[..], key[..], channel);
    } else {
        ok = crypto_tls::tls13_client_handshake(fd, host, ca[..], channel);
    }
    if mode == "wrong_host" {
        assert(!ok);
        print("hostname rejected");
        return;
    }
    var data: u8[>..] = [];
    if ok {
        ok = crypto_tls::send(fd, channel, "GET /hello.txt HTTP/1.0\r\nHost: localhost\r\n\r\n");
    }
    if ok {
        for _ in 4 {
            var part: u8[>..] = [];
            if !crypto_tls::receive(fd, channel, part) { break; }
            data.append(part[..]);
            if find(data[..], "kense-interop-ok") >= 0 { break; }
        }
    }
    if mode == "missing_client" {
        assert(data.len == 0);
        print("no application data");
        return;
    }
    assert(ok && starts_with(data[..], "HTTP/1.0 200") && find(data[..], "kense-interop-ok") >= 0);
    let _ = crypto_tls::shutdown(fd, channel);
    print("authenticated HTTP response");
}
