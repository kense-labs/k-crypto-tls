import std;
import os;
import crypto_tls from "..";
import crypto_tls.internal.crypto_ecdsa;

fn main() {
    let SRV_SEC1 = "\x30\x77\x02\x01\x01\x04\x20\xb8\x94\xdf\x3e\x60\x46\x0f\x7c\x8f\x0b\xe3\x45\x49\x97\xac\xf9\x21\x7d\xd0\x1d\xdb\xad\xc9\xfb\xe9\x06\xb9\x62\x72\xf7\x09\x6a\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x50\xf3\xae\x49\xe8\x5f\xe4\x71\x52\x76\xa1\x71\xe8\xda\x62\x72\xe9\xb0\xd2\x27\xe3\x7d\x92\x45\x43\x19\x30\xfd\x74\x2b\xbf\x8e\x5a\x51\x07\x61\xaf\x0b\xc8\x8f\x01\x65\xe7\xb3\x01\x2a\xc6\xa4\x1c\xf2\x98\x7f\xf4\x49\x2b\xb7\x2e\xd1\x9d\x16\x7c\x26\x78\x55";
    var signatures: u8[>..] = [];
    let start = clock_ns();
    for i in 256 {
        let message = str("K TLS CertificateVerify ",i);
        var sig: u8[>..] = [];
        assert(crypto_ecdsa::sign_p256(SRV_SEC1[7..39],SRV_SEC1[56..],message[..],sig));
        signatures.append(sig[..]);
    }
    print("signatures=256 bytes=",signatures.len," ns/signature=",(clock_ns()-start)/256,"\n");
    var key = crypto_ecdsa::PublicKey { .. };
    assert(crypto_ecdsa::init(key,SRV_SEC1[56..]) == 0);
    let check_start = clock_ns();
    var pos: i64 = 0;
    for i in 256 {
        let end = pos + 2 + (signatures[pos+1] as i64);
        let msg = str("K TLS CertificateVerify ",i);
        let other = str("K TLS CertificateVerify ",i+1);
        assert(crypto_ecdsa::verify_ecdsa(key,"ECDSA-P256-SHA256-DER",msg[..],signatures[pos..end]) == 0);
        assert(crypto_ecdsa::verify_ecdsa(key,"ECDSA-P256-SHA256-DER",other[..],signatures[pos..end]) == 4);
        pos = end;
    }
    assert(pos == signatures.len);
    print("verified=256 rejected=256 ns/verification=",(clock_ns()-check_start)/512,"\n");
    let av = args();
    if av.len == 2 { assert(write_file(av[1],signatures[..])); }
}
