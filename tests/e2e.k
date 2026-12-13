import std;
import crypto_tls from "..";

fn main() {
    assert(crypto_tls::extensions_ok("\x08\0\0\x0a\0\x08\0\x0a\0\x04\0\x02\0\x1d", false));
    assert(!crypto_tls::extensions_ok("\x08\0\0\x0a\0\x08\0\x0a\0\x04\0\x04\0\x1d", false));
    let hello:  u8[220] = [1, 0, 0, 126, 3, 3, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0, 0, 2, 19, 3, 1, 0, 0, 83, 0, 43, 0, 3, 2, 3, 4, 0, 10, 0, 4, 0, 2, 0, 29, 0, 13, 0, 4, 0, 2, 8, 7, 0, 51, 0, 38, 0, 36, 0, 29, 0, 32, 143, 64, 197, 173, 182, 143, 37, 98, 74, 229, 178, 20, 234, 118, 122, 110, 201, 77, 130, 157, 61, 123, 94, 26, 209, 186, 111, 62, 33, 56, 40, 95, 0, 0, 0, 14, 0, 12, 0, 0, 9, 108, 111, 99, 97, 108, 104, 111, 115, 116, 2, 0, 0, 86, 3, 3, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 0, 19, 3, 0, 0, 46, 0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32, 53, 128, 114, 214, 54, 88, 128, 209, 174, 234, 50, 154, 223, 145, 33, 56, 56, 81, 237, 33, 162, 142, 59, 117, 233, 101, 208, 210, 205, 22, 98, 84];
    let shared: u8[32]  = [150, 99, 170, 29, 169, 126, 132, 138, 145, 74, 67, 109, 4, 22, 61, 251, 184, 145, 120, 241, 7, 241, 181, 183, 126, 211, 133, 66, 3, 56, 40, 84];
    let root:   u8[32]  = [3, 161, 7, 191, 243, 206, 16, 190, 29, 112, 221, 24, 231, 75, 192, 153, 103, 228, 214, 48, 155, 165, 13, 95, 29, 220, 134, 100, 18, 85, 49, 184];
    let wire:   u8[415] = [23, 3, 3, 1, 127, 17, 130, 109, 98, 103, 249, 143, 145, 240, 63, 159, 201, 185, 135, 231, 223, 131, 18, 158, 58, 26, 77, 6, 23, 233, 195, 239, 76, 176, 2, 215, 46, 115, 198, 33, 7, 255, 172, 138, 220, 94, 50, 238, 152, 87, 180, 63, 25, 226, 2, 43, 102, 11, 208, 138, 149, 227, 216, 173, 94, 180, 99, 10, 182, 59, 43, 238, 85, 130, 80, 206, 27, 208, 146, 67, 88, 182, 85, 80, 90, 138, 160, 183, 210, 138, 182, 171, 1, 236, 58, 221, 217, 248, 82, 154, 14, 173, 128, 54, 216, 209, 209, 211, 184, 114, 172, 252, 92, 29, 3, 5, 68, 195, 43, 122, 174, 147, 153, 155, 34, 28, 144, 22, 115, 99, 194, 68, 55, 242, 71, 222, 108, 43, 154, 105, 19, 185, 247, 144, 154, 168, 45, 83, 99, 81, 81, 141, 203, 224, 245, 45, 117, 233, 74, 254, 163, 130, 118, 47, 5, 95, 208, 232, 97, 102, 123, 222, 127, 50, 183, 90, 214, 59, 8, 38, 136, 94, 153, 124, 56, 104, 246, 147, 70, 185, 235, 15, 94, 129, 252, 102, 10, 200, 221, 102, 178, 127, 162, 213, 13, 140, 245, 105, 147, 184, 188, 33, 28, 196, 251, 176, 204, 45, 86, 220, 178, 198, 35, 41, 154, 169, 155, 73, 119, 21, 247, 21, 107, 128, 237, 68, 210, 200, 2, 150, 87, 250, 187, 80, 51, 146, 3, 158, 184, 106, 103, 171, 53, 10, 31, 98, 158, 101, 169, 59, 239, 96, 252, 199, 32, 8, 237, 51, 174, 90, 239, 50, 179, 32, 23, 21, 26, 202, 238, 92, 197, 198, 73, 240, 227, 133, 159, 207, 48, 0, 151, 41, 69, 47, 253, 202, 204, 192, 114, 161, 123, 124, 218, 27, 78, 78, 97, 184, 115, 136, 11, 238, 205, 159, 188, 4, 115, 156, 226, 14, 16, 250, 224, 68, 123, 219, 206, 113, 3, 245, 84, 206, 215, 89, 90, 240, 193, 1, 70, 195, 75, 118, 79, 157, 67, 246, 49, 21, 46, 77, 113, 6, 9, 51, 168, 25, 235, 59, 12, 201, 140, 201, 121, 222, 47, 202, 231, 231, 63, 244, 171, 165, 136, 102, 118, 55, 28, 58, 182, 67, 7, 236, 237, 51, 149, 60, 10, 136, 23, 3, 3, 0, 22, 57, 75, 24, 137, 247, 238, 162, 226, 131, 18, 0, 112, 34, 89, 75, 188, 202, 141, 114, 211, 73, 131];
    let cut = 388;

    var c = crypto_tls::Session { .. }; var clear: u8[>..] = [];
    assert(!crypto_tls::connect(c, hello, shared, wire[..cut], "example.invalid", root, 20260101000000));
    assert(!crypto_tls::read(c, wire[cut..], clear) && clear.len == 0);
    assert(crypto_tls::connect(c, hello, shared, wire[..cut], "localhost", root, 20260101000000));
    assert(crypto_tls::read(c, wire[cut..], clear) && clear[..] == "hello");
    assert(!crypto_tls::read(c, wire[cut..], clear) && !c.live && clear[..] == "hello");
    crypto_tls::close(c);

    // RFC 7748 section 6.1
    let alice:  u8[32] = [119, 7, 109, 10, 115, 24, 165, 125, 60, 22, 193, 114, 81, 178, 102, 69, 223, 76, 47, 135, 235, 192, 153, 42, 177, 119, 251, 165, 29, 185, 44, 42];
    let apub:   u8[32] = [133, 32, 240, 9, 137, 48, 167, 84, 116, 139, 125, 220, 180, 62, 247, 90, 13, 191, 58, 13, 38, 56, 26, 244, 235, 164, 169, 142, 170, 155, 78, 106];
    let bob:    u8[32] = [93, 171, 8, 126, 98, 74, 138, 75, 121, 225, 127, 139, 131, 128, 14, 230, 111, 59, 177, 41, 38, 24, 182, 253, 28, 47, 139, 39, 255, 136, 224, 235];
    let bpub:   u8[32] = [222, 158, 219, 125, 123, 125, 193, 180, 211, 91, 97, 194, 236, 228, 53, 55, 63, 131, 67, 200, 91, 120, 103, 77, 173, 252, 126, 20, 111, 136, 43, 79];
    let result: u8[32] = [74, 93, 157, 91, 164, 206, 45, 225, 114, 142, 59, 244, 128, 53, 15, 37, 224, 126, 33, 201, 71, 209, 158, 51, 118, 240, 155, 60, 30, 22, 23, 66];
    var base: u8[32] = [0; 32];
    base[0] = 9;
    var key: u8[32] = [0; 32];
    assert(crypto_tls::x25519(alice, base, key) && key[..] == apub[..]);
    assert(crypto_tls::x25519(bob, base, key) && key[..] == bpub[..]);
    assert(crypto_tls::x25519(alice, bpub, key) && key[..] == result[..]);
    assert(crypto_tls::x25519(bob, apub, key) && key[..] == result[..]);
    base[0] = 0;
    assert(!crypto_tls::x25519(bob, base, key) && key[..] == result[..]);
    var tx = crypto_tls::Session { .. };
    crypto_tls::install(tx, result);
    var rx = tx;
    var record = str("");
    var bytes: u8[16385] = [97; 16385];
    assert(!crypto_tls::protect(tx, 23, bytes, record) && record.len == 0 && tx.seq == 0);
    assert(crypto_tls::protect(tx, 23, bytes[..16384], record));
    clear.clear();
    assert(crypto_tls::read(rx, record, clear) && clear[..] == bytes[..16384]);
    tx.seq = 0xffffffffffffffff;
    record.clear();
    assert(!crypto_tls::protect(tx, 23, "x", record) && record.len == 0);
    var peer: u8[32] = [0; 32];
    for j in 90 { assert(!crypto_tls::server_share(hello[130..130 + j], peer)); }
    // RFC 8032 section 7.1, test 1.
    let seed:     u8[32] = [157, 97, 177, 157, 239, 253, 90, 96, 186, 132, 74, 244, 146, 236, 44, 196, 68, 73, 197, 105, 123, 50, 105, 25, 112, 59, 172, 3, 28, 174, 127, 96];
    let pk:       u8[32] = [215, 90, 152, 1, 130, 177, 10, 183, 213, 75, 254, 211, 201, 100, 7, 58, 14, 225, 114, 243, 218, 166, 35, 37, 175, 2, 26, 104, 247, 7, 81, 26];
    let expected: u8[64] = [229, 86, 67, 0, 195, 96, 172, 114, 144, 134, 226, 204, 128, 110, 130, 138, 132, 135, 127, 30, 184, 229, 217, 116, 216, 115, 224, 101, 34, 73, 1, 85, 95, 184, 130, 21, 144, 163, 59, 172, 198, 30, 57, 112, 28, 249, 180, 107, 210, 91, 245, 240, 89, 91, 190, 36, 101, 81, 65, 67, 142, 122, 16, 11];
    var signature: u8[64] = [0; 64];
    assert(crypto_tls::sign_ed25519(seed, pk, "", signature) && signature[..] == expected[..]);
    assert(!crypto_tls::sign_ed25519(seed, apub, "", signature) && signature[..] == expected[..]);
    var dns_hello = str("");
    var ip_hello = str("");
    var offer = str("");
    assert(crypto_tls::client_hello("localhost", seed, pk, dns_hello));
    assert(crypto_tls::client_hello("localhost", seed, pk, offer, true));
    assert(offer.len == dns_hello.len + 9 && offer[offer.len - 9..] == "\0\x10\0\x05\0\x03\x02h2");
    assert(crypto_tls::big(offer, 1, 3) == offer.len - 4 && crypto_tls::big(offer, 45, 2) == offer.len - 47);
    var failed = crypto_tls::Channel { .. }; failed.rx.live = true; failed.tx.live = true;
    assert(!crypto_tls::mutual_h2(0, "localhost", root, 0, "", "", failed) && !failed.rx.live && !failed.tx.live);
    assert(crypto_tls::client_hello("127.0.0.1", seed, pk, ip_hello));
    assert(find(dns_hello, "localhost") > 0 && find(ip_hello, "127.0.0.1") < 0);
    assert(find(ip_hello, "\x00\x0d\x00\x06\x00\x04\x08\x07\x04\x03") > 0);
    // RFC 6979 A.2.5 public example, wrapped in SEC1 for the client proof test.
    let example_key = "\x30\x77\x02\x01\x01\x04\x20\xc9\xaf\xa9\xd8\x45\xba\x75\x16\x6b\x5c\x21\x57\x67\xb1\xd6\x93\x4e\x50\xc3\xdb\x36\xe8\x9b\x12\x7b\x8a\x62\x2b\x12\x0f\x67\x21\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99";
    let example_leaf = "\x30\x82\x01\x91\x30\x82\x01\x38\xa0\x03\x02\x01\x02\x02\x14\x1e\x18\x66\xe0\x21\x92\xad\x47\xdf\xe9\x6b\x18\x27\x18\x3d\x97\x14\x2c\x9b\xf7\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x54\x65\x73\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x32\x30\x33\x33\x5a\x17\x0d\x32\x37\x30\x31\x31\x31\x31\x36\x32\x30\x33\x33\x5a\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0f\x72\x66\x63\x36\x39\x37\x39\x2d\x66\x69\x78\x74\x75\x72\x65\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99\xa3\x67\x30\x65\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x1a\x95\x69\x57\x9b\xce\x32\x9a\x94\x2d\x07\x69\xc9\xc0\xb5\x64\x31\x56\x37\x10\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x4c\xd8\xf1\x5c\x30\x24\xa4\x59\x3c\x15\x8a\xd2\x1c\xbc\x8e\xd6\xc7\xdb\xc7\x3a\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x72\x7c\x16\xc5\x8a\x8b\x74\x99\x86\x39\x6c\x29\x9c\xca\xe3\xbb\x6e\x28\x20\x64\x5f\xe0\x17\x2a\xb7\xdf\x01\xe9\x68\x81\x6c\x9b\x02\x20\x38\x99\x3c\x6a\x20\x04\x3e\xa4\x4d\xce\xea\xb7\x12\xe3\x85\x52\xa6\x5d\x09\x06\xb1\x38\xbd\x0e\x02\xa2\x7b\xf5\x0f\x43\x74\x04";
    var transcript = str("server-flight");
    var proof = str("");
    assert(crypto_tls::client_proof(example_leaf, example_key, transcript, proof));
    assert(transcript[..] == str("server-flight", proof));
    let start = example_leaf.len + 13;
    assert(proof[start] == 15 && proof[start + 4] == 4 && proof[start + 5] == 3);
    assert(proof[start + 7] == proof.len - start - 8 && proof[start + 8] == 48);
    var changed = str(example_key);
    changed[7] ^= 1;
    let saved = str(transcript);
    let emitted = str(proof);
    assert(!crypto_tls::client_proof(example_leaf, changed, transcript, proof));
    assert(transcript[..] == saved[..] && proof[..] == emitted[..]);
    print("E2E OK");
}
