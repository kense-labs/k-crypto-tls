import std;
import crypto_tls from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    let hello:  u8[220] = [1, 0, 0, 126, 3, 3, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0, 0, 2, 19, 3, 1, 0, 0, 83, 0, 43, 0, 3, 2, 3, 4, 0, 10, 0, 4, 0, 2, 0, 29, 0, 13, 0, 4, 0, 2, 8, 7, 0, 51, 0, 38, 0, 36, 0, 29, 0, 32, 143, 64, 197, 173, 182, 143, 37, 98, 74, 229, 178, 20, 234, 118, 122, 110, 201, 77, 130, 157, 61, 123, 94, 26, 209, 186, 111, 62, 33, 56, 40, 95, 0, 0, 0, 14, 0, 12, 0, 0, 9, 108, 111, 99, 97, 108, 104, 111, 115, 116, 2, 0, 0, 86, 3, 3, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 0, 19, 3, 0, 0, 46, 0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32, 53, 128, 114, 214, 54, 88, 128, 209, 174, 234, 50, 154, 223, 145, 33, 56, 56, 81, 237, 33, 162, 142, 59, 117, 233, 101, 208, 210, 205, 22, 98, 84];
    let shared: u8[32]  = [150, 99, 170, 29, 169, 126, 132, 138, 145, 74, 67, 109, 4, 22, 61, 251, 184, 145, 120, 241, 7, 241, 181, 183, 126, 211, 133, 66, 3, 56, 40, 84];
    let root:   u8[32]  = [3, 161, 7, 191, 243, 206, 16, 190, 29, 112, 221, 24, 231, 75, 192, 153, 103, 228, 214, 48, 155, 165, 13, 95, 29, 220, 134, 100, 18, 85, 49, 184];
    let wire:   u8[415] = [23, 3, 3, 1, 127, 17, 130, 109, 98, 103, 249, 143, 145, 240, 63, 159, 201, 185, 135, 231, 223, 131, 18, 158, 58, 26, 77, 6, 23, 233, 195, 239, 76, 176, 2, 215, 46, 115, 198, 33, 7, 255, 172, 138, 220, 94, 50, 238, 152, 87, 180, 63, 25, 226, 2, 43, 102, 11, 208, 138, 149, 227, 216, 173, 94, 180, 99, 10, 182, 59, 43, 238, 85, 130, 80, 206, 27, 208, 146, 67, 88, 182, 85, 80, 90, 138, 160, 183, 210, 138, 182, 171, 1, 236, 58, 221, 217, 248, 82, 154, 14, 173, 128, 54, 216, 209, 209, 211, 184, 114, 172, 252, 92, 29, 3, 5, 68, 195, 43, 122, 174, 147, 153, 155, 34, 28, 144, 22, 115, 99, 194, 68, 55, 242, 71, 222, 108, 43, 154, 105, 19, 185, 247, 144, 154, 168, 45, 83, 99, 81, 81, 141, 203, 224, 245, 45, 117, 233, 74, 254, 163, 130, 118, 47, 5, 95, 208, 232, 97, 102, 123, 222, 127, 50, 183, 90, 214, 59, 8, 38, 136, 94, 153, 124, 56, 104, 246, 147, 70, 185, 235, 15, 94, 129, 252, 102, 10, 200, 221, 102, 178, 127, 162, 213, 13, 140, 245, 105, 147, 184, 188, 33, 28, 196, 251, 176, 204, 45, 86, 220, 178, 198, 35, 41, 154, 169, 155, 73, 119, 21, 247, 21, 107, 128, 237, 68, 210, 200, 2, 150, 87, 250, 187, 80, 51, 146, 3, 158, 184, 106, 103, 171, 53, 10, 31, 98, 158, 101, 169, 59, 239, 96, 252, 199, 32, 8, 237, 51, 174, 90, 239, 50, 179, 32, 23, 21, 26, 202, 238, 92, 197, 198, 73, 240, 227, 133, 159, 207, 48, 0, 151, 41, 69, 47, 253, 202, 204, 192, 114, 161, 123, 124, 218, 27, 78, 78, 97, 184, 115, 136, 11, 238, 205, 159, 188, 4, 115, 156, 226, 14, 16, 250, 224, 68, 123, 219, 206, 113, 3, 245, 84, 206, 215, 89, 90, 240, 193, 1, 70, 195, 75, 118, 79, 157, 67, 246, 49, 21, 46, 77, 113, 6, 9, 51, 168, 25, 235, 59, 12, 201, 140, 201, 121, 222, 47, 202, 231, 231, 63, 244, 171, 165, 136, 102, 118, 55, 28, 58, 182, 67, 7, 236, 237, 51, 149, 60, 10, 136, 23, 3, 3, 0, 22, 57, 75, 24, 137, 247, 238, 162, 226, 131, 18, 0, 112, 34, 89, 75, 188, 202, 141, 114, 211, 73, 131];
    let cut = 388;

    for i in 16 { var c = crypto_tls::Session { .. }; var data = wire; var secret = shared; var trust = root;
        if (i & 2) != 0 { trust[0] ^= 1; } if (i & 4) != 0 { data[7] ^= 1; } if (i & 8) != 0 { secret[1] ^= 1; }
        let ok = crypto_tls::connect(c, hello, secret, data[..cut], if (i & 1) == 0 { "localhost" } else { "example.invalid" }, trust, 20260101000000);
        var out: u8[>..] = []; let open = crypto_tls::read(c, data[cut..], out);
        law(i, i == 0, ok, if ok { open && out[..] == "hello" } else { !open && out.len == 0 && !c.live }); }
    // RFC 7748 section 6.1
    let alice:  u8[32] = [119, 7, 109, 10, 115, 24, 165, 125, 60, 22, 193, 114, 81, 178, 102, 69, 223, 76, 47, 135, 235, 192, 153, 42, 177, 119, 251, 165, 29, 185, 44, 42];
    let bpub:   u8[32] = [222, 158, 219, 125, 123, 125, 193, 180, 211, 91, 97, 194, 236, 228, 53, 55, 63, 131, 67, 200, 91, 120, 103, 77, 173, 252, 126, 20, 111, 136, 43, 79];
    let result: u8[32] = [74, 93, 157, 91, 164, 206, 45, 225, 114, 142, 59, 244, 128, 53, 15, 37, 224, 126, 33, 201, 71, 209, 158, 51, 118, 240, 155, 60, 30, 22, 23, 66];
    for i in 64 {
        var scalar = alice;
        scalar[0] ^= (i & 7) as! u8;
        scalar[31] ^= ((i & 24) << 3) as! u8;
        var peer = bpub;
        peer[31] ^= ((i & 32) << 2) as! u8;
        var key: u8[32] = [0; 32];
        let success = crypto_tls::x25519(scalar, peer, key);
        law(16 + i, true, success, key[..] == result[..]);
    }
    let sentinel: u8[33] = [42; 33];
    for i in 8 {
        var key = sentinel;
        var peer:   u8[33] = [0; 33];
        var scalar: u8[33] = [0; 33];
        for j in 32 { peer[j] = bpub[j]; scalar[j] = alice[j]; }
        if i < 2 { for j in 32 { peer[j] = 0; } peer[0] = i as! u8; }
        let n = if i % 2 == 0 { 31 } else { 33 };
        let a = if i / 2 == 1 { n } else { 32 };
        let b = if i / 2 == 2 { n } else { 32 };
        let c = if i / 2 == 3 { n } else { 32 };
        let success = crypto_tls::x25519(scalar[..a], peer[..b], key[..c]);
        law(80 + i, false, success, key[..] == sentinel[..]);
    }
    // Both legal extension orders. Flip one low bit at each byte or keep intact.
    for order in 2 {
        for pos in 91 {
            var msg: u8[90] = [0; 90];
            for j in 44 { msg[j] = hello[130 + j]; }
            let version = if order == 0 { 44 } else { 84 };
            let share = if order == 0 { 50 } else { 44 };
            for j in 6 { msg[version + j] = hello[174 + j]; }
            for j in 40 { msg[share + j] = hello[180 + j]; }
            if pos < 90 { msg[pos] ^= 1; }
            let valid = pos == 90 || (pos >= 6 && pos < 38) || (pos >= share + 8 && pos < share + 40);
            var output: u8[32] = [42; 32];
            let ok = crypto_tls::server_share(msg, output);
            let post = if valid { output[..] == msg[share + 8..share + 40] } else { output[..] == sentinel[..32] };
            law(88 + 91 * order + pos, valid, ok, post);
        }
    }
    for i in 16 {
        var tx = crypto_tls::Session { .. };
        crypto_tls::install(tx, result);
        var rx = tx;
        if (i & 1) != 0 { rx.seq = 1; }
        if (i & 2) != 0 { rx.key[0] ^= 1; }
        var record = str("");
        assert(crypto_tls::protect(tx, 23, "request", record));
        if (i & 4) != 0 { record[5] ^= 1; }
        if (i & 8) != 0 { record[record.len - 1] ^= 1; }
        var dest = str("prefix");
        let ok = crypto_tls::read(rx, record, dest);
        let post = if i == 0 { rx.live && rx.seq == 1 && dest[..] == "prefixrequest" } else { !rx.live && rx.seq == 0 && dest[..] == "prefix" };
        law(270 + i, i == 0, ok, post && tx.seq == 1);
    }
    // Vary request context, signature scheme, extension framing, inner length and message type.
    for i in 64 {
        var request: u8[15] = [13, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 8, 7];
        if (i & 1) != 0 { request[14] = 4; }
        if (i & 2) != 0 { request[4] = 1; }
        if (i & 4) != 0 { request[10] = 5; }
        if (i & 8) != 0 { request[12] = 0; }
        if (i & 16) != 0 { request[0] = 11; }
        if (i & 32) != 0 { request[8] = 50; }
        let original = request;
        let accepted = crypto_tls::requests_ed25519(request);
        law(286 + i, i == 0, accepted, request[..] == original[..]);
    }
    let seed:     u8[32] = [157, 97, 177, 157, 239, 253, 90, 96, 186, 132, 74, 244, 146, 236, 44, 196, 68, 73, 197, 105, 123, 50, 105, 25, 112, 59, 172, 3, 28, 174, 127, 96];
    let pk:       u8[32] = [215, 90, 152, 1, 130, 177, 10, 183, 213, 75, 254, 211, 201, 100, 7, 58, 14, 225, 114, 243, 218, 166, 35, 37, 175, 2, 26, 104, 247, 7, 81, 26];
    let expected: u8[64] = [229, 86, 67, 0, 195, 96, 172, 114, 144, 134, 226, 204, 128, 110, 130, 138, 132, 135, 127, 30, 184, 229, 217, 116, 216, 115, 224, 101, 34, 73, 1, 85, 95, 184, 130, 21, 144, 163, 59, 172, 198, 30, 57, 112, 28, 249, 180, 107, 210, 91, 245, 240, 89, 91, 190, 36, 101, 81, 65, 67, 142, 122, 16, 11];
    for i in 8 {
        var secret_key = seed;
        var public_key = pk;
        if (i & 1) != 0 { secret_key[0] ^= 1; }
        if (i & 2) != 0 { public_key[31] ^= 1; }
        let blank: u8[64] = [42; 64];
        var signature = blank;
        let size = if i < 4 { 64 } else { 63 };
        let signed = crypto_tls::sign_ed25519(secret_key, public_key, "", signature[..size]);
        law(350 + i, i == 0, signed, if i == 0 { signature[..] == expected[..] } else { signature[..] == blank[..] });
    }
    let leaf = "\x30\x82\x01\xe2\x30\x82\x01\x88\xa0\x03\x02\x01\x02\x02\x14\x18\xd8\x81\x1d\x64\xaa\xce\x76\xb0\x66\x8d\x30\x2e\x88\x7a\x80\x0d\x66\x28\xe9\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x37\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x6c\x65\x61\x66\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82\xa3\x81\xc2\x30\x81\xbf\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa0\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x30\x4a\x06\x03\x55\x1d\x11\x04\x43\x30\x41\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x82\x16\x6b\x75\x62\x65\x72\x6e\x65\x74\x65\x73\x2e\x64\x65\x66\x61\x75\x6c\x74\x2e\x73\x76\x63\x87\x04\x7f\x00\x00\x01\x87\x04\x0a\x2b\x00\x01\x87\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x62\x60\x29\xfa\x14\xd8\xf5\x10\x89\x29\xbe\xed\xd0\xe0\xbb\xef\x73\x33\x2b\x9c\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\x9a\x00\x34\x62\xeb\x2e\xdf\x4c\xc7\x0b\x52\x70\xdb\xab\xb2\xf9\x79\xea\x4d\x39\x92\xae\x85\x0d\xa3\xac\xb8\xcb\x79\xa7\x59\xbc\x02\x20\x25\xea\x41\xf0\xf6\x7c\xad\x6e\x8f\x36\x4f\x71\x28\x52\x7b\x1c\x86\x0f\x35\x0f\x00\x1f\xb9\x82\x51\xd9\xf8\x9c\xe7\x0f\xab\x52";
    let mid = "\x30\x82\x01\x85\x30\x82\x01\x2b\xa0\x03\x02\x01\x02\x02\x14\x4e\x07\x61\x83\x6f\xfe\x4b\x4a\xf8\xbd\xce\x62\x51\x83\xe3\x7c\xea\xc0\x0d\x1e\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x39\x30\x39\x30\x37\x31\x36\x31\x30\x31\x32\x5a\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x55\xd0\x11\xf4\x93\xa2\x00\xd4\x58\x07\x7e\xcf\x01\x54\x81\xde\x1c\x7c\x4b\x0a\x31\xed\xdf\x44\x81\xc7\x3a\x3d\x76\x6e\x34\x0b\x28\x8d\x1c\xe0\xff\x2c\xf4\x8f\x63\xf5\xe5\xc5\xc4\xc9\x26\xcb\xbd\x46\x4e\xbd\xf8\xcd\x45\x56\xa0\xca\x7f\x7f\xb4\xd0\x10\xcd\xa3\x66\x30\x64\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\xc8\x23\x6a\x85\x3e\xb8\xea\x06\x66\x9b\xf7\x2e\xfd\x5a\x4f\xa3\x6d\xe7\x61\x29\x17\xdd\x04\x72\xe3\x1e\x37\x40\xa9\x07\xe3\x1f\x02\x20\x5f\x29\xd8\x5d\x3c\x7f\xc4\xf4\x40\x86\x60\xce\x51\xdb\x50\x40\x82\x68\xfa\xa0\xaa\xb4\xa0\x62\x2b\x2f\xbb\x37\xd4\x4b\x15\x75";
    let root1 = "\x30\x82\x01\x66\x30\x82\x01\x0b\xa0\x03\x02\x01\x02\x02\x14\x5b\xdb\x6d\x36\xa5\x91\x3b\x54\x14\xa8\x69\xf1\xb1\xe9\x0b\x60\x9d\xef\x03\xaa\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x33\x36\x31\x32\x30\x39\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xdf\x25\xae\x2b\xcd\x77\x09\x08\x2d\x39\xb4\x4a\xcb\x2e\x6d\x97\x66\x7b\x33\x35\xd4\x7e\xfd\x50\xbe\x06\x7a\x51\x67\xfd\x63\xbc\xb5\xab\xe4\xbe\x20\xc0\x21\x2a\x6e\xb6\x4f\x3a\xe2\xbe\x69\x2f\x5a\x9d\x0d\x17\x83\x8e\x27\x71\x42\xfc\x0f\xa1\x85\x5c\xf3\xec\xa3\x45\x30\x43\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x49\x00\x30\x46\x02\x21\x00\xd9\xe2\x4c\xca\xdb\xf7\x7f\xca\xa6\xf8\x3b\xdb\xdf\xbd\xc6\x5d\xd2\x47\x6c\xa8\x73\x2c\x6c\xe8\x55\x48\x1d\x3a\xc0\x93\x9c\x35\x02\x21\x00\xb2\xea\x37\xc5\x86\x47\xaf\xed\x01\x0c\x74\x1d\x2d\xb7\x2e\x52\x25\x57\x6a\xf2\x26\x4a\x6b\xcc\xdc\xcb\xaf\x45\x61\x99\xd6\xae";
    let point = "\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82";
    for i in 64 {
        var entries = str("");
        add_certificate(entries, leaf);
        if (i & 1) == 0 { add_certificate(entries, mid); }
        if (i & 2) != 0 { add_certificate(entries, root1); }
        if (i & 4) != 0 { entries[entries.len - 1] = 1; }
        if (i & 8) != 0 { entries.push(0); }
        let scheme = if (i & 16) == 0 { 0x0403 } else { 0x0503 };
        let host = if (i & 32) == 0 { "localhost" } else { "other" };
        let pristine: u8[65] = [42; 65];
        var public = pristine;
        let accepted = crypto_tls::server_path(entries, root1, host, 20270101000000, scheme, public);
        let valid = i == 0 || i == 2;
        law(358 + i, valid, accepted, if valid { public[..] == point } else { public[..] == pristine[..] });
    }
    client_cases();
    alpn_cases();
}
fn add_certificate(entries: u8[>..]&, cert: const u8[:]) {
    entries.push(0);
    entries.push((cert.len >> 8) as! u8);
    entries.push(cert.len as! u8);
    entries.append(cert);
    entries.push(0);
    entries.push(0);
}
fn client_cases() {
    // RFC 6979 A.2.5 public example, wrapped in SEC1 for the client proof test.
    let example_key = "\x30\x77\x02\x01\x01\x04\x20\xc9\xaf\xa9\xd8\x45\xba\x75\x16\x6b\x5c\x21\x57\x67\xb1\xd6\x93\x4e\x50\xc3\xdb\x36\xe8\x9b\x12\x7b\x8a\x62\x2b\x12\x0f\x67\x21\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99";
    let example_leaf = "\x30\x82\x01\x91\x30\x82\x01\x38\xa0\x03\x02\x01\x02\x02\x14\x1e\x18\x66\xe0\x21\x92\xad\x47\xdf\xe9\x6b\x18\x27\x18\x3d\x97\x14\x2c\x9b\xf7\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x54\x65\x73\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x32\x30\x33\x33\x5a\x17\x0d\x32\x37\x30\x31\x31\x31\x31\x36\x32\x30\x33\x33\x5a\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0f\x72\x66\x63\x36\x39\x37\x39\x2d\x66\x69\x78\x74\x75\x72\x65\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99\xa3\x67\x30\x65\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x1a\x95\x69\x57\x9b\xce\x32\x9a\x94\x2d\x07\x69\xc9\xc0\xb5\x64\x31\x56\x37\x10\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x4c\xd8\xf1\x5c\x30\x24\xa4\x59\x3c\x15\x8a\xd2\x1c\xbc\x8e\xd6\xc7\xdb\xc7\x3a\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x72\x7c\x16\xc5\x8a\x8b\x74\x99\x86\x39\x6c\x29\x9c\xca\xe3\xbb\x6e\x28\x20\x64\x5f\xe0\x17\x2a\xb7\xdf\x01\xe9\x68\x81\x6c\x9b\x02\x20\x38\x99\x3c\x6a\x20\x04\x3e\xa4\x4d\xce\xea\xb7\x12\xe3\x85\x52\xa6\x5d\x09\x06\xb1\x38\xbd\x0e\x02\xa2\x7b\xf5\x0f\x43\x74\x04";
    for i in 32 {
        var request: u8[15] = [13, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3];
        if (i & 1) != 0 { request[13] = 8; request[14] = 7; }
        if (i & 2) != 0 { request[8] = 50; }
        if (i & 4) != 0 { request[4] = 1; }
        if (i & 8) != 0 { request[12] = 1; }
        let scheme = if i < 16 { 0x0403 } else { 0x0807 };
        let original = request;
        law(422 + i, i == 0 || i == 17, crypto_tls::requests_scheme(request, scheme), request[..] == original[..]);
    }
    for i in 32 {
        var material = str(example_key);
        if (i & 1) != 0 { material[7] ^= 1; }
        if (i & 2) != 0 { material[50] ^= 1; }
        if (i & 4) != 0 { material[120] ^= 1; }
        if (i & 8) != 0 { material.pop(); }
        let size = if i < 16 { example_leaf.len } else { example_leaf.len - 1 };
        var transcript = str("server");
        var flight = str("");
        let success = crypto_tls::client_proof(example_leaf[..size], material, transcript, flight);
        let cv = example_leaf.len + 13;
        let post = if i == 0 { flight.len > cv + 8 && flight[cv + 4] == 4 && flight[cv + 5] == 3 && transcript[..] == str("server", flight) } else { flight.len == 0 && transcript[..] == "server" };
        law(454 + i, i == 0, success, post);
    }
}

fn alpn_cases() {
    let inputs = ["\x08\0\0\x02\0\0", "\x08\0\0\x06\0\x04\0\0\0\0", "\x08\0\0\x0b\0\x09\0\x10\0\x05\0\x03\x02h2", "\x08\0\0\x0f\0\x0d\0\0\0\0\0\x10\0\x05\0\x03\x02h2", "\x08\0\0\x0f\0\x0d\0\x10\0\x05\0\x03\x02h2\0\0\0\0", "\x08\0\0\x14\0\x12\0\x10\0\x05\0\x03\x02h2\0\x10\0\x05\0\x03\x02h2", "\x08\0\0\x0a\0\x08\0\0\0\0\0\0\0\0"];
    var index = 486;
    for i in inputs.len {
        let original = inputs[i];
        for mode in 2 {
            for j in 1 + 2 * original.len {
                var wire = str(original);
                if j > 0 && j <= original.len { wire[j - 1] ^= 1; }
                let end = if j > original.len { j - original.len - 1 } else { original.len };
                let expected = j == 0 && (if mode == 0 { i < 2 } else { i >= 2 && i <= 4 });
                let before = str(wire);
                let actual = crypto_tls::extensions_ok(wire[..end], mode == 1);
                law(index, expected, actual, before[..] == wire[..]); index += 1;
            }
        }
    }
    let vectors = ["\0\x02\0\x1d", "\0\x04\0\x1d\0\x17", "\0\x04\xff\xff\0\xff", "\0\0", "\0\x03\0\x1d\0", "\0\x04\0\x1d", "\0\x04\0\x1d\0\x1d", "\0\x02\0\x1d\0\x17"];
    for i in 8 { for copies in 2 { for h2 in 2 { for need in 2 {
        var body = str("");
        for j in copies + 1 { body.append("\0\x0a"); crypto_tls::put16(body, vectors[i].len); body.append(vectors[i]); }
        if h2 == 1 { body.append("\0\x10\0\x05\0\x03\x02h2"); }
        var msg = str("\x08\0"); crypto_tls::put16(msg, body.len + 2); crypto_tls::put16(msg, body.len); msg.append(body);
        let before = str(msg);
        law(index, i < 3 && copies == 0 && h2 == need, crypto_tls::extensions_ok(msg, need == 1), before == msg); index += 1;
    } } } }
}
