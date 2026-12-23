import std;
import os;
import crypto_tls from "..";
import crypto_tls.internal.crypto_ecdsa;
import crypto_tls.internal.modular;

fn main() {
    let av = args();
    assert(av.len == 2);
    var rows: u8[>..] = [];
    assert(read_file(av[1], rows));
    assert(rows.len == 2 * 4096 * 96);
    let prime = crypto_ecdsa::prime();
    let order = crypto_ecdsa::order();
    for i in 8192 {
        let offset = 96 * i;
        let a = modular::load(rows[offset..offset+32]);
        let b = modular::load(rows[offset+32..offset+64]);
        let f = if i < 4096 { prime } else { order };
        let actual = modular::mul(f, a, b);
        if i < 4096 {
            let specialized = crypto_ecdsa::coordinate_product(a,b);
            for j in 8 { assert(actual.w[j] == specialized.w[j]); }
            let sq_ref = modular::mul(f, a, a);
            let sq_got = crypto_ecdsa::coordinate_square(a);
            for j in 8 { assert(sq_ref.w[j] == sq_got.w[j]); }
        }
        var bytes: u8[32] = [0; 32];
        modular::store(actual, bytes[..]);
        assert(bytes[..] == rows[offset+64..offset+96]);
    }
    print("PASS 4096 P-256 field and 4096 order Montgomery products\n");
}
