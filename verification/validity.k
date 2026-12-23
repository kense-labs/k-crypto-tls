import std;
import crypto_tls from "..";
import crypto_tls.internal.crypto_x509;

fn main() {
    let span = "\x17\x0d491231235959Z\x18\x0f20500101000000Z";
    assert(crypto_x509::valid_interval(span, 20491231235959));
    assert(crypto_x509::valid_interval(span, 20500101000000));
    assert(!crypto_x509::valid_interval(span, 20491231235958));
    assert(!crypto_x509::valid_interval(span, 20500101000001));
    assert(!crypto_x509::valid_interval(span[..15], 20491231235959));
    assert(!crypto_x509::valid_interval("\x17\x0d260229000000Z\x17\x0d261231235959Z", 20260301000000));
    assert(!crypto_x509::valid_interval("\x17\x0d260101000000Z\x17\x0d261231235959Zx", 20260301000000));
    assert(!crypto_x509::valid_interval("\x17\x0d261231000000Z\x17\x0d260101000000Z", 20260301000000));
}
