// Verify the production offset function independently of benchmark I/O.
import std;
import crypto_tls from "..";
import crypto_tls.internal.crypto_ecdsa;

fn main() {
    assert(crypto_ecdsa::verification_bit(0,0) == 255);
    assert(crypto_ecdsa::verification_bit(63,3) == 0);
    assert(crypto_ecdsa::window_offset(0,0) == 0);
    assert(crypto_ecdsa::window_offset(63,14) == 15344);
}
