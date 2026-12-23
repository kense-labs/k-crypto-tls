namespace crypto_ecdsa;
import std;
import os;
import .modular;
import .p256_table;
import .digest_sha2;
struct Point { x: modular::Num = modular::Num { .. }, y: modular::Num = modular::Num { .. }, z: modular::Num = modular::Num { .. } }
struct PublicKey { point: Point = Point { .. }, active: bool = false }
fn ecdsa_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid P-256 public key"; } if rc == 2 { return "unsupported algorithm"; } if rc == 3 { return "invalid signature encoding"; } return "signature mismatch"; }
inline fn prime() -> modular::Field {
    var m = modular::Num { .. };
    m.w[0] = 0xffffffff;
    m.w[1] = 0xffffffff;
    m.w[2] = 0xffffffff;
    m.w[3] = 0x00000000;
    m.w[4] = 0x00000000;
    m.w[5] = 0x00000000;
    m.w[6] = 0x00000001;
    m.w[7] = 0xffffffff;
    var one = modular::Num { .. };
    one.w[0] = 0x00000001;
    one.w[1] = 0x00000000;
    one.w[2] = 0x00000000;
    one.w[3] = 0xffffffff;
    one.w[4] = 0xffffffff;
    one.w[5] = 0xffffffff;
    one.w[6] = 0xfffffffe;
    one.w[7] = 0x00000000;
    var r2 = modular::Num { .. };
    r2.w[0] = 0x00000003;
    r2.w[1] = 0x00000000;
    r2.w[2] = 0xffffffff;
    r2.w[3] = 0xfffffffb;
    r2.w[4] = 0xfffffffe;
    r2.w[5] = 0xffffffff;
    r2.w[6] = 0xfffffffd;
    r2.w[7] = 0x00000004;
    return modular::Field { n: 8, modulus: m, inv: 0x00000001, one: one, r2: r2 };
}
fn order() -> modular::Field {
    var m = modular::Num { .. };
    m.w[0] = 0xfc632551;
    m.w[1] = 0xf3b9cac2;
    m.w[2] = 0xa7179e84;
    m.w[3] = 0xbce6faad;
    m.w[4] = 0xffffffff;
    m.w[5] = 0xffffffff;
    m.w[6] = 0x00000000;
    m.w[7] = 0xffffffff;
    var one = modular::Num { .. };
    one.w[0] = 0x039cdaaf;
    one.w[1] = 0x0c46353d;
    one.w[2] = 0x58e8617b;
    one.w[3] = 0x43190552;
    one.w[4] = 0x00000000;
    one.w[5] = 0x00000000;
    one.w[6] = 0xffffffff;
    one.w[7] = 0x00000000;
    var r2 = modular::Num { .. };
    r2.w[0] = 0xbe79eea2;
    r2.w[1] = 0x83244c95;
    r2.w[2] = 0x49bd6fa6;
    r2.w[3] = 0x4699799c;
    r2.w[4] = 0x2b6bec59;
    r2.w[5] = 0x2845b239;
    r2.w[6] = 0xf3d95620;
    r2.w[7] = 0x66e12d94;
    return modular::Field { n: 8, modulus: m, inv: 0xee00bc4f, one: one, r2: r2 };
}
fn base(f: const modular::Field&) -> Point {
    var x = modular::Num { .. };
    x.w[0] = 0x18a9143c;
    x.w[1] = 0x79e730d4;
    x.w[2] = 0x5fedb601;
    x.w[3] = 0x75ba95fc;
    x.w[4] = 0x77622510;
    x.w[5] = 0x79fb732b;
    x.w[6] = 0xa53755c6;
    x.w[7] = 0x18905f76;
    var y = modular::Num { .. };
    y.w[0] = 0xce95560a;
    y.w[1] = 0xddf25357;
    y.w[2] = 0xba19e45c;
    y.w[3] = 0x8b4ab8e4;
    y.w[4] = 0xdd21f325;
    y.w[5] = 0xd2e88688;
    y.w[6] = 0x25885d85;
    y.w[7] = 0x8571ff18;
    return Point { x: x, y: y, z: f.one };
}
fn twice(f: const modular::Field&, a: modular::Num) -> modular::Num { return modular::add(f, a, a); }
fn square(f: const modular::Field&, a: modular::Num) -> modular::Num { return modular::mul(f, a, a); }
fn inverse(f: const modular::Field&, a: modular::Num) -> modular::Num {
    let exp = modular::sub_raw(f.modulus, modular::small(2), 8); return modular::power(f, a, exp, 256);
}
// P-256 prime Montgomery multiply with zero-mul P-256 reduction:
// p = [0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff], inv = 1.
// Since q = t0, limbs 0..2 shift cleanly with carry q (q*(2^32-1)+q == q*2^32).
fn coordinate_product(a: modular::Num, b: modular::Num) -> modular::Num {
    let f = prime();
    let b0 = b.w[0]; let b1 = b.w[1]; let b2 = b.w[2]; let b3 = b.w[3];
    let b4 = b.w[4]; let b5 = b.w[5]; let b6 = b.w[6]; let b7 = b.w[7];
    var t0: u64 = 0; var t1: u64 = 0; var t2: u64 = 0; var t3: u64 = 0;
    var t4: u64 = 0; var t5: u64 = 0; var t6: u64 = 0; var t7: u64 = 0; var t8: u64 = 0;
    for i in 8 {
        let ai = a.w[i];
        var v = t0 + ai * b0; t0 = v & modular::MASK; var c = v >> 32;
        v = t1 + ai * b1 + c; t1 = v & modular::MASK; c = v >> 32;
        v = t2 + ai * b2 + c; t2 = v & modular::MASK; c = v >> 32;
        v = t3 + ai * b3 + c; t3 = v & modular::MASK; c = v >> 32;
        v = t4 + ai * b4 + c; t4 = v & modular::MASK; c = v >> 32;
        v = t5 + ai * b5 + c; t5 = v & modular::MASK; c = v >> 32;
        v = t6 + ai * b6 + c; t6 = v & modular::MASK; c = v >> 32;
        v = t7 + ai * b7 + c; t7 = v & modular::MASK; c = v >> 32;
        let s1 = t8 + c; let tn = s1 & modular::MASK; let tn1 = s1 >> 32;
        let q = t0;
        t0 = t1;
        t1 = t2;
        v = t3 + q; t2 = v & modular::MASK; c = v >> 32;
        v = t4 + c; t3 = v & modular::MASK; c = v >> 32;
        v = t5 + c; t4 = v & modular::MASK; c = v >> 32;
        v = t6 + q + c; t5 = v & modular::MASK; c = v >> 32;
        v = t7 + ((q << 32) - q) + c; t6 = v & modular::MASK; c = v >> 32;
        let s2 = tn + c; t7 = s2 & modular::MASK; t8 = tn1 + (s2 >> 32);
    }
    var z = modular::Num { .. };
    z.w[0] = t0; z.w[1] = t1; z.w[2] = t2; z.w[3] = t3;
    z.w[4] = t4; z.w[5] = t5; z.w[6] = t6; z.w[7] = t7;
    return modular::normalize(f, z, t8);
}

inline fn coordinate_square(a: modular::Num) -> modular::Num {
    return coordinate_product(a, a);
}

inline fn prime_sqn(a: modular::Num, count: i64) -> modular::Num {
    var v = a;
    for _ in count { v = coordinate_square(v); }
    return v;
}

// Constant-time Fermat inversion a^(p-2) mod p (255 squarings + 11 multiplies).
fn prime_inverse(x: modular::Num) -> modular::Num {
    let x2 = coordinate_product(coordinate_square(x), x);
    let x3 = coordinate_product(coordinate_square(x2), x);
    let x6 = coordinate_product(prime_sqn(x3, 3), x3);
    let x12 = coordinate_product(prime_sqn(x6, 6), x6);
    let x15 = coordinate_product(prime_sqn(x12, 3), x3);
    let x30 = coordinate_product(prime_sqn(x15, 15), x15);
    let x32 = coordinate_product(prime_sqn(x30, 2), x2);
    var t = coordinate_product(prime_sqn(x32, 32), x);
    t = coordinate_product(prime_sqn(t, 128), x32);
    t = coordinate_product(prime_sqn(t, 32), x32);
    t = coordinate_product(prime_sqn(t, 30), x30);
    return coordinate_product(prime_sqn(t, 2), x);
}

// Constant-time 4-bit windowed Fermat inversion a^(n-2) mod n.
fn order_inverse(n: const modular::Field&, x: modular::Num) -> modular::Num {
    var p: modular::Num[16] = [modular::Num { .. }; 16];
    p[0] = n.one;
    p[1] = x;
    for i in 2..16 { p[i] = modular::mul(n, p[i - 1], x); }
    var x8 = p[15]; for _ in 4 { x8 = modular::mul(n, x8, x8); } x8 = modular::mul(n, x8, p[15]);
    var x16 = x8; for _ in 8 { x16 = modular::mul(n, x16, x16); } x16 = modular::mul(n, x16, x8);
    var x32 = x16; for _ in 16 { x32 = modular::mul(n, x32, x32); } x32 = modular::mul(n, x32, x16);
    var t = x32;
    for _ in 64 { t = modular::mul(n, t, t); } t = modular::mul(n, t, x32);
    for _ in 32 { t = modular::mul(n, t, t); } t = modular::mul(n, t, x32);
    let exp = modular::sub_raw(n.modulus, modular::small(2), 8);
    for g in 32 {
        let nib = 31 - g;
        let d = (exp.w[nib >> 3] >> ((nib & 7) << 2)) & 15;
        for _ in 4 { t = modular::mul(n, t, t); }
        var factor = p[0];
        for c in 1..16 {
            let diff = d ^ (c as u64);
            let mask = (((diff + 15) >> 4) ^ 1) * modular::MASK;
            factor = select_num(factor, p[c], mask);
        }
        t = modular::mul(n, t, factor);
    }
    return t;
}

inline fn generator_digit_public(f: const modular::Field&, row: i64, digit: u64) -> Point {
    var q = Point { z: f.one };
    let offset = window_offset(row, (digit as i64) - 1);
    for j in 8 {
        q.x.w[j] = p256_table::LIMBS[offset + j];
        q.y.w[j] = p256_table::LIMBS[offset + 8 + j];
    }
    return q;
}

fn double_point(f: const modular::Field&, p: Point) -> Point {
    if modular::zero(p.z, 8) || modular::zero(p.y, 8) { return Point { .. }; }
    let delta = coordinate_square(p.z); let gamma = coordinate_square(p.y); let beta = coordinate_product(p.x, gamma);
    let factor = coordinate_product(modular::sub(f, p.x, delta), modular::add(f, p.x, delta));
    let alpha = modular::add(f, twice(f, factor), factor);
    let four = twice(f, twice(f, beta)); let x = modular::sub(f, coordinate_square(alpha), twice(f, four));
    let z = twice(f, coordinate_product(p.y, p.z));
    let y = modular::sub(f, coordinate_product(alpha, modular::sub(f, four, x)), twice(f, twice(f, twice(f, coordinate_square(gamma)))));
    return Point { x: x, y: y, z: z };
}
fn plus(f: const modular::Field&, p: Point, q: Point) -> Point {
    if modular::zero(p.z, 8) { return q; }
    let zz = coordinate_square(p.z);
    let h = modular::sub(f, coordinate_product(q.x, zz), p.x);
    let r = modular::sub(f, coordinate_product(q.y, coordinate_product(p.z, zz)), p.y);
    if modular::zero(h, 8) { if modular::zero(r, 8) { return double_point(f, p); } return Point { .. }; }
    return mixed_sum(f,p,h,r);
}

inline fn mixed_sum(f: const modular::Field&, p: Point, h: modular::Num, r: modular::Num) -> Point {
    let hh = coordinate_square(h); let hhh = coordinate_product(h, hh); let v = coordinate_product(p.x, hh);
    let x = modular::sub(f, modular::sub(f, coordinate_square(r), hhh), twice(f, v));
    let y = modular::sub(f, coordinate_product(r, modular::sub(f, v, x)), coordinate_product(p.y, hhh));
    return Point { x: x, y: y, z: coordinate_product(p.z, h) };
}
fn release(key: PublicKey&) { key = PublicKey { .. }; }
fn init(key: PublicKey&, encoded: const u8[:]) -> i64 {
    if encoded.len != 65 || encoded[0] != 4 { return 1; }
    let f = prime(); let x = modular::load(encoded[1..33]); let y = modular::load(encoded[33..65]);
    if modular::cmp(x, f.modulus, 8) >= 0 || modular::cmp(y, f.modulus, 8) >= 0 { return 1; }
    let a = modular::enter(f, x); let b = modular::enter(f, y);
    var coef = modular::Num { .. };
    coef.w[0] = 0x29c4bddf;
    coef.w[1] = 0xd89cdf62;
    coef.w[2] = 0x78843090;
    coef.w[3] = 0xacf005cd;
    coef.w[4] = 0xf7212ed6;
    coef.w[5] = 0xe5a220ab;
    coef.w[6] = 0x04874834;
    coef.w[7] = 0xdc30061d;
    let cube = modular::mul(f, square(f, a), a); let rhs = modular::add(f, modular::sub(f, cube, modular::add(f, twice(f, a), a)), coef);
    if modular::cmp(square(f, b), rhs, 8) != 0 { return 1; }
    key = PublicKey { point: Point { x: a, y: b, z: f.one }, active: true }; return 0;
}
fn integer(s: const u8[:], p: i64&, value: modular::Num&) -> bool {
    let slen = s.len;
    if p < 0 || slen - p < 3 || s[p] != 2 { return false; }
    let size = s[p + 1] as i64; p += 2;
    if size < 1 || size > 33 || size > slen - p || s[p] >= 128 { return false; }
    let end = p + size;
    if s[p] == 0 && size > 1 { if s[p + 1] < 128 { return false; } p += 1; }
    if end - p > 32 { return false; }
    value = modular::load(s[p..end]); p = end; return true;
}
// MSB-first groups of four public verification bits. The caller adds
// the generator contribution after the fourth doubling of each group.
fn verification_bit(group: i64, step: i64) -> i64
    requires group_index: group >= 0 && group < 64
    requires step_index: step >= 0 && step < 4
    ensures ordered: result + 4 * group + step == 255
    ensures position: result >= 0 && result < 256
{
    return 255 - (4 * group + step);
}

fn verify_ecdsa(key: const PublicKey&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if !key.active { return 1; }
    var r = modular::Num { .. }; var s = modular::Num { .. };
    if algorithm == "ES256" {
        if signature.len != 64 { return 3; } r = modular::load(signature[0..32]); s = modular::load(signature[32..64]);
    } else if algorithm == "ECDSA-P256-SHA256-DER" {
        if signature.len < 8 || signature.len > 72 || signature[0] != 48 || signature[1] != signature.len - 2 { return 3; }
        var p = 2; if !integer(signature, p, r) || !integer(signature, p, s) || p != signature.len { return 3; }
    } else { return 2; }
    let n = order(); if modular::zero(r, 8) || modular::zero(s, 8) || modular::cmp(r, n.modulus, 8) >= 0 || modular::cmp(s, n.modulus, 8) >= 0 { return 3; }
    let hash = digest_sha2::sha256(message); var z = modular::load(hash[..]);
    if modular::cmp(z, n.modulus, 8) >= 0 { z = modular::sub_raw(z, n.modulus, 8); }
    let w = order_inverse(n, modular::enter(n, s)); let a = modular::mul(n, w, z); let b = modular::mul(n, w, r);
    let f = prime();
    var qtab: Point[16] = [Point { .. }; 16];
    qtab[1] = key.point;
    qtab[2] = double_point(f, key.point);
    for i in 3..16 { qtab[i] = plus(f, qtab[i - 1], key.point); }
    // Convert qtab[2..15] to affine via Montgomery batch inversion (1 inverse) so all loop adds are mixed.
    var zprod: modular::Num[14] = [modular::Num { .. }; 14];
    zprod[0] = qtab[2].z;
    for i in 1..14 { zprod[i] = coordinate_product(zprod[i - 1], qtab[i + 2].z); }
    var zinv = prime_inverse(zprod[13]);
    var k: i64 = 13;
    while k >= 0 {
        let zi = if k > 0 { coordinate_product(zinv, zprod[k - 1]) } else { zinv };
        zinv = coordinate_product(zinv, qtab[k + 2].z);
        let z2 = coordinate_square(zi);
        let z3 = coordinate_product(z2, zi);
        qtab[k + 2].x = coordinate_product(qtab[k + 2].x, z2);
        qtab[k + 2].y = coordinate_product(qtab[k + 2].y, z3);
        qtab[k + 2].z = f.one;
        k -= 1;
    }
    var sum = Point { .. };
    for group in 64 {
        var adigit: u64 = 0;
        var bdigit: u64 = 0;
        for step in 4 {
            let pos = verification_bit(group, step);
            sum = double_point(f, sum);
            adigit = (adigit << 1) | ((a.w[pos >> 5] >> (pos & 31)) & 1);
            bdigit = (bdigit << 1) | ((b.w[pos >> 5] >> (pos & 31)) & 1);
        }
        if adigit != 0 { sum = plus(f, sum, generator_digit_public(f, 0, adigit)); }
        if bdigit != 0 { sum = plus(f, sum, qtab[bdigit as i64]); }
    }
    if modular::zero(sum.z, 8) { return 4; }
    var x = modular::leave(f, coordinate_product(sum.x, prime_inverse(coordinate_square(sum.z))));
    if modular::cmp(x, n.modulus, 8) >= 0 { x = modular::sub_raw(x, n.modulus, 8); }
    return if modular::cmp(x, r, 8) == 0 { 0 } else { 4 };
}
fn mac256(key: const u8[:], data: const u8[:]) -> u8[32] {
    assert(key.len == 32);
    var inner: u8[64] = [54; 64]; var outer: u8[64] = [92; 64];
    for i in 32 { inner[i] ^= key[i]; outer[i] ^= key[i]; }
    var h = digest_sha2::sha256_init(); digest_sha2::sha256_update(h, inner[..]); digest_sha2::sha256_update(h, data);
    let mid = digest_sha2::sha256_final(h);
    var g = digest_sha2::sha256_init(); digest_sha2::sha256_update(g, outer[..]); digest_sha2::sha256_update(g, mid[..]);
    return digest_sha2::sha256_final(g);
}
fn reduce_order(n: const modular::Field&, x: modular::Num) -> modular::Num {
    if modular::cmp(x, n.modulus, 8) >= 0 { return modular::sub_raw(x, n.modulus, 8); }
    return x;
}
fn select_num(a: modular::Num, b: modular::Num, mask: u64) -> modular::Num {
    var out = a; for i in 8 { out.w[i] ^= (a.w[i] ^ b.w[i]) & mask; } return out;
}
// Fixed-base, four bits per row. Every invocation reads all 960 public
// points in the same order, including rows whose secret digit is zero.
fn window_offset(row: i64, column: i64) -> i64
    requires valid_row: row >= 0 && row < 64
    requires valid_column: column >= 0 && column < 15
    ensures aligned: result == row * 240 + column * 16
    ensures bounded: result >= 0 && result + 15 < 15360
{
    return row * 240 + column * 16;
}

inline fn select_point(a: Point,b: Point,mask: u64) -> Point {
    return Point { select_num(a.x,b.x,mask), select_num(a.y,b.y,mask), select_num(a.z,b.z,mask) };
}

inline fn generator_digit(f: const modular::Field&, row: i64, digit: u64) -> Point {
    var q = Point { z: f.one };
    for column in 15 {
        let offset = window_offset(row,column);
        let different = digit ^ ((column + 1) as u64);
        let mask = (((different + 15) >> 4) ^ 1) * modular::MASK;
        for j in 8 {
            q.x.w[j] |= (p256_table::LIMBS[offset+j] as u64) & mask;
            q.y.w[j] |= (p256_table::LIMBS[offset+8+j] as u64) & mask;
        }
    }
    return q;
}

fn times_base(f: const modular::Field&, scalar: modular::Num) -> Point {
    var p = Point { .. };
    var populated: u64 = 0;
    for row in 64 {
        let digit = (scalar.w[row >> 3] >> ((row & 7) << 2)) & 15;
        let q = generator_digit(f,row,digit);
        // For a canonical scalar below the group order, any nonzero
        // lower prefix and next nonzero term are distinct and their sum
        // is below the order. Select the identity cases without branching.
        let zz = coordinate_square(p.z);
        let h = modular::sub(f,coordinate_product(q.x,zz),p.x);
        let r = modular::sub(f,coordinate_product(q.y,coordinate_product(p.z,zz)),p.y);
        let sum = mixed_sum(f,p,h,r);
        let present = ((digit+15) >> 4) * modular::MASK;
        p = select_point(p,select_point(q,sum,populated),present);
        populated |= present;
    }
    return p;
}
fn der_int(bytes: const u8[:], out: u8[>..]&) {
    var first = 0; let blen = bytes.len;
    while first >= 0 && first + 1 < blen && bytes[first] == 0 { first += 1; }
    let padded = first >= 0 && first < blen && bytes[first] >= 128;
    out.push(2);
    out.push((blen - first + (if padded { 1 } else { 0 })) as! u8);
    if padded { out.push(0); }
    if first >= 0 && first <= blen { out.append(bytes[first..blen]); }
}
fn sign_p256(secret: const u8[:], point: const u8[:], message: const u8[:], out: u8[>..]&) -> bool {
    return sign_p256_drbg(secret, point, message, 0, out);
}
fn sign_p256_drbg(secret: const u8[:], point: const u8[:], message: const u8[:], skip: i64, out: u8[>..]&) -> bool {
    if secret.len != 32 || point.len != 65 { return false; }
    let n = order(); let d = modular::load(secret);
    if modular::zero(d, 8) || modular::cmp(d, n.modulus, 8) >= 0 { return false; }
    var key = PublicKey { .. }; if init(key, point) != 0 { return false; }
    let f = prime(); let pub = times_base(f, d);
    let zz = coordinate_square(pub.z); let px = coordinate_product(key.point.x, zz); let py = coordinate_product(key.point.y, coordinate_product(zz, pub.z));
    if modular::cmp(pub.x, px, 8) != 0 || modular::cmp(pub.y, py, 8) != 0 { return false; }
    let digest = digest_sha2::sha256(message); let z = reduce_order(n, modular::load(digest[..]));
    var input: u8[97] = [0; 97]; modular::store(z, input[65..97]);
    var v:     u8[32] = [1; 32]; var k: u8[32] = [0; 32];
    for i in 32 { input[33 + i] = secret[i]; }
    for step in 2 {
        for i in 32 { input[i] = v[i]; }
        input[32] = step as! u8; k = mac256(k[..], input[..]); v = mac256(k[..], v[..]);
    }
    for attempt in 16 {
        v = mac256(k[..], v[..]); let nonce = modular::load(v[..]);
        if attempt >= skip && !modular::zero(nonce, 8) && modular::cmp(nonce, n.modulus, 8) < 0 {
            let p = times_base(f, nonce);
            let x = modular::leave(f, coordinate_product(p.x, prime_inverse(coordinate_square(p.z))));
            let r = reduce_order(n, x);
            let rd = modular::mul(n, modular::enter(n, r), d);
            let s = modular::mul(n, order_inverse(n, modular::enter(n, nonce)), modular::add(n, z, rd));
            if !modular::zero(r, 8) && !modular::zero(s, 8) {
                var bytes: u8[32] = [0; 32]; var body = str("");
                modular::store(r, bytes[..]); der_int(bytes[..], body);
                modular::store(s, bytes[..]); der_int(bytes[..], body);
                var sig = str(""); sig.push(48); sig.push(body.len as! u8); sig.append(body);
                out.append(sig); return true;
            }
        }
        for i in 32 { input[i] = v[i]; }
        input[32] = 0; k = mac256(k[..], input[..33]); v = mac256(k[..], v[..]);
    }
    return false;
}
fn encode_sec1(scalar: const u8[:], out: u8[:]) -> bool {
    if scalar.len != 32 || out.len != 121 { return false; }
    let d = modular::load(scalar); let n = order();
    if modular::zero(d, 8) || modular::cmp(d, n.modulus, 8) >= 0 { return false; }
    let f = prime(); let p = times_base(f, d);
    if modular::zero(p.z, 8) { return false; }
    let inv = prime_inverse(p.z); let zz = coordinate_square(inv);
    let x = modular::leave(f, coordinate_product(p.x, zz));
    let y = modular::leave(f, coordinate_product(p.y, coordinate_product(zz, inv)));
    var result: u8[121] = [0; 121];
    let prefix: u8[7]  = [0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20];
    let curve:  u8[18] = [0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04];
    for i in 7 { result[i] = prefix[i]; }
    for i in 32 { result[7 + i] = scalar[i]; }
    for i in 18 { result[39 + i] = curve[i]; }
    modular::store(x, result[57..89]);
    modular::store(y, result[89..121]);
    for i in 121 { out[i] = result[i]; }
    return true;
}
fn generate_sec1(out: u8[:]) -> bool {
    if out.len != 121 { return false; }
    var candidate: u8[32] = [0; 32];
    for attempt in 16 {
        if !random_bytes(candidate[..]) { return false; }
        if encode_sec1(candidate, out) { return true; }
    }
    return false;
}
