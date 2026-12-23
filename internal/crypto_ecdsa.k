namespace crypto_ecdsa;
import std;
import os;
import .modular;
import .p256_table;
import .digest_sha2;
struct Point { x: modular::Num = modular::Num { .. }, y: modular::Num = modular::Num { .. }, z: modular::Num = modular::Num { .. } }
struct PublicKey { point: Point = Point { .. }, active: bool = false }
struct VerifyComb {
    c0x: modular::Num[15] = [modular::Num { .. }; 15],
    c0y: modular::Num[15] = [modular::Num { .. }; 15],
    c1x: modular::Num[15] = [modular::Num { .. }; 15],
    c1y: modular::Num[15] = [modular::Num { .. }; 15],
    active: bool = false,
}
struct SigningKey { secret: u8[32] = [0; 32], d: modular::Num = modular::Num { .. }, active: bool = false }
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
// Zero-copy by-reference P-256 prime field arithmetic (p = [0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff]).
inline fn p256_zero(a: const modular::Num&) -> bool {
    return (a.w[0] | a.w[1] | a.w[2] | a.w[3] | a.w[4] | a.w[5] | a.w[6] | a.w[7]) == 0;
}

inline fn p256_add(a: const modular::Num&, b: const modular::Num&, out: modular::Num&) {
    let m = modular::MASK;
    var s = a.w[0] + b.w[0]; let t0 = s & m; var c = s >> 32;
    s = a.w[1] + b.w[1] + c; let t1 = s & m; c = s >> 32;
    s = a.w[2] + b.w[2] + c; let t2 = s & m; c = s >> 32;
    s = a.w[3] + b.w[3] + c; let t3 = s & m; c = s >> 32;
    s = a.w[4] + b.w[4] + c; let t4 = s & m; c = s >> 32;
    s = a.w[5] + b.w[5] + c; let t5 = s & m; c = s >> 32;
    s = a.w[6] + b.w[6] + c; let t6 = s & m; c = s >> 32;
    s = a.w[7] + b.w[7] + c; let t7 = s & m; let t8 = s >> 32;

    var v = t0 - 0xffffffff; let r0 = v & m; var brw = v >> 63;
    v = t1 - 0xffffffff - brw; let r1 = v & m; brw = v >> 63;
    v = t2 - 0xffffffff - brw; let r2 = v & m; brw = v >> 63;
    v = t3 - brw; let r3 = v & m; brw = v >> 63;
    v = t4 - brw; let r4 = v & m; brw = v >> 63;
    v = t5 - brw; let r5 = v & m; brw = v >> 63;
    v = t6 - 1 - brw; let r6 = v & m; brw = v >> 63;
    v = t7 - 0xffffffff - brw; let r7 = v & m; brw = v >> 63;
    let mask = (t8 | (brw ^ 1)) * m;
    out.w[0] = t0 ^ ((t0 ^ r0) & mask);
    out.w[1] = t1 ^ ((t1 ^ r1) & mask);
    out.w[2] = t2 ^ ((t2 ^ r2) & mask);
    out.w[3] = t3 ^ ((t3 ^ r3) & mask);
    out.w[4] = t4 ^ ((t4 ^ r4) & mask);
    out.w[5] = t5 ^ ((t5 ^ r5) & mask);
    out.w[6] = t6 ^ ((t6 ^ r6) & mask);
    out.w[7] = t7 ^ ((t7 ^ r7) & mask);
}

inline fn p256_twice(a: const modular::Num&, out: modular::Num&) {
    p256_add(a, a, out);
}

inline fn p256_sub(a: const modular::Num&, b: const modular::Num&, out: modular::Num&) {
    let m = modular::MASK;
    var v = a.w[0] - b.w[0]; let d0 = v & m; var brw = v >> 63;
    v = a.w[1] - b.w[1] - brw; let d1 = v & m; brw = v >> 63;
    v = a.w[2] - b.w[2] - brw; let d2 = v & m; brw = v >> 63;
    v = a.w[3] - b.w[3] - brw; let d3 = v & m; brw = v >> 63;
    v = a.w[4] - b.w[4] - brw; let d4 = v & m; brw = v >> 63;
    v = a.w[5] - b.w[5] - brw; let d5 = v & m; brw = v >> 63;
    v = a.w[6] - b.w[6] - brw; let d6 = v & m; brw = v >> 63;
    v = a.w[7] - b.w[7] - brw; let d7 = v & m; brw = v >> 63;

    var s = d0 + 0xffffffff; let c0 = s & m; var c = s >> 32;
    s = d1 + 0xffffffff + c; let c1 = s & m; c = s >> 32;
    s = d2 + 0xffffffff + c; let c2 = s & m; c = s >> 32;
    s = d3 + c; let c3 = s & m; c = s >> 32;
    s = d4 + c; let c4 = s & m; c = s >> 32;
    s = d5 + c; let c5 = s & m; c = s >> 32;
    s = d6 + 1 + c; let c6 = s & m; c = s >> 32;
    s = d7 + 0xffffffff + c; let c7 = s & m;
    let mask = brw * m;
    out.w[0] = d0 ^ ((d0 ^ c0) & mask);
    out.w[1] = d1 ^ ((d1 ^ c1) & mask);
    out.w[2] = d2 ^ ((d2 ^ c2) & mask);
    out.w[3] = d3 ^ ((d3 ^ c3) & mask);
    out.w[4] = d4 ^ ((d4 ^ c4) & mask);
    out.w[5] = d5 ^ ((d5 ^ c5) & mask);
    out.w[6] = d6 ^ ((d6 ^ c6) & mask);
    out.w[7] = d7 ^ ((d7 ^ c7) & mask);
}

inline fn p256_neg(a: const modular::Num&, out: modular::Num&) {
    if p256_zero(a) { out = modular::Num { .. }; return; }
    let m = modular::MASK;
    var v = 0xffffffff - a.w[0]; out.w[0] = v & m; var brw = v >> 63;
    v = 0xffffffff - a.w[1] - brw; out.w[1] = v & m; brw = v >> 63;
    v = 0xffffffff - a.w[2] - brw; out.w[2] = v & m; brw = v >> 63;
    v = 0 - a.w[3] - brw; out.w[3] = v & m; brw = v >> 63;
    v = 0 - a.w[4] - brw; out.w[4] = v & m; brw = v >> 63;
    v = 0 - a.w[5] - brw; out.w[5] = v & m; brw = v >> 63;
    v = 1 - a.w[6] - brw; out.w[6] = v & m; brw = v >> 63;
    v = 0xffffffff - a.w[7] - brw; out.w[7] = v & m;
}

// P-256 prime Montgomery multiply with zero-mul P-256 reduction & zero-copy by-ref ABI.
fn p256_mul(a: const modular::Num&, b: const modular::Num&, out: modular::Num&) {
    let m = modular::MASK;
    var t0: u64 = 0; var t1: u64 = 0; var t2: u64 = 0; var t3: u64 = 0;
    var t4: u64 = 0; var t5: u64 = 0; var t6: u64 = 0; var t7: u64 = 0; var t8: u64 = 0;
    for i in 8 {
        let ai = a.w[i];
        var v = t0 + ai * b.w[0]; t0 = v & m; var c = v >> 32;
        v = t1 + ai * b.w[1] + c; t1 = v & m; c = v >> 32;
        v = t2 + ai * b.w[2] + c; t2 = v & m; c = v >> 32;
        v = t3 + ai * b.w[3] + c; t3 = v & m; c = v >> 32;
        v = t4 + ai * b.w[4] + c; t4 = v & m; c = v >> 32;
        v = t5 + ai * b.w[5] + c; t5 = v & m; c = v >> 32;
        v = t6 + ai * b.w[6] + c; t6 = v & m; c = v >> 32;
        v = t7 + ai * b.w[7] + c; t7 = v & m; c = v >> 32;
        let s1 = t8 + c; let tn = s1 & m; let tn1 = s1 >> 32;
        let q = t0;
        t0 = t1;
        t1 = t2;
        v = t3 + q; t2 = v & m; c = v >> 32;
        v = t4 + c; t3 = v & m; c = v >> 32;
        v = t5 + c; t4 = v & m; c = v >> 32;
        v = t6 + q + c; t5 = v & m; c = v >> 32;
        v = t7 + ((q << 32) - q) + c; t6 = v & m; c = v >> 32;
        let s2 = tn + c; t7 = s2 & m; t8 = tn1 + (s2 >> 32);
    }
    var rv = t0 - 0xffffffff; let r0 = rv & m; var brw = rv >> 63;
    rv = t1 - 0xffffffff - brw; let r1 = rv & m; brw = rv >> 63;
    rv = t2 - 0xffffffff - brw; let r2 = rv & m; brw = rv >> 63;
    rv = t3 - brw; let r3 = rv & m; brw = rv >> 63;
    rv = t4 - brw; let r4 = rv & m; brw = rv >> 63;
    rv = t5 - brw; let r5 = rv & m; brw = rv >> 63;
    rv = t6 - 1 - brw; let r6 = rv & m; brw = rv >> 63;
    rv = t7 - 0xffffffff - brw; let r7 = rv & m; brw = rv >> 63;
    let mask = (t8 | (brw ^ 1)) * m;
    out.w[0] = t0 ^ ((t0 ^ r0) & mask);
    out.w[1] = t1 ^ ((t1 ^ r1) & mask);
    out.w[2] = t2 ^ ((t2 ^ r2) & mask);
    out.w[3] = t3 ^ ((t3 ^ r3) & mask);
    out.w[4] = t4 ^ ((t4 ^ r4) & mask);
    out.w[5] = t5 ^ ((t5 ^ r5) & mask);
    out.w[6] = t6 ^ ((t6 ^ r6) & mask);
    out.w[7] = t7 ^ ((t7 ^ r7) & mask);
}

fn coordinate_product(a: modular::Num, b: modular::Num) -> modular::Num {
    var out = modular::Num { .. };
    p256_mul(a, b, out);
    return out;
}

inline fn coordinate_square(a: modular::Num) -> modular::Num {
    var out = modular::Num { .. };
    p256_mul(a, a, out);
    return out;
}

inline fn prime_sqn_into(a: const modular::Num&, count: i64, out: modular::Num&) {
    var cur = a;
    var nxt = modular::Num { .. };
    for _ in count { p256_mul(cur, cur, nxt); cur = nxt; }
    out = cur;
}

// Constant-time Fermat inversion a^(p-2) mod p (255 squarings + 11 multiplies).
fn prime_inverse_into(x: const modular::Num&, out: modular::Num&) {
    var sq = modular::Num { .. };
    var x2 = modular::Num { .. };
    var x3 = modular::Num { .. };
    var x6 = modular::Num { .. };
    var x12 = modular::Num { .. };
    var x15 = modular::Num { .. };
    var x30 = modular::Num { .. };
    var x32 = modular::Num { .. };
    var t = modular::Num { .. };
    var u = modular::Num { .. };
    p256_mul(x, x, sq); p256_mul(sq, x, x2);
    p256_mul(x2, x2, sq); p256_mul(sq, x, x3);
    prime_sqn_into(x3, 3, sq); p256_mul(sq, x3, x6);
    prime_sqn_into(x6, 6, sq); p256_mul(sq, x6, x12);
    prime_sqn_into(x12, 3, sq); p256_mul(sq, x3, x15);
    prime_sqn_into(x15, 15, sq); p256_mul(sq, x15, x30);
    prime_sqn_into(x30, 2, sq); p256_mul(sq, x2, x32);
    prime_sqn_into(x32, 32, sq); p256_mul(sq, x, t);
    prime_sqn_into(t, 128, u); p256_mul(u, x32, t);
    prime_sqn_into(t, 32, u); p256_mul(u, x32, t);
    prime_sqn_into(t, 30, u); p256_mul(u, x30, t);
    prime_sqn_into(t, 2, u); p256_mul(u, x, out);
}

fn prime_inverse(x: modular::Num) -> modular::Num {
    var out = modular::Num { .. };
    prime_inverse_into(x, out);
    return out;
}

// Constant-time 4-bit windowed Fermat inversion a^(n-2) mod n.
fn order_inverse(n: const modular::Field&, x: modular::Num) -> modular::Num {
    var p: modular::Num[16] = [modular::Num { .. }; 16];
    var tmp = modular::Num { .. };
    p[0] = n.one;
    p[1] = x;
    for i in 2..16 { modular::mul_into(n, p[i - 1], x, tmp); p[i] = tmp; }
    var x8 = p[15]; for _ in 4 { modular::mul_into(n, x8, x8, tmp); x8 = tmp; } modular::mul_into(n, x8, p[15], tmp); x8 = tmp;
    var x16 = x8; for _ in 8 { modular::mul_into(n, x16, x16, tmp); x16 = tmp; } modular::mul_into(n, x16, x8, tmp); x16 = tmp;
    var x32 = x16; for _ in 16 { modular::mul_into(n, x32, x32, tmp); x32 = tmp; } modular::mul_into(n, x32, x16, tmp); x32 = tmp;
    var t = x32;
    for _ in 64 { modular::mul_into(n, t, t, tmp); t = tmp; } modular::mul_into(n, t, x32, tmp); t = tmp;
    for _ in 32 { modular::mul_into(n, t, t, tmp); t = tmp; } modular::mul_into(n, t, x32, tmp); t = tmp;
    let exp = modular::sub_raw(n.modulus, modular::small(2), 8);
    for g in 32 {
        let nib = 31 - g;
        let d = (exp.w[nib >> 3] >> ((nib & 7) << 2)) & 15;
        for _ in 4 { modular::mul_into(n, t, t, tmp); t = tmp; }
        var factor = p[0];
        for c in 1..16 {
            let diff = d ^ (c as u64);
            let mask = (((diff + 15) >> 4) ^ 1) * modular::MASK;
            for j in 8 { factor.w[j] ^= (factor.w[j] ^ p[c].w[j]) & mask; }
        }
        modular::mul_into(n, t, factor, tmp); t = tmp;
    }
    return t;
}

inline fn generator_digit_public_into(f: const modular::Field&, row: i64, digit: i64, neg: bool, out: Point&) {
    let offset = window_offset(row, digit - 1);
    for j in 8 {
        out.x.w[j] = p256_table::LIMBS[offset + j];
        out.y.w[j] = p256_table::LIMBS[offset + 8 + j];
    }
    if neg {
        var ny = modular::Num { .. };
        p256_neg(out.y, ny);
        out.y = ny;
    }
    out.z = f.one;
}

fn double_point_in(p: Point&) {
    if p256_zero(p.z) || p256_zero(p.y) { p = Point { .. }; return; }
    var delta = modular::Num { .. }; var gamma = modular::Num { .. }; var beta = modular::Num { .. };
    var t1 = modular::Num { .. }; var t2 = modular::Num { .. }; var factor = modular::Num { .. };
    var alpha = modular::Num { .. }; var four = modular::Num { .. }; var eight = modular::Num { .. };
    var nx = modular::Num { .. }; var ny = modular::Num { .. }; var nz = modular::Num { .. };
    p256_mul(p.z, p.z, delta);
    p256_mul(p.y, p.y, gamma);
    p256_mul(p.x, gamma, beta);
    p256_sub(p.x, delta, t1);
    p256_add(p.x, delta, t2);
    p256_mul(t1, t2, factor);
    p256_twice(factor, t1);
    p256_add(t1, factor, alpha);
    p256_twice(beta, t1);
    p256_twice(t1, four);
    p256_twice(four, eight);
    p256_mul(alpha, alpha, t1);
    p256_sub(t1, eight, nx);
    p256_mul(p.y, p.z, t1);
    p256_twice(t1, nz);
    p256_sub(four, nx, t1);
    p256_mul(alpha, t1, t2);
    p256_mul(gamma, gamma, t1);
    p256_twice(t1, four);
    p256_twice(four, eight);
    p256_twice(eight, t1);
    p256_sub(t2, t1, ny);
    p.x = nx; p.y = ny; p.z = nz;
}

fn double_point(f: const modular::Field&, p: Point) -> Point {
    var out = p;
    double_point_in(out);
    return out;
}

inline fn mixed_sum_in(p: Point&, h: const modular::Num&, r: const modular::Num&) {
    var hh = modular::Num { .. }; var hhh = modular::Num { .. }; var v = modular::Num { .. };
    var t1 = modular::Num { .. }; var t2 = modular::Num { .. };
    var nx = modular::Num { .. }; var ny = modular::Num { .. }; var nz = modular::Num { .. };
    p256_mul(h, h, hh);
    p256_mul(h, hh, hhh);
    p256_mul(p.x, hh, v);
    p256_mul(r, r, t1);
    p256_sub(t1, hhh, t2);
    p256_twice(v, t1);
    p256_sub(t2, t1, nx);
    p256_sub(v, nx, t1);
    p256_mul(r, t1, t2);
    p256_mul(p.y, hhh, t1);
    p256_sub(t2, t1, ny);
    p256_mul(p.z, h, nz);
    p.x = nx; p.y = ny; p.z = nz;
}

fn plus_affine_in(p: Point&, q: const Point&) {
    if p256_zero(p.z) { p = q; return; }
    var zz = modular::Num { .. }; var zzz = modular::Num { .. };
    var u2 = modular::Num { .. }; var s2 = modular::Num { .. };
    var h = modular::Num { .. }; var r = modular::Num { .. };
    p256_mul(p.z, p.z, zz);
    p256_mul(q.x, zz, u2);
    p256_sub(u2, p.x, h);
    p256_mul(p.z, zz, zzz);
    p256_mul(q.y, zzz, s2);
    p256_sub(s2, p.y, r);
    if p256_zero(h) {
        if p256_zero(r) { double_point_in(p); return; }
        p = Point { .. };
        return;
    }
    mixed_sum_in(p, h, r);
}

fn plus(f: const modular::Field&, p: Point, q: Point) -> Point {
    var out = p;
    plus_affine_in(out, q);
    return out;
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

inline fn num_is_one(a: const modular::Num&) -> bool {
    return a.w[0] == 1 && (a.w[1] | a.w[2] | a.w[3] | a.w[4] | a.w[5] | a.w[6] | a.w[7]) == 0;
}

inline fn num_shr1(a: modular::Num&, carry: u64) {
    a.w[0] = (a.w[0] >> 1) | ((a.w[1] & 1) << 31);
    a.w[1] = (a.w[1] >> 1) | ((a.w[2] & 1) << 31);
    a.w[2] = (a.w[2] >> 1) | ((a.w[3] & 1) << 31);
    a.w[3] = (a.w[3] >> 1) | ((a.w[4] & 1) << 31);
    a.w[4] = (a.w[4] >> 1) | ((a.w[5] & 1) << 31);
    a.w[5] = (a.w[5] >> 1) | ((a.w[6] & 1) << 31);
    a.w[6] = (a.w[6] >> 1) | ((a.w[7] & 1) << 31);
    a.w[7] = (a.w[7] >> 1) | ((carry & 1) << 31);
}

inline fn num_add_mod_shr1(x: modular::Num&, m: const modular::Num&) {
    if (x.w[0] & 1) == 0 {
        num_shr1(x, 0);
        return;
    }
    let mask = modular::MASK;
    var c: u64 = 0;
    for i in 8 {
        let s = x.w[i] + m.w[i] + c;
        x.w[i] = s & mask;
        c = s >> 32;
    }
    num_shr1(x, c);
}

inline fn num_sub_in(a: modular::Num&, b: const modular::Num&) -> u64 {
    let mask = modular::MASK;
    var brw: u64 = 0;
    for i in 8 {
        let v = a.w[i] - b.w[i] - brw;
        a.w[i] = v & mask;
        brw = v >> 63;
    }
    return brw;
}

inline fn num_sub_mod_in(a: modular::Num&, b: const modular::Num&, m: const modular::Num&) {
    let brw = num_sub_in(a, b);
    if brw != 0 {
        let mask = modular::MASK;
        var c: u64 = 0;
        for i in 8 {
            let s = a.w[i] + m.w[i] + c;
            a.w[i] = s & mask;
            c = s >> 32;
        }
    }
}

inline fn num_ge(a: const modular::Num&, b: const modular::Num&) -> bool {
    var j: i64 = 7;
    while j >= 0 {
        if a.w[j] != b.w[j] { return a.w[j] > b.w[j]; }
        j -= 1;
    }
    return true;
}

// Binary Extended GCD modular inverse a^(-1) mod m (normal domain, odd prime m, public inputs only).
fn mod_inverse_public(m: const modular::Num&, a: const modular::Num&, out: modular::Num&) {
    if p256_zero(a) { out = modular::Num { .. }; return; }
    var u = a;
    var v = m;
    var x1 = modular::small(1);
    var x2 = modular::Num { .. };
    while !num_is_one(u) && !num_is_one(v) {
        while (u.w[0] & 1) == 0 {
            num_shr1(u, 0);
            num_add_mod_shr1(x1, m);
        }
        while (v.w[0] & 1) == 0 {
            num_shr1(v, 0);
            num_add_mod_shr1(x2, m);
        }
        if num_ge(u, v) {
            let _ = num_sub_in(u, v);
            num_sub_mod_in(x1, x2, m);
            if p256_zero(u) { out = modular::Num { .. }; return; }
        } else {
            let _ = num_sub_in(v, u);
            num_sub_mod_in(x2, x1, m);
            if p256_zero(v) { out = modular::Num { .. }; return; }
        }
    }
    if num_is_one(u) { out = x1; } else { out = x2; }
}

// Width-w signed non-adjacent form (w in {4, 5}, public verification scalars only).
fn compute_wnaf(k: const modular::Num&, w: i64, out: i64[:]) {
    var u: u64[9] = [k.w[0], k.w[1], k.w[2], k.w[3], k.w[4], k.w[5], k.w[6], k.w[7], 0];
    for i in 257 { out[i] = 0; }
    let wmask = ((1 as u64) << w) - 1;
    let half = (1 as u64) << (w - 1);
    let full = (1 as i64) << w;
    var i: i64 = 0;
    while i < 257 {
        let word = i >> 5;
        let sh = i & 31;
        if ((u[word] >> sh) & 1) == 0 {
            i += 1;
            continue;
        }
        var bits = (u[word] >> sh) & wmask;
        if sh > 32 - w && word < 8 {
            bits |= (u[word + 1] << (32 - sh)) & wmask;
        }
        if bits >= half {
            out[i] = (bits as i64) - full;
            let pos = i + w;
            var widx = pos >> 5;
            var carry: u64 = (1 as u64) << (pos & 31);
            while widx < 9 && carry != 0 {
                let s = u[widx] + carry;
                u[widx] = s & modular::MASK;
                carry = s >> 32;
                widx += 1;
            }
        } else {
            out[i] = bits as i64;
        }
        i += w;
    }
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
    var sinv = modular::Num { .. };
    mod_inverse_public(n.modulus, s, sinv);
    var w = modular::Num { .. };
    modular::mul_into(n, sinv, n.r2, w);
    var a = modular::Num { .. }; var b = modular::Num { .. };
    modular::mul_into(n, w, z, a);
    modular::mul_into(n, w, r, b);
    let f = prime();
    // Precompute affine odd multiples {1Q, 3Q, 5Q, 7Q} via 3-point Montgomery batch inversion.
    var qodd: Point[4] = [Point { .. }; 4];
    qodd[0] = key.point;
    var q2 = key.point; double_point_in(q2);
    var q3 = q2; plus_affine_in(q3, key.point); qodd[1] = q3;
    var q4 = q2; double_point_in(q4);
    var q5 = q4; plus_affine_in(q5, key.point); qodd[2] = q5;
    var q6 = q3; double_point_in(q6);
    var q7 = q6; plus_affine_in(q7, key.point); qodd[3] = q7;
    var zprod: modular::Num[3] = [modular::Num { .. }; 3];
    zprod[0] = qodd[1].z;
    p256_mul(zprod[0], qodd[2].z, zprod[1]);
    p256_mul(zprod[1], qodd[3].z, zprod[2]);
    var zinv_raw = modular::Num { .. }; var zinv_mid = modular::Num { .. }; var zinv = modular::Num { .. };
    mod_inverse_public(f.modulus, zprod[2], zinv_raw);
    p256_mul(zinv_raw, f.r2, zinv_mid);
    p256_mul(zinv_mid, f.r2, zinv);
    var zi = modular::Num { .. }; var z2 = modular::Num { .. }; var z3 = modular::Num { .. };
    var nx = modular::Num { .. }; var ny = modular::Num { .. }; var next_zinv = modular::Num { .. };
    var k: i64 = 2;
    while k >= 0 {
        if k > 0 { p256_mul(zinv, zprod[k - 1], zi); } else { zi = zinv; }
        p256_mul(zinv, qodd[k + 1].z, next_zinv);
        zinv = next_zinv;
        p256_mul(zi, zi, z2);
        p256_mul(z2, zi, z3);
        p256_mul(qodd[k + 1].x, z2, nx);
        p256_mul(qodd[k + 1].y, z3, ny);
        qodd[k + 1].x = nx;
        qodd[k + 1].y = ny;
        qodd[k + 1].z = f.one;
        k -= 1;
    }
    var anaf: i64[257] = [0; 257];
    var bnaf: i64[257] = [0; 257];
    compute_wnaf(a, 5, anaf[..]);
    compute_wnaf(b, 4, bnaf[..]);
    var sum = Point { .. };
    var pt = Point { .. };
    var bit_idx: i64 = 256;
    while bit_idx >= 0 {
        if !p256_zero(sum.z) { double_point_in(sum); }
        let ad = anaf[bit_idx];
        if ad != 0 {
            if ad > 0 {
                generator_digit_public_into(f, 0, ad, false, pt);
            } else {
                generator_digit_public_into(f, 0, -ad, true, pt);
            }
            plus_affine_in(sum, pt);
        }
        let bd = bnaf[bit_idx];
        if bd != 0 {
            if bd > 0 {
                plus_affine_in(sum, qodd[(bd - 1) >> 1]);
            } else {
                let idx = (-bd - 1) >> 1;
                pt.x = qodd[idx].x;
                p256_neg(qodd[idx].y, pt.y);
                pt.z = f.one;
                plus_affine_in(sum, pt);
            }
        }
        bit_idx -= 1;
    }
    if p256_zero(sum.z) { return 4; }
    var sz2 = modular::Num { .. }; var sz2_inv = modular::Num { .. }; var xm = modular::Num { .. }; var x = modular::Num { .. };
    p256_mul(sum.z, sum.z, sz2);
    mod_inverse_public(f.modulus, sz2, sz2_inv);
    p256_mul(sum.x, sz2_inv, xm);
    p256_mul(xm, f.r2, x);
    if modular::cmp(x, n.modulus, 8) >= 0 { x = modular::sub_raw(x, n.modulus, 8); }
    return if modular::cmp(x, r, 8) == 0 { 0 } else { 4 };
}

fn batch_affine_points(pts: Point[:], count: i64, one: const modular::Num&) -> bool {
    if count <= 0 || count > 30 { return false; }
    var zprod: modular::Num[30] = [modular::Num { .. }; 30];
    zprod[0] = pts[0].z;
    for i in 1..count { p256_mul(zprod[i - 1], pts[i].z, zprod[i]); }
    if p256_zero(zprod[count - 1]) { return false; }
    var zinv = modular::Num { .. };
    prime_inverse_into(zprod[count - 1], zinv);
    var zi = modular::Num { .. }; var z2 = modular::Num { .. }; var z3 = modular::Num { .. };
    var nx = modular::Num { .. }; var ny = modular::Num { .. }; var next_zinv = modular::Num { .. };
    var k: i64 = count - 1;
    while k >= 0 {
        if k > 0 { p256_mul(zinv, zprod[k - 1], zi); } else { zi = zinv; }
        p256_mul(zinv, pts[k].z, next_zinv);
        zinv = next_zinv;
        p256_mul(zi, zi, z2);
        p256_mul(z2, zi, z3);
        p256_mul(pts[k].x, z2, nx);
        p256_mul(pts[k].y, z3, ny);
        pts[k].x = nx;
        pts[k].y = ny;
        pts[k].z = one;
        k -= 1;
    }
    return true;
}

// Precompute 2x4-bit fixed-base comb (30 affine points) for a trusted CA public key.
fn init_verify_comb(key: const PublicKey&, out: VerifyComb&) -> bool {
    out = VerifyComb { .. };
    if !key.active { return false; }
    let f = prime();
    var base: Point[8] = [Point { .. }; 8];
    base[0] = key.point;
    for k in 1..8 {
        var cur = base[k - 1];
        for _ in 32 { double_point_in(cur); }
        base[k] = cur;
    }
    if !batch_affine_points(base[1..8], 7, f.one) { return false; }
    var pts: Point[30] = [Point { .. }; 30];
    // Comb 0: bits {0, 64, 128, 192} -> base[0, 2, 4, 6]
    pts[0] = base[0]; pts[1] = base[2]; pts[3] = base[4]; pts[7] = base[6];
    for m in 1..16 {
        let lo = m & (0 - m);
        if lo != m {
            var acc = pts[(m ^ lo) - 1];
            plus_affine_in(acc, pts[lo - 1]);
            pts[m - 1] = acc;
        }
    }
    // Comb 1: bits {32, 96, 160, 224} -> base[1, 3, 5, 7]
    pts[15] = base[1]; pts[16] = base[3]; pts[18] = base[5]; pts[22] = base[7];
    for m in 1..16 {
        let lo = m & (0 - m);
        if lo != m {
            var acc = pts[15 + (m ^ lo) - 1];
            plus_affine_in(acc, pts[15 + lo - 1]);
            pts[15 + m - 1] = acc;
        }
    }
    if !batch_affine_points(pts[..], 30, f.one) { return false; }
    for i in 15 {
        out.c0x[i] = pts[i].x;
        out.c0y[i] = pts[i].y;
        out.c1x[i] = pts[15 + i].x;
        out.c1y[i] = pts[15 + i].y;
    }
    out.active = true;
    return true;
}

inline fn num_bit(a: const modular::Num&, pos: i64) -> i64 {
    return ((a.w[(pos >> 5) & 7] >> (pos & 31)) & 1) as i64;
}

// Fast P-256 verification against a precomputed fixed-base comb (32 doublings + ~120 mixed adds).
fn verify_ecdsa_comb(comb: const VerifyComb&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if !comb.active { return 1; }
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
    var sinv = modular::Num { .. };
    mod_inverse_public(n.modulus, s, sinv);
    var w = modular::Num { .. };
    modular::mul_into(n, sinv, n.r2, w);
    var a = modular::Num { .. }; var b = modular::Num { .. };
    modular::mul_into(n, w, z, a);
    modular::mul_into(n, w, r, b);
    let f = prime();
    var sum = Point { .. };
    var pt = Point { z: f.one };
    var bit: i64 = 31;
    while bit >= 0 {
        if !p256_zero(sum.z) { double_point_in(sum); }
        let m1 = num_bit(b, bit + 32) | (num_bit(b, bit + 96) << 1) | (num_bit(b, bit + 160) << 2) | (num_bit(b, bit + 224) << 3);
        if m1 != 0 {
            pt.x = comb.c1x[m1 - 1];
            pt.y = comb.c1y[m1 - 1];
            plus_affine_in(sum, pt);
        }
        let m0 = num_bit(b, bit) | (num_bit(b, bit + 64) << 1) | (num_bit(b, bit + 128) << 2) | (num_bit(b, bit + 192) << 3);
        if m0 != 0 {
            pt.x = comb.c0x[m0 - 1];
            pt.y = comb.c0y[m0 - 1];
            plus_affine_in(sum, pt);
        }
        bit -= 1;
    }
    for row in 64 {
        let digit = ((a.w[row >> 3] >> ((row & 7) << 2)) & 15) as i64;
        if digit != 0 {
            generator_digit_public_into(f, row, digit, false, pt);
            plus_affine_in(sum, pt);
        }
    }
    if p256_zero(sum.z) { return 4; }
    var sz2 = modular::Num { .. }; var sz2_inv = modular::Num { .. }; var xm = modular::Num { .. }; var x = modular::Num { .. };
    p256_mul(sum.z, sum.z, sz2);
    mod_inverse_public(f.modulus, sz2, sz2_inv);
    p256_mul(sum.x, sz2_inv, xm);
    p256_mul(xm, f.r2, x);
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

inline fn generator_digit_into(f: const modular::Field&, row: i64, digit: u64, q: Point&) {
    q = Point { z: f.one };
    for column in 15 {
        let offset = window_offset(row,column);
        let different = digit ^ ((column + 1) as u64);
        let mask = (((different + 15) >> 4) ^ 1) * modular::MASK;
        for j in 8 {
            q.x.w[j] |= (p256_table::LIMBS[offset+j] as u64) & mask;
            q.y.w[j] |= (p256_table::LIMBS[offset+8+j] as u64) & mask;
        }
    }
}

inline fn select_point_in(dst: Point&, src: const Point&, mask: u64) {
    for j in 8 {
        dst.x.w[j] ^= (dst.x.w[j] ^ src.x.w[j]) & mask;
        dst.y.w[j] ^= (dst.y.w[j] ^ src.y.w[j]) & mask;
        dst.z.w[j] ^= (dst.z.w[j] ^ src.z.w[j]) & mask;
    }
}

fn times_base(f: const modular::Field&, scalar: modular::Num) -> Point {
    var p = Point { .. };
    var q = Point { .. };
    var sum = Point { .. };
    var cand = Point { .. };
    var zz = modular::Num { .. }; var zzz = modular::Num { .. };
    var u2 = modular::Num { .. }; var s2 = modular::Num { .. };
    var h = modular::Num { .. }; var r = modular::Num { .. };
    var populated: u64 = 0;
    for row in 64 {
        let digit = (scalar.w[row >> 3] >> ((row & 7) << 2)) & 15;
        generator_digit_into(f, row, digit, q);
        // For a canonical scalar below the group order, any nonzero
        // lower prefix and next nonzero term are distinct and their sum
        // is below the order. Select the identity cases without branching.
        p256_mul(p.z, p.z, zz);
        p256_mul(q.x, zz, u2);
        p256_sub(u2, p.x, h);
        p256_mul(p.z, zz, zzz);
        p256_mul(q.y, zzz, s2);
        p256_sub(s2, p.y, r);
        sum = p;
        mixed_sum_in(sum, h, r);
        let present = ((digit+15) >> 4) * modular::MASK;
        cand = q;
        select_point_in(cand, sum, populated);
        select_point_in(p, cand, present);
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
fn init_signing_key(key: SigningKey&, secret: const u8[:], point: const u8[:]) -> bool {
    key = SigningKey { .. };
    if secret.len != 32 || point.len != 65 { return false; }
    let n = order(); let d = modular::load(secret);
    if modular::zero(d, 8) || modular::cmp(d, n.modulus, 8) >= 0 { return false; }
    var pk = PublicKey { .. }; if init(pk, point) != 0 { return false; }
    let f = prime(); let pub = times_base(f, d);
    var zz = modular::Num { .. }; var zzz = modular::Num { .. };
    var px = modular::Num { .. }; var py = modular::Num { .. };
    p256_mul(pub.z, pub.z, zz);
    p256_mul(pk.point.x, zz, px);
    p256_mul(zz, pub.z, zzz);
    p256_mul(pk.point.y, zzz, py);
    if modular::cmp(pub.x, px, 8) != 0 || modular::cmp(pub.y, py, 8) != 0 { return false; }
    for i in 32 { key.secret[i] = secret[i]; }
    key.d = d;
    key.active = true;
    return true;
}

fn sign_p256_key_drbg(key: const SigningKey&, message: const u8[:], skip: i64, out: u8[>..]&) -> bool {
    if !key.active { return false; }
    let n = order(); let f = prime();
    let digest = digest_sha2::sha256(message); let z = reduce_order(n, modular::load(digest[..]));
    var input: u8[97] = [0; 97]; modular::store(z, input[65..97]);
    var v:     u8[32] = [1; 32]; var k: u8[32] = [0; 32];
    for i in 32 { input[33 + i] = key.secret[i]; }
    for step in 2 {
        for i in 32 { input[i] = v[i]; }
        input[32] = step as! u8; k = mac256(k[..], input[..]); v = mac256(k[..], v[..]);
    }
    for attempt in 16 {
        v = mac256(k[..], v[..]); let nonce = modular::load(v[..]);
        if attempt >= skip && !modular::zero(nonce, 8) && modular::cmp(nonce, n.modulus, 8) < 0 {
            let p = times_base(f, nonce);
            var pz2 = modular::Num { .. }; var pz2_inv = modular::Num { .. }; var xm = modular::Num { .. };
            p256_mul(p.z, p.z, pz2);
            prime_inverse_into(pz2, pz2_inv);
            p256_mul(p.x, pz2_inv, xm);
            let x = modular::leave(f, xm);
            let r = reduce_order(n, x);
            let rd = modular::mul(n, modular::enter(n, r), key.d);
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

fn sign_p256_key(key: const SigningKey&, message: const u8[:], out: u8[>..]&) -> bool {
    return sign_p256_key_drbg(key, message, 0, out);
}

fn sign_p256(secret: const u8[:], point: const u8[:], message: const u8[:], out: u8[>..]&) -> bool {
    return sign_p256_drbg(secret, point, message, 0, out);
}
fn sign_p256_drbg(secret: const u8[:], point: const u8[:], message: const u8[:], skip: i64, out: u8[>..]&) -> bool {
    var key = SigningKey { .. };
    if !init_signing_key(key, secret, point) { return false; }
    return sign_p256_key_drbg(key, message, skip, out);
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
