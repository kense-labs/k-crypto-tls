namespace crypto_tls;

import std;
import net;
import .internal.crypto_x509;
import .internal.crypto_ecdsa;
import os;
import time;

// SHA-512 constants use the fractional roots of consecutive primes.
let K512: u64[80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817];

inline fn ld_be64(b: const u8[:], o: i64) -> u64 {
    return ((b[o] as u64) << 56) | ((b[o + 1] as u64) << 48) | ((b[o + 2] as u64) << 40) | ((b[o + 3] as u64) << 32)
         | ((b[o + 4] as u64) << 24) | ((b[o + 5] as u64) << 16) | ((b[o + 6] as u64) << 8) | (b[o + 7] as u64);
}

inline fn sha512_block(h: u64[8]&, blk_in: const u8[:]) {
    let blk = blk_in[0..128];
    var w: u64[80] = [0; 80];
    for i in 16 { w[i] = ld_be64(blk, i * 8); }
    for i in 16..80 {
        let x = w[i - 15]; let y = w[i - 2];
        w[i] = w[i - 16] + (rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7)) + w[i - 7] + (rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6));
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for i in 80 {
        let t = hh + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ ((~e) & g)) + K512[i] + w[i];
        let u = (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t; d = c; c = b; b = a; a = t + u;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

fn sha512(data: const u8[:]) -> u8[64] {
    var h: u64[8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
       0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
    var pos: i64 = 0;
    let n = data.len;
    while pos >= 0 && pos + 128 <= n { sha512_block(h, data[pos..pos + 128]); pos += 128; }
    var buf: u8[128] = [0; 128];
    let rem = n - pos;
    if pos >= 0 && pos < n {
        let src = data[pos..n];
        for i in rem { buf[i & 127] = src[i]; }
    }
    buf[rem & 127] = 128;
    if rem >= 112 {
        sha512_block(h, buf[..]);
        for i in 128 { buf[i] = 0; }
    }
    let bits = (n as u64) << 3;
    for j in 8 { buf[120 + j] = ((bits >> ((7 - j) << 3)) & 255) as! u8; }
    sha512_block(h, buf[..]);
    var out: u8[64] = [0; 64];
    for i in 8 {
        let v = h[i];
        out[i * 8] = (v >> 56) as! u8; out[i * 8 + 1] = ((v >> 48) & 255) as! u8;
        out[i * 8 + 2] = ((v >> 40) & 255) as! u8; out[i * 8 + 3] = ((v >> 32) & 255) as! u8;
        out[i * 8 + 4] = ((v >> 24) & 255) as! u8; out[i * 8 + 5] = ((v >> 16) & 255) as! u8;
        out[i * 8 + 6] = ((v >> 8) & 255) as! u8; out[i * 8 + 7] = (v & 255) as! u8;
    }
    return out;
}

struct Field { a: i64[10] = [0; 10] }
struct Point { x: Field, y: Field, z: Field, t: Field }
let ZERO = Field { .. };
let ONE = Field { a: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
let D = Field { a: [56195235, 13857412, 51736253, 6949390, 114729, 24766616, 60832955, 30306712, 48412415, 21499315] };
let D2 = Field { a: [45281625, 27714825, 36363642, 13898781, 229458, 15978800, 54557047, 27058993, 29715967, 9444199] };
let SQRT_M1 = Field { a: [34513072, 25610706, 9377949, 3500415, 12389472, 33281959, 41962654, 31548777, 326685, 11406482] };
let BASE_PT = Point {
    x: Field { a: [52811034, 25909283, 16144682, 17082669, 27570973, 30858332, 40966398, 8378388, 20764389, 8758491] },
    y: Field { a: [40265304, 26843545, 13421772, 20132659, 26843545, 6710886, 53687091, 13421772, 40265318, 26843545] },
    z: Field { a: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0] },
    t: Field { a: [28827043, 27438313, 39759291, 244362, 8635006, 11264893, 19351346, 13413597, 16611511, 27139452] },
};
let ORDER: u8[32] = [237, 211, 245, 92, 26, 99, 18, 88, 214, 156, 247, 162, 222, 249, 222, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16];

inline fn fe_carry(
    h0_in: i64, h1_in: i64, h2_in: i64, h3_in: i64, h4_in: i64,
    h5_in: i64, h6_in: i64, h7_in: i64, h8_in: i64, h9_in: i64,
) -> Field {
    var h0 = h0_in; var h1 = h1_in; var h2 = h2_in; var h3 = h3_in; var h4 = h4_in;
    var h5 = h5_in; var h6 = h6_in; var h7 = h7_in; var h8 = h8_in; var h9 = h9_in;
    var c: i64 = 0;
    c = (h0 + (1 << 25)) >> 26; h1 += c; h0 -= c << 26;
    c = (h4 + (1 << 25)) >> 26; h5 += c; h4 -= c << 26;
    c = (h1 + (1 << 24)) >> 25; h2 += c; h1 -= c << 25;
    c = (h5 + (1 << 24)) >> 25; h6 += c; h5 -= c << 25;
    c = (h2 + (1 << 25)) >> 26; h3 += c; h2 -= c << 26;
    c = (h6 + (1 << 25)) >> 26; h7 += c; h6 -= c << 26;
    c = (h3 + (1 << 24)) >> 25; h4 += c; h3 -= c << 25;
    c = (h7 + (1 << 24)) >> 25; h8 += c; h7 -= c << 25;
    c = (h4 + (1 << 25)) >> 26; h5 += c; h4 -= c << 26;
    c = (h8 + (1 << 25)) >> 26; h9 += c; h8 -= c << 26;
    c = (h9 + (1 << 24)) >> 25; h0 += c * 19; h9 -= c << 25;
    c = (h0 + (1 << 25)) >> 26; h1 += c; h0 -= c << 26;
    return Field { a: [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9] };
}

inline fn fe_canonical(v: Field) -> Field {
    let t = fe_carry(v.a[0], v.a[1], v.a[2], v.a[3], v.a[4], v.a[5], v.a[6], v.a[7], v.a[8], v.a[9]);
    var h0 = t.a[0]; var h1 = t.a[1]; var h2 = t.a[2]; var h3 = t.a[3]; var h4 = t.a[4];
    var h5 = t.a[5]; var h6 = t.a[6]; var h7 = t.a[7]; var h8 = t.a[8]; var h9 = t.a[9];
    var q = (19 * h9 + (1 << 24)) >> 25;
    q = (h0 + q) >> 26; q = (h1 + q) >> 25; q = (h2 + q) >> 26; q = (h3 + q) >> 25;
    q = (h4 + q) >> 26; q = (h5 + q) >> 25; q = (h6 + q) >> 26; q = (h7 + q) >> 25;
    q = (h8 + q) >> 26; q = (h9 + q) >> 25;
    h0 += 19 * q;
    var c = h0 >> 26; h1 += c; h0 &= 0x3ffffff;
    c = h1 >> 25; h2 += c; h1 &= 0x1ffffff;
    c = h2 >> 26; h3 += c; h2 &= 0x3ffffff;
    c = h3 >> 25; h4 += c; h3 &= 0x1ffffff;
    c = h4 >> 26; h5 += c; h4 &= 0x3ffffff;
    c = h5 >> 25; h6 += c; h5 &= 0x1ffffff;
    c = h6 >> 26; h7 += c; h6 &= 0x3ffffff;
    c = h7 >> 25; h8 += c; h7 &= 0x1ffffff;
    c = h8 >> 26; h9 += c; h8 &= 0x3ffffff;
    h9 &= 0x1ffffff;
    var g0 = h0 + 19; c = g0 >> 26; g0 &= 0x3ffffff;
    var g1 = h1 + c; c = g1 >> 25; g1 &= 0x1ffffff;
    var g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    var g3 = h3 + c; c = g3 >> 25; g3 &= 0x1ffffff;
    var g4 = h4 + c; c = g4 >> 26; g4 &= 0x3ffffff;
    var g5 = h5 + c; c = g5 >> 25; g5 &= 0x1ffffff;
    var g6 = h6 + c; c = g6 >> 26; g6 &= 0x3ffffff;
    var g7 = h7 + c; c = g7 >> 25; g7 &= 0x1ffffff;
    var g8 = h8 + c; c = g8 >> 26; g8 &= 0x3ffffff;
    let g9 = h9 + c;
    if g9 >= (1 << 25) { return Field { a: [g0, g1, g2, g3, g4, g5, g6, g7, g8, g9 & 0x1ffffff] }; }
    return Field { a: [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9] };
}

inline fn plus(a: Field, b: Field) -> Field {
    return Field { a: [
        a.a[0] + b.a[0], a.a[1] + b.a[1], a.a[2] + b.a[2], a.a[3] + b.a[3], a.a[4] + b.a[4],
        a.a[5] + b.a[5], a.a[6] + b.a[6], a.a[7] + b.a[7], a.a[8] + b.a[8], a.a[9] + b.a[9],
    ] };
}

inline fn sub(a: Field, b: Field) -> Field {
    return Field { a: [
        a.a[0] - b.a[0], a.a[1] - b.a[1], a.a[2] - b.a[2], a.a[3] - b.a[3], a.a[4] - b.a[4],
        a.a[5] - b.a[5], a.a[6] - b.a[6], a.a[7] - b.a[7], a.a[8] - b.a[8], a.a[9] - b.a[9],
    ] };
}

inline fn mul(a: Field, b: Field) -> Field {
    let f0 = a.a[0]; let f1 = a.a[1]; let f2 = a.a[2]; let f3 = a.a[3]; let f4 = a.a[4];
    let f5 = a.a[5]; let f6 = a.a[6]; let f7 = a.a[7]; let f8 = a.a[8]; let f9 = a.a[9];
    let g0 = b.a[0]; let g1 = b.a[1]; let g2 = b.a[2]; let g3 = b.a[3]; let g4 = b.a[4];
    let g5 = b.a[5]; let g6 = b.a[6]; let g7 = b.a[7]; let g8 = b.a[8]; let g9 = b.a[9];
    let g1_19 = 19 * g1; let g2_19 = 19 * g2; let g3_19 = 19 * g3; let g4_19 = 19 * g4;
    let g5_19 = 19 * g5; let g6_19 = 19 * g6; let g7_19 = 19 * g7; let g8_19 = 19 * g8; let g9_19 = 19 * g9;
    let f1_2 = 2 * f1; let f3_2 = 2 * f3; let f5_2 = 2 * f5; let f7_2 = 2 * f7; let f9_2 = 2 * f9;
    let h0 = f0 * g0 + f1_2 * g9_19 + f2 * g8_19 + f3_2 * g7_19 + f4 * g6_19 + f5_2 * g5_19 + f6 * g4_19 + f7_2 * g3_19 + f8 * g2_19 + f9_2 * g1_19;
    let h1 = f0 * g1 + f1 * g0 + f2 * g9_19 + f3 * g8_19 + f4 * g7_19 + f5 * g6_19 + f6 * g5_19 + f7 * g4_19 + f8 * g3_19 + f9 * g2_19;
    let h2 = f0 * g2 + f1_2 * g1 + f2 * g0 + f3_2 * g9_19 + f4 * g8_19 + f5_2 * g7_19 + f6 * g6_19 + f7_2 * g5_19 + f8 * g4_19 + f9_2 * g3_19;
    let h3 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g9_19 + f5 * g8_19 + f6 * g7_19 + f7 * g6_19 + f8 * g5_19 + f9 * g4_19;
    let h4 = f0 * g4 + f1_2 * g3 + f2 * g2 + f3_2 * g1 + f4 * g0 + f5_2 * g9_19 + f6 * g8_19 + f7_2 * g7_19 + f8 * g6_19 + f9_2 * g5_19;
    let h5 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g9_19 + f7 * g8_19 + f8 * g7_19 + f9 * g6_19;
    let h6 = f0 * g6 + f1_2 * g5 + f2 * g4 + f3_2 * g3 + f4 * g2 + f5_2 * g1 + f6 * g0 + f7_2 * g9_19 + f8 * g8_19 + f9_2 * g7_19;
    let h7 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g9_19 + f9 * g8_19;
    let h8 = f0 * g8 + f1_2 * g7 + f2 * g6 + f3_2 * g5 + f4 * g4 + f5_2 * g3 + f6 * g2 + f7_2 * g1 + f8 * g0 + f9_2 * g9_19;
    let h9 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0;
    return fe_carry(h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

inline fn sq(a: Field) -> Field {
    let f0 = a.a[0]; let f1 = a.a[1]; let f2 = a.a[2]; let f3 = a.a[3]; let f4 = a.a[4];
    let f5 = a.a[5]; let f6 = a.a[6]; let f7 = a.a[7]; let f8 = a.a[8]; let f9 = a.a[9];
    let f0_2 = 2 * f0; let f1_2 = 2 * f1; let f2_2 = 2 * f2; let f3_2 = 2 * f3; let f4_2 = 2 * f4;
    let f5_2 = 2 * f5; let f6_2 = 2 * f6; let f7_2 = 2 * f7;
    let f5_38 = 38 * f5; let f6_19 = 19 * f6; let f7_38 = 38 * f7; let f8_19 = 19 * f8; let f9_38 = 38 * f9;
    let h0 = f0 * f0 + f1_2 * f9_38 + f2_2 * f8_19 + f3_2 * f7_38 + f4_2 * f6_19 + f5 * f5_38;
    let h1 = f0_2 * f1 + f2 * f9_38 + f3_2 * f8_19 + f4 * f7_38 + f5_2 * f6_19;
    let h2 = f0_2 * f2 + f1_2 * f1 + f3_2 * f9_38 + f4_2 * f8_19 + f5_2 * f7_38 + f6 * f6_19;
    let h3 = f0_2 * f3 + f1_2 * f2 + f4 * f9_38 + f5_2 * f8_19 + f6 * f7_38;
    let h4 = f0_2 * f4 + f1_2 * f3_2 + f2 * f2 + f5_2 * f9_38 + f6_2 * f8_19 + f7 * f7_38;
    let h5 = f0_2 * f5 + f1_2 * f4 + f2_2 * f3 + f6 * f9_38 + f7_2 * f8_19;
    let h6 = f0_2 * f6 + f1_2 * f5_2 + f2_2 * f4 + f3_2 * f3 + f7_2 * f9_38 + f8 * f8_19;
    let h7 = f0_2 * f7 + f1_2 * f6 + f2_2 * f5 + f3_2 * f4 + f8 * f9_38;
    let h8 = f0_2 * f8 + f1_2 * f7_2 + f2_2 * f6 + f3_2 * f5_2 + f4 * f4 + f9 * f9_38;
    let h9 = f0_2 * f9 + f1_2 * f8 + f2_2 * f7 + f3_2 * f6 + f4_2 * f5;
    return fe_carry(h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

inline fn equal(a: Field, b: Field) -> bool {
    let d = fe_canonical(sub(a, b));
    var nz: i64 = 0; for i in 10 { nz |= d.a[i]; } return nz == 0;
}

fn pow22523(z: Field) -> Field {
    var t0 = sq(z);
    var t1 = sq(t0); t1 = sq(t1);
    t1 = mul(z, t1);
    t0 = mul(t0, t1);
    t0 = sq(t0);
    t0 = mul(t1, t0);
    t1 = sq(t0); for i in 4 { t1 = sq(t1); }
    t0 = mul(t1, t0);
    t1 = sq(t0); for i in 9 { t1 = sq(t1); }
    t1 = mul(t1, t0);
    var t2 = sq(t1); for i in 19 { t2 = sq(t2); }
    t1 = mul(t2, t1);
    t1 = sq(t1); for i in 9 { t1 = sq(t1); }
    t0 = mul(t1, t0);
    t1 = sq(t0); for i in 49 { t1 = sq(t1); }
    t1 = mul(t1, t0);
    t2 = sq(t1); for i in 99 { t2 = sq(t2); }
    t1 = mul(t2, t1);
    t1 = sq(t1); for i in 49 { t1 = sq(t1); }
    t0 = mul(t1, t0);
    t0 = sq(t0); t0 = sq(t0);
    return mul(t0, z);
}

inline fn identity() -> Point { return Point { ZERO, ONE, ONE, ZERO }; }

inline fn ld_u64_le(b: const u8[:], o: i64) -> u64 {
    return (b[o] as u64) | ((b[o + 1] as u64) << 8) | ((b[o + 2] as u64) << 16) | ((b[o + 3] as u64) << 24)
         | ((b[o + 4] as u64) << 32) | ((b[o + 5] as u64) << 40) | ((b[o + 6] as u64) << 48) | ((b[o + 7] as u64) << 56);
}

fn unpack(s: const u8[:]) -> Point, bool {
    if s.len != 32 { return identity(), false; }
    let b = s[0..32];
    let q0 = ld_u64_le(b, 0); let q1 = ld_u64_le(b, 8); let q2 = ld_u64_le(b, 16);
    let q3 = ld_u64_le(b, 24) & 0x7fffffffffffffff;
    let y = Field { a: [
        (q0 & 0x3ffffff) as i64,
        ((q0 >> 26) & 0x1ffffff) as i64,
        (((q0 >> 51) | (q1 << 13)) & 0x3ffffff) as i64,
        ((q1 >> 13) & 0x1ffffff) as i64,
        ((q1 >> 38) & 0x3ffffff) as i64,
        (q2 & 0x1ffffff) as i64,
        ((q2 >> 25) & 0x3ffffff) as i64,
        (((q2 >> 51) | (q3 << 13)) & 0x1ffffff) as i64,
        ((q3 >> 12) & 0x3ffffff) as i64,
        ((q3 >> 38) & 0x1ffffff) as i64,
    ] };
    let yc = fe_canonical(y);
    var bad_y = false; for i in 10 { if y.a[i] != yc.a[i] { bad_y = true; } }
    if bad_y { return identity(), false; }
    let yy = sq(y);
    let u = sub(yy, ONE);
    let v = plus(mul(D, yy), ONE);
    let v3 = mul(sq(v), v);
    let v7 = mul(sq(v3), v);
    var x = mul(mul(u, v3), pow22523(mul(u, v7)));
    let vx2 = mul(v, sq(x));
    if !equal(vx2, u) { x = mul(x, SQRT_M1); }
    let vx2b = mul(v, sq(x));
    let sign = (b[31] >> 7) as i64;
    let xc = fe_canonical(x);
    if !equal(vx2b, u) || (sign == 1 && equal(xc, ZERO)) { return identity(), false; }
    if (xc.a[0] & 1) != sign { x = sub(ZERO, xc); } else { x = xc; }
    return Point { x, y, ONE, mul(x, y) }, true;
}

inline fn double_point(p: Point) -> Point {
    let a = sq(p.x); let b = sq(p.y); let c = sq(p.z); let c2 = plus(c, c);
    let d = sub(ZERO, a);
    let e = sub(sub(sq(plus(p.x, p.y)), a), b);
    let g = plus(d, b);
    let f = sub(g, c2);
    let h = sub(d, b);
    return Point { mul(e, f), mul(g, h), mul(f, g), mul(e, h) };
}

inline fn add_point(p: Point, q: Point) -> Point {
    let a = mul(sub(p.y, p.x), sub(q.y, q.x)); let b = mul(plus(p.y, p.x), plus(q.y, q.x));
    let c = mul(D2, mul(p.t, q.t)); let z = mul(p.z, q.z); let d = plus(z, z);
    let e = sub(b, a); let f = sub(d, c); let g = plus(d, c); let h = plus(b, a);
    return Point { mul(e, f), mul(g, h), mul(f, g), mul(e, h) };
}

fn scale(p: Point, s: const u8[:]) -> Point {
    var r = identity();
    var started = false;
    var i = s.len;
    while i > 0 {
        i -= 1;
        let byte = s[i];
        var bit: i64 = 8;
        while bit > 0 {
            bit -= 1;
            if started { r = double_point(r); }
            if ((byte >> bit) & 1) != 0 {
                if started { r = add_point(r, p); } else { r = p; started = true; }
            }
        }
    }
    return r;
}

inline fn same(p: Point, q: Point) -> bool {
    return equal(mul(p.x, q.z), mul(p.z, q.x)) && equal(mul(p.y, q.z), mul(p.z, q.y));
}

inline fn canonical(s: const u8[:]) -> bool {
    let b = s[0..32];
    for j in 32 { let k = 31 - j; if b[k] != ORDER[k] { return b[k] < ORDER[k]; } } return false;
}

fn verify_signature(key: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    if sig.len != 64 || key.len != 32 || !canonical(sig[32..]) { return false; }
    let a, valid = unpack(key); if !valid || same(a, identity()) || !same(scale(a, ORDER), identity()) { return false; }
    let r, ok = unpack(sig[..32]); if !ok { return false; }
    let base = BASE_PT;
    var input = str(sig[..32]); input.append(key); input.append(msg);
    let h = sha512(input);
    return same(scale(base, sig[32..]), add_point(r, scale(a, h)));
}

inline fn fe_from_bytes(b: const u8[:]) -> Field {
    let q0 = ld_u64_le(b, 0); let q1 = ld_u64_le(b, 8); let q2 = ld_u64_le(b, 16);
    let q3 = ld_u64_le(b, 24) & 0x7fffffffffffffff;
    return Field { a: [
        (q0 & 0x3ffffff) as i64,
        ((q0 >> 26) & 0x1ffffff) as i64,
        (((q0 >> 51) | (q1 << 13)) & 0x3ffffff) as i64,
        ((q1 >> 13) & 0x1ffffff) as i64,
        ((q1 >> 38) & 0x3ffffff) as i64,
        (q2 & 0x1ffffff) as i64,
        ((q2 >> 25) & 0x3ffffff) as i64,
        (((q2 >> 51) | (q3 << 13)) & 0x1ffffff) as i64,
        ((q3 >> 12) & 0x3ffffff) as i64,
        ((q3 >> 38) & 0x1ffffff) as i64,
    ] };
}

inline fn fe_to_bytes(v: Field) -> u8[32] {
    let c = fe_canonical(v);
    let q0 = (c.a[0] as u64) | ((c.a[1] as u64) << 26) | ((c.a[2] as u64) << 51);
    let q1 = ((c.a[2] as u64) >> 13) | ((c.a[3] as u64) << 13) | ((c.a[4] as u64) << 38);
    let q2 = (c.a[5] as u64) | ((c.a[6] as u64) << 25) | ((c.a[7] as u64) << 51);
    let q3 = ((c.a[7] as u64) >> 13) | ((c.a[8] as u64) << 12) | ((c.a[9] as u64) << 38);
    var out: u8[32] = [0; 32];
    let qs: u64[4] = [q0, q1, q2, q3];
    for i in 4 {
        let w = qs[i];
        out[i * 8] = (w & 255) as! u8; out[i * 8 + 1] = ((w >> 8) & 255) as! u8;
        out[i * 8 + 2] = ((w >> 16) & 255) as! u8; out[i * 8 + 3] = ((w >> 24) & 255) as! u8;
        out[i * 8 + 4] = ((w >> 32) & 255) as! u8; out[i * 8 + 5] = ((w >> 40) & 255) as! u8;
        out[i * 8 + 6] = ((w >> 48) & 255) as! u8; out[i * 8 + 7] = (w >> 56) as! u8;
    }
    return out;
}

inline fn fe_inv(z: Field) -> Field {
    let t = pow22523(z);
    let t8 = sq(sq(sq(t)));
    let z3 = mul(sq(z), z);
    return mul(t8, z3);
}

struct Span { pos: i64 = 0, first: i64 = 0, end: i64 = 0 }
fn tlv(s: const u8[:], parent: Span&, tag: u8, out: Span&) -> bool {
    let i = parent.pos; if i < 0 || parent.end > s.len || i + 2 > parent.end || s[i] != tag { return false; }
    var n = s[i + 1] as i64; var start = i + 2;
    if n >= 128 {
        let count = n - 128; if count == 0 || count > 3 || start + count > parent.end || s[start] == 0 { return false; }
        n = 0; for j in count { n = n * 256 + s[start + j]; } if n < 128 { return false; } start += count; }
    if start + n > parent.end { return false; }
    out = Span { start, start, start + n }; parent.pos = start + n; return true;
}
fn algorithm(s: const u8[:], parent: Span&) -> bool {
    var a = Span { .. }; let oid: u8[5] = [6, 3, 43, 101, 112];
    return tlv(s, parent, 48, a) && s[a.first..a.end] == oid[..];
}
fn utc(s: const u8[:], v: Span&) -> i64 {
    var t = Span { .. }; if !tlv(s, v, 23, t) || t.end - t.first != 13 || s[t.end - 1] != 'Z' { return -1; }
    let digits = s[t.first..t.end - 1]; var x = 0;
    for c in digits { if c < '0' || c > '9' { return -1; } x = x * 10 + c - 48; }
    return x + (if x < 500000000000 { 20000000000000 } else { 19000000000000 });
}
fn san(s: const u8[:], t: Span&, host: const u8[:]) -> bool {
    var ext = Span { .. }; var list = Span { .. }; var item = Span { .. }; var oid = Span { .. }; var value = Span { .. }; var names = Span { .. }; var dns = Span { .. };
    let san_id: u8[3] = [85, 29, 17];
    if !tlv(s, t, 163, ext) || !tlv(s, ext, 48, list) || !tlv(s, list, 48, item) || !tlv(s, item, 6, oid) || s[oid.first..oid.end] != san_id[..] { return false; }
    if !tlv(s, item, 4, value) || !tlv(s, value, 48, names) || !tlv(s, names, 130, dns) { return false; }
    if t.pos != t.end || ext.pos != ext.end || list.pos != list.end || item.pos != item.end || value.pos != value.end || names.pos != names.end { return false; }
    return s[dns.first..dns.end] == host;
}
fn validate_chain(s: const u8[:], root_key: const u8[:], host: const u8[:], now: i64, out: u8[:]) -> bool {
    if out.len != 32 || host.len == 0 || host.len > 253 { return false; }
    for c in host { if !((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 46) { return false; } }
    var doc = Span { 0, 0, s.len }; var outer = Span { .. }; var t = Span { .. }; var sig = Span { .. };
    if !tlv(s, doc, 48, outer) || doc.pos != doc.end { return false; }
    let start = outer.pos;
    if !tlv(s, outer, 48, t) || !algorithm(s, outer) || !tlv(s, outer, 3, sig) || outer.pos != outer.end || sig.end - sig.first != 65 || s[sig.first] != 0 { return false; }
    var version = Span { .. }; var serial = Span { .. }; var issuer = Span { .. }; var validity = Span { .. }; var subject = Span { .. }; var spki = Span { .. }; var key = Span { .. };
    let v3: u8[3] = [2, 1, 2];
    if !tlv(s, t, 160, version) || s[version.first..version.end] != v3[..] || !tlv(s, t, 2, serial) || serial.end == serial.first || !algorithm(s, t) { return false; }
    if !tlv(s, t, 48, issuer) || !tlv(s, t, 48, validity) || !tlv(s, t, 48, subject) || !tlv(s, t, 48, spki) { return false; }
    let before = utc(s, validity); let after = utc(s, validity);
    if before < 0 || validity.pos != validity.end || now < before || now > after { return false; }
    if !algorithm(s, spki) || !tlv(s, spki, 3, key) || key.end - key.first != 33 || s[key.first] != 0 || spki.pos != spki.end { return false; }
    if !san(s, t, host) || !verify_signature(root_key, s[start..t.end], s[sig.first + 1..sig.end]) { return false; }
    for i in 32 { out[i] = s[key.first + 1 + i]; } return true;
}

let HEX_DIGITS: u8[16] = [48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102];

struct Sha256 {
    h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ],
    buf:         u8[64] = [0; 64],
    buf_len:     i64    = 0,
    total_bytes: u64    = 0,
}

inline fn sha256_init() -> Sha256 {
    return Sha256 { .. };
}

inline fn load_be32(b: const u8[:], o: i64) -> u32 {
    return ((b[o] as u32) << 24) | ((b[o + 1] as u32) << 16) | ((b[o + 2] as u32) << 8) | (b[o + 3] as u32);
}

inline fn sha256_compress(st: Sha256&, blk: const u8[:]) {
    let b0 = blk[0..64];
    var w0:  u32 = load_be32(b0, 0);  var w1: u32 = load_be32(b0, 4);
    var w2:  u32 = load_be32(b0, 8);  var w3: u32 = load_be32(b0, 12);
    var w4:  u32 = load_be32(b0, 16); var w5: u32 = load_be32(b0, 20);
    var w6:  u32 = load_be32(b0, 24); var w7: u32 = load_be32(b0, 28);
    var w8:  u32 = load_be32(b0, 32); var w9: u32 = load_be32(b0, 36);
    var w10: u32 = load_be32(b0, 40); var w11: u32 = load_be32(b0, 44);
    var w12: u32 = load_be32(b0, 48); var w13: u32 = load_be32(b0, 52);
    var w14: u32 = load_be32(b0, 56); var w15: u32 = load_be32(b0, 60);
    var a:   u32 = st.h[0]; var b: u32 = st.h[1]; var c: u32 = st.h[2]; var d: u32 = st.h[3];
    var e:   u32 = st.h[4]; var f: u32 = st.h[5]; var g: u32 = st.h[6]; var h: u32 = st.h[7];
    var t1:  u32 = 0;
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0x428a2f98 + w0; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0x71374491 + w1; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0xb5c0fbcf + w2; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0xe9b5dba5 + w3; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0x3956c25b + w4; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0x59f111f1 + w5; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0x923f82a4 + w6; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0xab1c5ed5 + w7; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0xd807aa98 + w8; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0x12835b01 + w9; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0x243185be + w10; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0x550c7dc3 + w11; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0x72be5d74 + w12; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0x80deb1fe + w13; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0x9bdc06a7 + w14; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0xc19bf174 + w15; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    w0 += (rotr(w1, 7) ^ rotr(w1, 18) ^ (w1 >> 3)) + w9 + (rotr(w14, 17) ^ rotr(w14, 19) ^ (w14 >> 10));
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0xe49b69c1 + w0; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    w1 += (rotr(w2, 7) ^ rotr(w2, 18) ^ (w2 >> 3)) + w10 + (rotr(w15, 17) ^ rotr(w15, 19) ^ (w15 >> 10));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0xefbe4786 + w1; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    w2 += (rotr(w3, 7) ^ rotr(w3, 18) ^ (w3 >> 3)) + w11 + (rotr(w0, 17) ^ rotr(w0, 19) ^ (w0 >> 10));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0x0fc19dc6 + w2; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    w3 += (rotr(w4, 7) ^ rotr(w4, 18) ^ (w4 >> 3)) + w12 + (rotr(w1, 17) ^ rotr(w1, 19) ^ (w1 >> 10));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0x240ca1cc + w3; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    w4 += (rotr(w5, 7) ^ rotr(w5, 18) ^ (w5 >> 3)) + w13 + (rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0x2de92c6f + w4; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    w5 += (rotr(w6, 7) ^ rotr(w6, 18) ^ (w6 >> 3)) + w14 + (rotr(w3, 17) ^ rotr(w3, 19) ^ (w3 >> 10));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0x4a7484aa + w5; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    w6 += (rotr(w7, 7) ^ rotr(w7, 18) ^ (w7 >> 3)) + w15 + (rotr(w4, 17) ^ rotr(w4, 19) ^ (w4 >> 10));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0x5cb0a9dc + w6; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    w7 += (rotr(w8, 7) ^ rotr(w8, 18) ^ (w8 >> 3)) + w0 + (rotr(w5, 17) ^ rotr(w5, 19) ^ (w5 >> 10));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0x76f988da + w7; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    w8 += (rotr(w9, 7) ^ rotr(w9, 18) ^ (w9 >> 3)) + w1 + (rotr(w6, 17) ^ rotr(w6, 19) ^ (w6 >> 10));
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0x983e5152 + w8; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    w9 += (rotr(w10, 7) ^ rotr(w10, 18) ^ (w10 >> 3)) + w2 + (rotr(w7, 17) ^ rotr(w7, 19) ^ (w7 >> 10));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0xa831c66d + w9; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    w10 += (rotr(w11, 7) ^ rotr(w11, 18) ^ (w11 >> 3)) + w3 + (rotr(w8, 17) ^ rotr(w8, 19) ^ (w8 >> 10));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0xb00327c8 + w10; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    w11 += (rotr(w12, 7) ^ rotr(w12, 18) ^ (w12 >> 3)) + w4 + (rotr(w9, 17) ^ rotr(w9, 19) ^ (w9 >> 10));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0xbf597fc7 + w11; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    w12 += (rotr(w13, 7) ^ rotr(w13, 18) ^ (w13 >> 3)) + w5 + (rotr(w10, 17) ^ rotr(w10, 19) ^ (w10 >> 10));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0xc6e00bf3 + w12; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    w13 += (rotr(w14, 7) ^ rotr(w14, 18) ^ (w14 >> 3)) + w6 + (rotr(w11, 17) ^ rotr(w11, 19) ^ (w11 >> 10));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0xd5a79147 + w13; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    w14 += (rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3)) + w7 + (rotr(w12, 17) ^ rotr(w12, 19) ^ (w12 >> 10));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0x06ca6351 + w14; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    w15 += (rotr(w0, 7) ^ rotr(w0, 18) ^ (w0 >> 3)) + w8 + (rotr(w13, 17) ^ rotr(w13, 19) ^ (w13 >> 10));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0x14292967 + w15; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    w0 += (rotr(w1, 7) ^ rotr(w1, 18) ^ (w1 >> 3)) + w9 + (rotr(w14, 17) ^ rotr(w14, 19) ^ (w14 >> 10));
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0x27b70a85 + w0; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    w1 += (rotr(w2, 7) ^ rotr(w2, 18) ^ (w2 >> 3)) + w10 + (rotr(w15, 17) ^ rotr(w15, 19) ^ (w15 >> 10));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0x2e1b2138 + w1; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    w2 += (rotr(w3, 7) ^ rotr(w3, 18) ^ (w3 >> 3)) + w11 + (rotr(w0, 17) ^ rotr(w0, 19) ^ (w0 >> 10));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0x4d2c6dfc + w2; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    w3 += (rotr(w4, 7) ^ rotr(w4, 18) ^ (w4 >> 3)) + w12 + (rotr(w1, 17) ^ rotr(w1, 19) ^ (w1 >> 10));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0x53380d13 + w3; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    w4 += (rotr(w5, 7) ^ rotr(w5, 18) ^ (w5 >> 3)) + w13 + (rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0x650a7354 + w4; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    w5 += (rotr(w6, 7) ^ rotr(w6, 18) ^ (w6 >> 3)) + w14 + (rotr(w3, 17) ^ rotr(w3, 19) ^ (w3 >> 10));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0x766a0abb + w5; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    w6 += (rotr(w7, 7) ^ rotr(w7, 18) ^ (w7 >> 3)) + w15 + (rotr(w4, 17) ^ rotr(w4, 19) ^ (w4 >> 10));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0x81c2c92e + w6; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    w7 += (rotr(w8, 7) ^ rotr(w8, 18) ^ (w8 >> 3)) + w0 + (rotr(w5, 17) ^ rotr(w5, 19) ^ (w5 >> 10));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0x92722c85 + w7; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    w8 += (rotr(w9, 7) ^ rotr(w9, 18) ^ (w9 >> 3)) + w1 + (rotr(w6, 17) ^ rotr(w6, 19) ^ (w6 >> 10));
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0xa2bfe8a1 + w8; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    w9 += (rotr(w10, 7) ^ rotr(w10, 18) ^ (w10 >> 3)) + w2 + (rotr(w7, 17) ^ rotr(w7, 19) ^ (w7 >> 10));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0xa81a664b + w9; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    w10 += (rotr(w11, 7) ^ rotr(w11, 18) ^ (w11 >> 3)) + w3 + (rotr(w8, 17) ^ rotr(w8, 19) ^ (w8 >> 10));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0xc24b8b70 + w10; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    w11 += (rotr(w12, 7) ^ rotr(w12, 18) ^ (w12 >> 3)) + w4 + (rotr(w9, 17) ^ rotr(w9, 19) ^ (w9 >> 10));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0xc76c51a3 + w11; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    w12 += (rotr(w13, 7) ^ rotr(w13, 18) ^ (w13 >> 3)) + w5 + (rotr(w10, 17) ^ rotr(w10, 19) ^ (w10 >> 10));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0xd192e819 + w12; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    w13 += (rotr(w14, 7) ^ rotr(w14, 18) ^ (w14 >> 3)) + w6 + (rotr(w11, 17) ^ rotr(w11, 19) ^ (w11 >> 10));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0xd6990624 + w13; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    w14 += (rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3)) + w7 + (rotr(w12, 17) ^ rotr(w12, 19) ^ (w12 >> 10));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0xf40e3585 + w14; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    w15 += (rotr(w0, 7) ^ rotr(w0, 18) ^ (w0 >> 3)) + w8 + (rotr(w13, 17) ^ rotr(w13, 19) ^ (w13 >> 10));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0x106aa070 + w15; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    w0 += (rotr(w1, 7) ^ rotr(w1, 18) ^ (w1 >> 3)) + w9 + (rotr(w14, 17) ^ rotr(w14, 19) ^ (w14 >> 10));
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0x19a4c116 + w0; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    w1 += (rotr(w2, 7) ^ rotr(w2, 18) ^ (w2 >> 3)) + w10 + (rotr(w15, 17) ^ rotr(w15, 19) ^ (w15 >> 10));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0x1e376c08 + w1; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    w2 += (rotr(w3, 7) ^ rotr(w3, 18) ^ (w3 >> 3)) + w11 + (rotr(w0, 17) ^ rotr(w0, 19) ^ (w0 >> 10));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0x2748774c + w2; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    w3 += (rotr(w4, 7) ^ rotr(w4, 18) ^ (w4 >> 3)) + w12 + (rotr(w1, 17) ^ rotr(w1, 19) ^ (w1 >> 10));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0x34b0bcb5 + w3; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    w4 += (rotr(w5, 7) ^ rotr(w5, 18) ^ (w5 >> 3)) + w13 + (rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0x391c0cb3 + w4; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    w5 += (rotr(w6, 7) ^ rotr(w6, 18) ^ (w6 >> 3)) + w14 + (rotr(w3, 17) ^ rotr(w3, 19) ^ (w3 >> 10));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0x4ed8aa4a + w5; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    w6 += (rotr(w7, 7) ^ rotr(w7, 18) ^ (w7 >> 3)) + w15 + (rotr(w4, 17) ^ rotr(w4, 19) ^ (w4 >> 10));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0x5b9cca4f + w6; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    w7 += (rotr(w8, 7) ^ rotr(w8, 18) ^ (w8 >> 3)) + w0 + (rotr(w5, 17) ^ rotr(w5, 19) ^ (w5 >> 10));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0x682e6ff3 + w7; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    w8 += (rotr(w9, 7) ^ rotr(w9, 18) ^ (w9 >> 3)) + w1 + (rotr(w6, 17) ^ rotr(w6, 19) ^ (w6 >> 10));
    t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ ((~e) & g)) + 0x748f82ee + w8; d += t1; h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    w9 += (rotr(w10, 7) ^ rotr(w10, 18) ^ (w10 >> 3)) + w2 + (rotr(w7, 17) ^ rotr(w7, 19) ^ (w7 >> 10));
    t1 = g + (rotr(d, 6) ^ rotr(d, 11) ^ rotr(d, 25)) + ((d & e) ^ ((~d) & f)) + 0x78a5636f + w9; c += t1; g = t1 + (rotr(h, 2) ^ rotr(h, 13) ^ rotr(h, 22)) + ((h & a) ^ (h & b) ^ (a & b));
    w10 += (rotr(w11, 7) ^ rotr(w11, 18) ^ (w11 >> 3)) + w3 + (rotr(w8, 17) ^ rotr(w8, 19) ^ (w8 >> 10));
    t1 = f + (rotr(c, 6) ^ rotr(c, 11) ^ rotr(c, 25)) + ((c & d) ^ ((~c) & e)) + 0x84c87814 + w10; b += t1; f = t1 + (rotr(g, 2) ^ rotr(g, 13) ^ rotr(g, 22)) + ((g & h) ^ (g & a) ^ (h & a));
    w11 += (rotr(w12, 7) ^ rotr(w12, 18) ^ (w12 >> 3)) + w4 + (rotr(w9, 17) ^ rotr(w9, 19) ^ (w9 >> 10));
    t1 = e + (rotr(b, 6) ^ rotr(b, 11) ^ rotr(b, 25)) + ((b & c) ^ ((~b) & d)) + 0x8cc70208 + w11; a += t1; e = t1 + (rotr(f, 2) ^ rotr(f, 13) ^ rotr(f, 22)) + ((f & g) ^ (f & h) ^ (g & h));
    w12 += (rotr(w13, 7) ^ rotr(w13, 18) ^ (w13 >> 3)) + w5 + (rotr(w10, 17) ^ rotr(w10, 19) ^ (w10 >> 10));
    t1 = d + (rotr(a, 6) ^ rotr(a, 11) ^ rotr(a, 25)) + ((a & b) ^ ((~a) & c)) + 0x90befffa + w12; h += t1; d = t1 + (rotr(e, 2) ^ rotr(e, 13) ^ rotr(e, 22)) + ((e & f) ^ (e & g) ^ (f & g));
    w13 += (rotr(w14, 7) ^ rotr(w14, 18) ^ (w14 >> 3)) + w6 + (rotr(w11, 17) ^ rotr(w11, 19) ^ (w11 >> 10));
    t1 = c + (rotr(h, 6) ^ rotr(h, 11) ^ rotr(h, 25)) + ((h & a) ^ ((~h) & b)) + 0xa4506ceb + w13; g += t1; c = t1 + (rotr(d, 2) ^ rotr(d, 13) ^ rotr(d, 22)) + ((d & e) ^ (d & f) ^ (e & f));
    w14 += (rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3)) + w7 + (rotr(w12, 17) ^ rotr(w12, 19) ^ (w12 >> 10));
    t1 = b + (rotr(g, 6) ^ rotr(g, 11) ^ rotr(g, 25)) + ((g & h) ^ ((~g) & a)) + 0xbef9a3f7 + w14; f += t1; b = t1 + (rotr(c, 2) ^ rotr(c, 13) ^ rotr(c, 22)) + ((c & d) ^ (c & e) ^ (d & e));
    w15 += (rotr(w0, 7) ^ rotr(w0, 18) ^ (w0 >> 3)) + w8 + (rotr(w13, 17) ^ rotr(w13, 19) ^ (w13 >> 10));
    t1 = a + (rotr(f, 6) ^ rotr(f, 11) ^ rotr(f, 25)) + ((f & g) ^ ((~f) & h)) + 0xc67178f2 + w15; e += t1; a = t1 + (rotr(b, 2) ^ rotr(b, 13) ^ rotr(b, 22)) + ((b & c) ^ (b & d) ^ (c & d));
    st.h[0] += a; st.h[1] += b; st.h[2] += c; st.h[3] += d;
    st.h[4] += e; st.h[5] += f; st.h[6] += g; st.h[7] += h;
}

inline fn sha256_block(st: Sha256&, blk: const u8[:]) {
    sha256_compress(st, blk);
}

fn sha256_update(st: Sha256&, data: const u8[:]) {
    var pos: i64 = 0;
    let n = data.len;
    st.total_bytes = st.total_bytes + (n as u64);
    if st.buf_len > 0 {
        let off = st.buf_len & 63;
        let need = 64 - off;
        let take = if n < need { n } else { need };
        if take > 0 && take <= n { let src0 = data[0..take]; for i in take { st.buf[(off + i) & 63] = src0[i]; } }
        st.buf_len = off + take;
        pos = take;
        if st.buf_len == 64 {
            sha256_compress(st, st.buf[..]);
            st.buf_len = 0;
        }
    }
    while pos >= 0 && pos + 64 <= n {
        sha256_compress(st, data[pos..pos + 64]);
        pos += 64;
    }
    if pos >= 0 && pos < n {
        let rem = n - pos;
        let off = st.buf_len & 63;
        let src = data[pos..n];
        for i in rem { st.buf[(off + i) & 63] = src[i]; }
        st.buf_len = off + rem;
    }
}

fn sha256_final(st: Sha256&) -> u8[32] {
    let bits = st.total_bytes << 3;
    var bl = st.buf_len & 63;
    st.buf[bl] = 0x80;
    bl += 1;
    if bl > 56 {
        while bl < 64 { st.buf[bl & 63] = 0; bl += 1; }
        sha256_compress(st, st.buf[..]);
        bl = 0;
    }
    while bl < 56 { st.buf[bl & 63] = 0; bl += 1; }
    st.buf[56] = ((bits >> 56) & 255) as! u8;
    st.buf[57] = ((bits >> 48) & 255) as! u8;
    st.buf[58] = ((bits >> 40) & 255) as! u8;
    st.buf[59] = ((bits >> 32) & 255) as! u8;
    st.buf[60] = ((bits >> 24) & 255) as! u8;
    st.buf[61] = ((bits >> 16) & 255) as! u8;
    st.buf[62] = ((bits >> 8) & 255) as! u8;
    st.buf[63] = (bits & 255) as! u8;
    st.buf_len = 64;
    sha256_compress(st, st.buf[..]);
    var out: u8[32] = [0; 32];
    for i in 8 {
        let v = st.h[i];
        out[i * 4] = (v >> 24) as! u8;
        out[i * 4 + 1] = ((v >> 16) & 255) as! u8;
        out[i * 4 + 2] = ((v >> 8) & 255) as! u8;
        out[i * 4 + 3] = (v & 255) as! u8;
    }
    return out;
}

inline fn sha256(data: const u8[:]) -> u8[32] {
    var st = sha256_init();
    sha256_update(st, data);
    return sha256_final(st);
}

inline fn hex_encode(data: const u8[:], out: u8[>..]&) {
    for b in data {
        out.push(HEX_DIGITS[((b >> 4) & 15) as i64]);
        out.push(HEX_DIGITS[(b & 15) as i64]);
    }
}

inline fn sha256_hex(data: const u8[:]) -> u8[>..] {
    let digest = sha256(data);
    var buf: u8[64] = [0; 64];
    for i in 32 {
        let b = digest[i];
        buf[i * 2] = HEX_DIGITS[((b >> 4) & 15) as i64];
        buf[i * 2 + 1] = HEX_DIGITS[(b & 15) as i64];
    }
    var out: u8[>..] = [];
    out.append(buf[..]);
    return out;
}

inline fn load32(s: const u8[:], i: i64) -> u32 {
    return (s[i] as u32) | ((s[i + 1] as u32) << 8) | ((s[i + 2] as u32) << 16) | ((s[i + 3] as u32) << 24);
}

inline fn chacha_block(
    k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32,
    n0: u32, n1: u32, n2: u32, counter: u32, out: u8[64]&,
) {
    var x0:  u32 = 0x61707865; var x1: u32 = 0x3320646e; var x2: u32 = 0x79622d32; var x3: u32 = 0x6b206574;
    var x4:  u32 = k0; var x5: u32 = k1; var x6: u32 = k2; var x7: u32 = k3;
    var x8:  u32 = k4; var x9: u32 = k5; var x10: u32 = k6; var x11: u32 = k7;
    var x12: u32 = counter; var x13: u32 = n0; var x14: u32 = n1; var x15: u32 = n2;
    for r in 10 {
        x0 += x4; x12 = rotl(x12 ^ x0, 16); x8 += x12; x4 = rotl(x4 ^ x8, 12);
        x0 += x4; x12 = rotl(x12 ^ x0, 8);  x8 += x12; x4 = rotl(x4 ^ x8, 7);
        x1 += x5; x13 = rotl(x13 ^ x1, 16); x9 += x13; x5 = rotl(x5 ^ x9, 12);
        x1 += x5; x13 = rotl(x13 ^ x1, 8);  x9 += x13; x5 = rotl(x5 ^ x9, 7);
        x2 += x6; x14 = rotl(x14 ^ x2, 16); x10 += x14; x6 = rotl(x6 ^ x10, 12);
        x2 += x6; x14 = rotl(x14 ^ x2, 8);  x10 += x14; x6 = rotl(x6 ^ x10, 7);
        x3 += x7; x15 = rotl(x15 ^ x3, 16); x11 += x15; x7 = rotl(x7 ^ x11, 12);
        x3 += x7; x15 = rotl(x15 ^ x3, 8);  x11 += x15; x7 = rotl(x7 ^ x11, 7);

        x0 += x5; x15 = rotl(x15 ^ x0, 16); x10 += x15; x5 = rotl(x5 ^ x10, 12);
        x0 += x5; x15 = rotl(x15 ^ x0, 8);  x10 += x15; x5 = rotl(x5 ^ x10, 7);
        x1 += x6; x12 = rotl(x12 ^ x1, 16); x11 += x12; x6 = rotl(x6 ^ x11, 12);
        x1 += x6; x12 = rotl(x12 ^ x1, 8);  x11 += x12; x6 = rotl(x6 ^ x11, 7);
        x2 += x7; x13 = rotl(x13 ^ x2, 16); x8 += x13;  x7 = rotl(x7 ^ x8, 12);
        x2 += x7; x13 = rotl(x13 ^ x2, 8);  x8 += x13;  x7 = rotl(x7 ^ x8, 7);
        x3 += x4; x14 = rotl(x14 ^ x3, 16); x9 += x14;  x4 = rotl(x4 ^ x9, 12);
        x3 += x4; x14 = rotl(x14 ^ x3, 8);  x9 += x14;  x4 = rotl(x4 ^ x9, 7);
    }
    let w: u32[16] = [
        x0 + 0x61707865, x1 + 0x3320646e, x2 + 0x79622d32, x3 + 0x6b206574,
        x4 + k0, x5 + k1, x6 + k2, x7 + k3, x8 + k4, x9 + k5, x10 + k6, x11 + k7,
        x12 + counter, x13 + n0, x14 + n1, x15 + n2,
    ];
    for i in 16 {
        let v = w[i];
        out[i * 4] = (v & 255) as! u8;
        out[i * 4 + 1] = ((v >> 8) & 255) as! u8;
        out[i * 4 + 2] = ((v >> 16) & 255) as! u8;
        out[i * 4 + 3] = (v >> 24) as! u8;
    }
}

fn xor_text(key: const u8[:], nonce: const u8[:], s: const u8[:], out: u8[>..]&) {
    let kb = key[0..32]; let nb = nonce[0..12];
    let k0 = load32(kb, 0); let k1 = load32(kb, 4); let k2 = load32(kb, 8); let k3 = load32(kb, 12);
    let k4 = load32(kb, 16); let k5 = load32(kb, 20); let k6 = load32(kb, 24); let k7 = load32(kb, 28);
    let n0 = load32(nb, 0); let n1 = load32(nb, 4); let n2 = load32(nb, 8);
    var mask: u8[64] = [0; 64];
    var pos:  i64    = 0;
    var ctr:  u32    = 1;
    let n = s.len;
    while pos >= 0 && pos + 64 <= n {
        chacha_block(k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, ctr, mask);
        let blk = s[pos..pos + 64];
        for i in 64 { mask[i] ^= blk[i]; }
        out.append(mask[..]);
        pos += 64; ctr += 1;
    }
    if pos >= 0 && pos < n {
        chacha_block(k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, ctr, mask);
        let rem = n - pos;
        let blk = s[pos..n];
        for i in rem { mask[i & 63] ^= blk[i]; }
        out.append(mask[0..rem]);
    }
}

inline fn poly_block(
    h0: u64&, h1: u64&, h2: u64&, h3: u64&, h4: u64&,
    r0: u64, r1: u64, r2: u64, r3: u64, r4: u64,
    s1: u64, s2: u64, s3: u64, s4: u64,
    b:  const u8[:],
) {
    let t0 = load32(b, 0) as u64;
    let t1 = load32(b, 4) as u64;
    let t2 = load32(b, 8) as u64;
    let t3 = load32(b, 12) as u64;
    h0 += t0 & 0x3ffffff;
    h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
    h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
    h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
    h4 += (t3 >> 8) | (1 << 24);
    let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    var c = d0 >> 26; h0 = d0 & 0x3ffffff;
    d1 += c; c = d1 >> 26; h1 = d1 & 0x3ffffff;
    d2 += c; c = d2 >> 26; h2 = d2 & 0x3ffffff;
    d3 += c; c = d3 >> 26; h3 = d3 & 0x3ffffff;
    d4 += c; c = d4 >> 26; h4 = d4 & 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
}

inline fn poly_absorb(
    h0: u64&, h1: u64&, h2: u64&, h3: u64&, h4: u64&,
    r0: u64, r1: u64, r2: u64, r3: u64, r4: u64,
    s1: u64, s2: u64, s3: u64, s4: u64,
    s:  const u8[:],
) {
    var pos: i64 = 0;
    let n = s.len;
    while pos >= 0 && pos + 16 <= n {
        poly_block(h0, h1, h2, h3, h4, r0, r1, r2, r3, r4, s1, s2, s3, s4, s[pos..pos + 16]);
        pos += 16;
    }
    if pos >= 0 && pos < n {
        var tail: u8[16] = [0; 16];
        let rem = n - pos;
        let src = s[pos..n];
        for i in rem { tail[i & 15] = src[i]; }
        poly_block(h0, h1, h2, h3, h4, r0, r1, r2, r3, r4, s1, s2, s3, s4, tail[..]);
    }
}

fn mac(key: const u8[:], nonce: const u8[:], aad: const u8[:], ct: const u8[:]) -> u8[16] {
    let kb = key[0..32]; let nb = nonce[0..12];
    var one: u8[64] = [0; 64];
    chacha_block(load32(kb, 0), load32(kb, 4), load32(kb, 8), load32(kb, 12),
                 load32(kb, 16), load32(kb, 20), load32(kb, 24), load32(kb, 28),
                 load32(nb, 0), load32(nb, 4), load32(nb, 8), 0, one);
    let r0 = (load32(one[..], 0) & 0x0fffffff) as u64;
    let w1 = (load32(one[..], 4) & 0x0ffffffc) as u64;
    let w2 = (load32(one[..], 8) & 0x0ffffffc) as u64;
    let w3 = (load32(one[..], 12) & 0x0ffffffc) as u64;
    let rl0 = r0 & 0x3ffffff;
    let rl1 = ((r0 >> 26) | (w1 << 6)) & 0x3ffffff;
    let rl2 = ((w1 >> 20) | (w2 << 12)) & 0x3ffffff;
    let rl3 = ((w2 >> 14) | (w3 << 18)) & 0x3ffffff;
    let rl4 = w3 >> 8;
    let s1 = rl1 * 5; let s2 = rl2 * 5; let s3 = rl3 * 5; let s4 = rl4 * 5;
    var h0: u64 = 0; var h1: u64 = 0; var h2: u64 = 0; var h3: u64 = 0; var h4: u64 = 0;
    poly_absorb(h0, h1, h2, h3, h4, rl0, rl1, rl2, rl3, rl4, s1, s2, s3, s4, aad);
    poly_absorb(h0, h1, h2, h3, h4, rl0, rl1, rl2, rl3, rl4, s1, s2, s3, s4, ct);
    var lengths: u8[16] = [0; 16];
    let al = aad.len as u64; let cl = ct.len as u64;
    for i in 8 { lengths[i] = ((al >> (i << 3)) & 255) as! u8; lengths[8 + i] = ((cl >> (i << 3)) & 255) as! u8; }
    poly_block(h0, h1, h2, h3, h4, rl0, rl1, rl2, rl3, rl4, s1, s2, s3, s4, lengths[..]);
    // Full carry propagation & conditional subtract p = 2^130 - 5
    var c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    var g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    var g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    var g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    var g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    let g4 = h4 + c;
    if g4 >= (1 << 26) { h0 = g0; h1 = g1; h2 = g2; h3 = g3; h4 = g4 & 0x3ffffff; }
    let f0 = ((h0 | (h1 << 26)) & 0xffffffff) + (load32(one[..], 16) as u64);
    let f1 = (((h1 >> 6) | (h2 << 20)) & 0xffffffff) + (load32(one[..], 20) as u64) + (f0 >> 32);
    let f2 = (((h2 >> 12) | (h3 << 14)) & 0xffffffff) + (load32(one[..], 24) as u64) + (f1 >> 32);
    let f3 = (((h3 >> 18) | (h4 << 8)) & 0xffffffff) + (load32(one[..], 28) as u64) + (f2 >> 32);
    let ws: u64[4] = [f0, f1, f2, f3];
    var out: u8[16] = [0; 16];
    for i in 4 {
        let v = ws[i];
        out[i * 4] = (v & 255) as! u8;
        out[i * 4 + 1] = ((v >> 8) & 255) as! u8;
        out[i * 4 + 2] = ((v >> 16) & 255) as! u8;
        out[i * 4 + 3] = ((v >> 24) & 255) as! u8;
    }
    return out;
}

inline fn aead_diagnostic(k: const u8[:], n: const u8[:], len: i64) -> const u8[:] {
    if k.len != 32 || n.len != 12 || len < 0 || len > 274877906880 { return "invalid length"; } return "";
}

fn seal_message(k: const u8[:], n: const u8[:], aad: const u8[:], msg: const u8[:], out: u8[>..]&) -> bool {
    if aead_diagnostic(k, n, msg.len).len > 0 { return false; }
    let start = out.len;
    xor_text(k, n, msg, out);
    let tag = mac(k, n, aad, out[start..]);
    out.append(tag[..]);
    return true;
}

fn open_message(k: const u8[:], n: const u8[:], aad: const u8[:], msg: const u8[:], out: u8[>..]&) -> bool {
    let size = msg.len - 16; if aead_diagnostic(k, n, size).len > 0 { return false; }
    let tag = mac(k, n, aad, msg[0..size]);
    let msg_tag = msg[size..msg.len];
    var diff: u8 = 0; for i in 16 { diff |= tag[i] ^ msg_tag[i]; }
    if diff != 0 { return false; }
    xor_text(k, n, msg[0..size], out); return true;
}

fn auth(k: const u8[:], s: const u8[:]) -> u8[32] {
    var inner: u8[64] = [54; 64]; var outer: u8[64] = [92; 64];
    for i in min(64, k.len) { inner[i] ^= k[i]; outer[i] ^= k[i]; }
    var first = sha256_init(); sha256_update(first, inner); sha256_update(first, s);
    let mid = sha256_final(first); var second = sha256_init(); sha256_update(second, outer); sha256_update(second, mid); return sha256_final(second);
}
fn derive(k: const u8[:], name: const u8[:], ctx: const u8[:], n: i64) -> u8[32] {
    var info: u8[>..] = []; info.push(0); info.push(n as u8); info.push((6 + name.len) as u8); info.append("tls13 "); info.append(name);
    info.push(ctx.len as u8); info.append(ctx); info.push(1); return auth(k, info);
}
fn big(s: const u8[:], at: i64, n: i64) -> i64 {
    if at < 0 || at + n > s.len { return -1; } var x = 0; for j in n { x = x * 256 + s[at + j]; } return x;
}
struct Session { key: u8[32] = [0; 32], iv: u8[12] = [0; 12], seq: u64 = 0, live: bool = false }
fn close(c: Session&) { c = Session { .. }; }
fn install(c: Session&, secret: const u8[:]) {
    c.key = derive(secret, "key", "", 32); let iv = derive(secret, "iv", "", 12);
    for i in 12 { c.iv[i] = iv[i]; } c.seq = 0; c.live = true;
}
fn decrypt(c: Session&, wire: const u8[:], kind: u8, out: u8[>..]&) -> bool {
    if !c.live || wire.len < 22 || wire.len > 16645 || big(wire, 0, 3) != 0x170303 || big(wire, 3, 2) != wire.len - 5 || c.seq == 0xffffffffffffffff { return false; }
    var nonce = c.iv; for j in 8 { nonce[11 - j] ^= (c.seq >> (8 * j)) as! u8; }
    var clear: u8[>..] = []; if !open_message(c.key, nonce, wire[..5], wire[5..], clear) { return false; }
    var n = clear.len; while n > 0 && clear[n - 1] == 0 { n -= 1; }
    if n == 0 || clear[n - 1] != kind || n > 16385 { return false; }
    out.append(clear[..n - 1]); c.seq += 1; return true;
}
fn decrypt_any(c: Session&, wire: const u8[:], kind_out: u8&, out: u8[>..]&) -> bool {
    if !c.live || wire.len < 22 || wire.len > 16645 || big(wire, 0, 3) != 0x170303 || big(wire, 3, 2) != wire.len - 5 || c.seq == 0xffffffffffffffff { return false; }
    var nonce = c.iv; for j in 8 { nonce[11 - j] ^= (c.seq >> (8 * j)) as! u8; }
    var clear: u8[>..] = []; if !open_message(c.key, nonce, wire[..5], wire[5..], clear) { return false; }
    var n = clear.len; while n > 0 && clear[n - 1] == 0 { n -= 1; }
    if n == 0 || n > 16385 { return false; }
    kind_out = clear[n - 1];
    if kind_out == 23 { out.append(clear[..n - 1]); }
    c.seq += 1;
    return true;
}
fn read(c: Session&, wire: const u8[:], out: u8[>..]&) -> bool {
    if !decrypt(c, wire, 23, out) { close(c); return false; } return true;
}
fn connect(c: Session&, hello: const u8[:], shared: const u8[:], record: const u8[:], host: const u8[:], trust: const u8[:], now: i64) -> bool {
    close(c); let zeros: u8[32] = [0; 32];
    if hello.len < 8 || shared.len != 32 || shared == zeros[..] || hello[0] != 1 { return false; }
    let off = 4 + big(hello, 1, 3);
    if off + 42 > hello.len || hello[off] != 2 || off + 4 + big(hello, off + 1, 3) != hello.len || hello[off + 38] != 0 || big(hello, off + 39, 2) != 0x1303 { return false; }
    let early = auth(zeros, zeros); let empty = sha256(""); let salt = derive(early, "derived", empty, 32);
    let hand = auth(salt, shared); let hh = sha256(hello); let hs = derive(hand, "s hs traffic", hh, 32);
    var tmp = Session { .. }; install(tmp, hs); var plain: u8[>..] = [];
    if !decrypt(tmp, record, 22, plain) { return false; }
    var tx = Session { .. };
    var reply: u8[>..] = [];
    return authenticate(c, tx, reply, hello, hand, hs, plain, host, trust, now, "", "");
}
// TLS 1.3 EncryptedExtensions, limited to SNI acknowledgement, supported groups and RFC 7301 h2.
fn extensions_ok(s: const u8[:], require_h2: bool) -> bool {
    if s.len < 6 || s[0] != 8 || big(s, 1, 3) != s.len - 4 || big(s, 4, 2) != s.len - 6 { return false; }
    var pos = 6; var sni = false; var selected = false; var groups = false;
    while pos < s.len {
        if pos + 4 > s.len { return false; }
        let kind = big(s, pos, 2); let n = big(s, pos + 2, 2); pos += 4;
        if pos + n > s.len { return false; }
        if kind == 0 && !sni && n == 0 { sni = true; }
        else if kind == 10 && !groups {
            if n < 4 || n % 2 != 0 || big(s, pos, 2) != n - 2 { return false; }
            var seen: u8[8192] = [0; 8192];
            var j = pos + 2;
            while j < pos + n {
                let id = big(s, j, 2); let mask = (1 << (id % 8)) as u8;
                if (seen[id / 8] & mask) != 0 { return false; }
                seen[id / 8] |= mask; j += 2;
            }
            groups = true;
        }
        else if kind == 16 && !selected && s[pos..pos + n] == "\0\x03\x02h2" { selected = true; }
        else { return false; }
        pos += n;
    }
    return selected == require_h2;
}
fn authenticate(c: Session&, tx: Session&, reply: u8[>..]&, hello: const u8[:], hand: const u8[:], hs: const u8[:], s: const u8[:], host: const u8[:], trust: const u8[:], now: i64, leaf: const u8[:], seed: const u8[:], require_h2: bool = false) -> bool {
    let zeros: u8[32] = [0; 32];
    let empty = sha256("");
    var cert = 4 + big(s, 1, 3);
    if cert < 6 || s.len < cert + 14 || !extensions_ok(s[..cert], require_h2) { return false; }
    if leaf.len != 0 {
        let end = cert + 4 + big(s, cert + 1, 3);
        if end + 14 > s.len || !requests_scheme(s[cert..end], client_scheme(seed)) { return false; }
        cert = end;
    }
    if s[cert] != 11 || s[cert + 4] != 0 { return false; }
    let length = big(s, cert + 5, 3);
    let cv = cert + 8 + length;
    if length < 6 || cv + 8 > s.len || big(s, cert + 1, 3) != length + 4 || s[cv] != 15 { return false; }
    let scheme = big(s, cv + 4, 2);
    let size = big(s, cv + 6, 2);
    let finish = cv + 8 + size;
    if finish + 36 != s.len || big(s, cv + 1, 3) != size + 4 || big(s, finish, 4) != 0x14000020 { return false; }
    var key: u8[65] = [0; 65];
    let key_size = if scheme == 0x0807 { 32 } else { 65 };
    if !server_path(s[cert + 8..cv], trust, host, now, scheme, key[..key_size]) { return false; }
    var transcript = str(hello); transcript.append(s[..cv]); var signed = str("");
    for j in 64 { signed.push(32); } signed.append("TLS 1.3, server CertificateVerify"); signed.push(0);
    let cert_hash = sha256(transcript); signed.append(cert_hash);
    if scheme == 0x0807 {
        if !verify_signature(key[..32], signed, s[cv + 8..finish]) { return false; }
    } else if !crypto_x509::p256_verify(key, signed, s[cv + 8..finish]) { return false; }
    transcript.append(s[cv..finish]); let finish_key = derive(hs, "finished", "", 32);
    let verify_hash = sha256(transcript); let expected = auth(finish_key, verify_hash);
    var mismatch: u8 = 0; for i in 32 { mismatch |= expected[i] ^ s[finish + 4 + i]; } if mismatch != 0 { return false; }
    transcript.append(s[finish..]); let full = sha256(transcript);
    let next = derive(hand, "derived", empty, 32); let master = auth(next, zeros);
    let hh = sha256(hello);
    let client_hs = derive(hand, "c hs traffic", hh, 32);
    let client_key = derive(client_hs, "finished", "", 32);
    var finished: u8[>..] = [];
    if leaf.len != 0 && !client_proof(leaf, seed, transcript, finished) { return false; }
    let client_hash = sha256(transcript);
    let tag = auth(client_key, client_hash);
    let header: u8[4] = [20, 0, 0, 32];
    finished.append(header);
    finished.append(tag);
    var pending = Session { .. };
    install(pending, client_hs);
    if !protect(pending, 22, finished, reply) { return false; }
    let outgoing = derive(master, "c ap traffic", full, 32);
    install(tx, outgoing);
    let application = derive(master, "s ap traffic", full, 32); install(c, application); return true;
}

// RFC 7748 section 5. The two adjacent ladder points use X/Z coordinates.
inline fn swap_field(a: Field&, b: Field&, bit: i64) {
    let mask = 0 - bit;
    for i in 10 {
        let delta = (a.a[i] ^ b.a[i]) & mask;
        a.a[i] ^= delta;
        b.a[i] ^= delta;
    }
}
inline fn mul_small(a: Field, s: i64) -> Field {
    return fe_carry(
        a.a[0] * s, a.a[1] * s, a.a[2] * s, a.a[3] * s, a.a[4] * s,
        a.a[5] * s, a.a[6] * s, a.a[7] * s, a.a[8] * s, a.a[9] * s,
    );
}

fn x25519(scalar: const u8[:], peer: const u8[:], out: u8[:]) -> bool {
    if scalar.len != 32 || peer.len != 32 || out.len != 32 { return false; }
    var k: u8[32] = [0; 32];
    for i in 32 { k[i] = scalar[i]; }
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    let u = fe_from_bytes(peer[0..32]);
    var x = ONE;
    var z = ZERO;
    var next_x = u;
    var next_z = ONE;
    var last: i64 = 0;
    for i in 255 {
        let j = 254 - i;
        let bit = ((k[j >> 3] as i64) >> (j & 7)) & 1;
        swap_field(x, next_x, last ^ bit);
        swap_field(z, next_z, last ^ bit);
        last = bit;
        let a = plus(x, z);
        let b = sub(x, z);
        let aa = sq(a);
        let bb = sq(b);
        let e = sub(aa, bb);
        let da = mul(sub(next_x, next_z), a);
        let cb = mul(plus(next_x, next_z), b);
        let sum = plus(da, cb);
        let diff = sub(da, cb);
        next_x = sq(sum);
        next_z = mul(u, sq(diff));
        x = mul(aa, bb);
        z = mul(e, plus(aa, mul_small(e, 121665)));
    }
    let result = fe_canonical(mul(x, fe_inv(z)));
    var bits: i64 = 0;
    for i in 10 { bits |= result.a[i]; }
    if bits == 0 { return false; }
    let encoded = fe_to_bytes(result);
    for i in 32 { out[i] = encoded[i]; }
    return true;
}

fn put16(buf: u8[>..]&, value: i64) {
    buf.push((value >> 8) as! u8);
    buf.push(value as! u8);
}
fn protect(tx: Session&, kind: u8, data: const u8[:], wire: u8[>..]&) -> bool {
    if !tx.live || tx.seq == 0xffffffffffffffff || data.len > 16384 { return false; }
    var nonce = tx.iv;
    for j in 8 { nonce[11 - j] ^= (tx.seq >> (8 * j)) as! u8; }
    var packet: u8[>..] = [];
    packet.push(23);
    put16(packet, 771);
    put16(packet, data.len + 17);
    var content = str(data);
    content.push(kind);
    var cipher: u8[>..] = [];
    if !seal_message(tx.key, nonce, packet, content, cipher) { return false; }
    wire.append(packet);
    wire.append(cipher);
    tx.seq += 1;
    return true;
}
fn write_all(fd: i64, bytes: const u8[:]) -> bool {
    var off = 0;
    while off < bytes.len {
        let n = net::write(fd, bytes[off..]);
        if n <= 0 { return false; }
        off += n;
    }
    return true;
}
fn receive_record(fd: i64, wire: u8[>..]&) -> bool {
    wire.clear();
    while wire.len < 5 { if net::read(fd, wire, 5 - wire.len) <= 0 { return false; } }
    let end = 5 + big(wire, 3, 2);
    if end <= 5 || end > 16645 || big(wire, 1, 2) != 771 { return false; }
    while wire.len < end { if net::read(fd, wire, end - wire.len) <= 0 { return false; } }
    return true;
}
fn client_hello(host: const u8[:], random: const u8[:], point: const u8[:], hello: u8[>..]&, require_h2: bool = false, allow_rsa: bool = false) -> bool {
    if hello.len != 0 || random.len != 32 || point.len != 32 || host.len == 0 || host.len > 253 { return false; }
    for ch in host { if !((ch >= 97 && ch <= 122) || (ch >= 48 && ch <= 57) || ch == 45 || ch == 46) { return false; } }
    var ext: u8[>..] = [];
    if crypto_x509::dns_name(host) {
        put16(ext, 0);
        put16(ext, host.len + 5);
        put16(ext, host.len + 3);
        ext.push(0);
        put16(ext, host.len);
        ext.append(host);
    }
    // supported_versions, supported_groups, signature_algorithms and key_share
    if allow_rsa {
        let offers_rsa: u8[43] = [0, 43, 0, 3, 2, 3, 4, 0, 10, 0, 4, 0, 2, 0, 29, 0, 13, 0, 14, 0, 12, 8, 7, 4, 3, 8, 4, 8, 5, 8, 6, 4, 1, 0, 51, 0, 38, 0, 36, 0, 29, 0, 32];
        ext.append(offers_rsa);
    } else {
        let offers: u8[35] = [0, 43, 0, 3, 2, 3, 4, 0, 10, 0, 4, 0, 2, 0, 29, 0, 13, 0, 6, 0, 4, 8, 7, 4, 3, 0, 51, 0, 38, 0, 36, 0, 29, 0, 32];
        ext.append(offers);
    }
    ext.append(point);
    if require_h2 { ext.append("\0\x10\0\x05\0\x03\x02h2"); }
    put16(hello, 256);
    put16(hello, 43 + ext.len);
    put16(hello, 771);
    hello.append(random);
    let suite: u8[7] = [0, 0, 2, 19, 3, 1, 0];
    hello.append(suite);
    put16(hello, ext.len);
    hello.append(ext);
    return true;
}
// This offer has no legacy session ID. Exactly two extensions may be selected.
fn server_share(s: const u8[:], peer: u8[:]) -> bool {
    if s.len != 90 || peer.len != 32 || big(s, 0, 4) != 0x02000056 || big(s, 4, 2) != 771 || big(s, 38, 4) != 0x00130300 || big(s, 42, 2) != 46 { return false; }
    let retry: u8[32] = [207, 33, 173, 116, 229, 154, 97, 17, 190, 29, 140, 2, 30, 101, 184, 145, 194, 162, 17, 22, 122, 187, 140, 94, 7, 158, 9, 226, 200, 168, 51, 156];
    if s[6..38] == retry[..] { return false; }
    let version = if big(s, 44, 2) == 43 { 44 } else { 84 };
    let share = if version == 44 { 50 } else { 44 };
    if big(s, version, 4) != 0x002b0002 || big(s, version + 4, 2) != 772 { return false; }
    if big(s, share, 4) != 0x00330024 || big(s, share + 4, 4) != 0x001d0020 { return false; }
    for i in 32 { peer[i] = s[share + 8 + i]; }
    return true;
}
struct Channel { rx: Session = Session { .. }, tx: Session = Session { .. } }
fn reset(channel: Channel&) {
    close(channel.rx);
    close(channel.tx);
}
fn handshake(fd: i64, host: const u8[:], trust: const u8[:], now: i64, channel: Channel&) -> bool {
    return negotiate(fd, host, trust, now, "", "", channel);
}
fn mutual(fd: i64, host: const u8[:], trust: const u8[:], now: i64, leaf: const u8[:], seed: const u8[:], channel: Channel&) -> bool {
    if leaf.len == 0 || leaf.len > 16000 || client_scheme(seed) == 0 { reset(channel); return false; }
    return negotiate(fd, host, trust, now, leaf, seed, channel);
}
fn mutual_h2(fd: i64, host: const u8[:], trust: const u8[:], now: i64, leaf: const u8[:], seed: const u8[:], channel: Channel&) -> bool {
    if leaf.len == 0 || leaf.len > 16000 || client_scheme(seed) == 0 { reset(channel); return false; }
    return negotiate(fd, host, trust, now, leaf, seed, channel, true);
}
fn negotiate(fd: i64, host: const u8[:], trust: const u8[:], now: i64, leaf: const u8[:], seed: const u8[:], channel: Channel&, require_h2: bool = false) -> bool {
    reset(channel);
    var entropy: u8[64] = [0; 64];
    if fd <= 0 || (trust.len != 32 && (trust.len < 128 || trust.len > 16384 || trust[0] != 48)) || !random_bytes(entropy[..]) { return false; }
    var base: u8[32] = [0; 32];
    base[0] = 9;
    var point: u8[32]  = [0; 32];
    var hello: u8[>..] = [];
    if !x25519(entropy[32..], base, point) || !client_hello(host, entropy[..32], point, hello, require_h2) { return false; }
    var packet: u8[>..] = [];
    packet.push(22);
    put16(packet, 769);
    put16(packet, hello.len);
    packet.append(hello);
    if !write_all(fd, packet) || !receive_record(fd, packet) || packet[0] != 22 { return false; }
    var peer:   u8[32] = [0; 32];
    var shared: u8[32] = [0; 32];
    if !server_share(packet[5..], peer) || !x25519(entropy[32..], peer, shared) { return false; }
    hello.append(packet[5..]);
    let zeros: u8[32] = [0; 32];
    let early = auth(zeros, zeros);
    let empty = sha256("");
    let salt = derive(early, "derived", empty, 32);
    let hand = auth(salt, shared);
    let hh = sha256(hello);
    let hs = derive(hand, "s hs traffic", hh, 32);
    var tmp = Session { .. };
    install(tmp, hs);
    var plain: u8[>..] = [];
    var offset = 0;
    var count = 0;
    let types: u8[5] = [8, 13, 11, 15, 20];
    for step in 32 {
        if !receive_record(fd, packet) { return false; }
        if step == 0 && packet.len == 6 && packet[0] == 20 && packet[5] == 1 { continue; }
        let before = plain.len;
        if !decrypt(tmp, packet, 22, plain) || plain.len == before || plain.len > 65536 { return false; }
        while offset + 4 <= plain.len {
            if count == 1 && leaf.len == 0 { count += 1; }
            if plain[offset] != types[count] { return false; }
            let end = offset + 4 + big(plain, offset + 1, 3);
            if end > plain.len { break; }
            offset = end;
            count += 1;
            if count == 5 {
                var reply: u8[>..] = [];
                if end != plain.len || !authenticate(channel.rx, channel.tx, reply, hello, hand, hs, plain, host, trust, now, leaf, seed, require_h2) { return false; }
                if !write_all(fd, reply) { reset(channel); return false; }
                return true;
            }
        }
    }
    return false;
}
fn send(fd: i64, channel: Channel&, data: const u8[:]) -> bool {
    var packet: u8[>..] = [];
    if !protect(channel.tx, 23, data, packet) || !write_all(fd, packet) { reset(channel); return false; }
    return true;
}
fn receive(fd: i64, channel: Channel&, data: u8[>..]&) -> bool {
    var packet: u8[>..] = [];
    for _ in 16 {
        if !channel.rx.live || !receive_record(fd, packet) { reset(channel); return false; }
        if packet[0] == 20 { continue; }
        var inner_kind: u8 = 0;
        if !decrypt_any(channel.rx, packet, inner_kind, data) { reset(channel); return false; }
        if inner_kind == 23 { return true; }
        if inner_kind == 22 { continue; } // Skip post-handshake NewSessionTicket / KeyUpdate
        reset(channel);
        return false;
    }
    reset(channel);
    return false;
}
fn shutdown(fd: i64, channel: Channel&) -> bool {
    var packet: u8[>..] = [];
    let alert: u8[2] = [1, 0];
    let ok = protect(channel.tx, 21, alert, packet) && write_all(fd, packet);
    reset(channel);
    return ok;
}

// Fixed iteration count for private scalars. No constant-time guarantee from the compiler.
fn public_point(scalar: const u8[:]) -> u8[32] {
    let base = BASE_PT;
    var p = identity();
    for j in 256 {
        let bit = 255 - j;
        p = double_point(p);
        var q = add_point(p, base);
        let take = ((scalar[(bit >> 3) & 31] as i64) >> (bit & 7)) & 1;
        swap_field(p.x, q.x, take);
        swap_field(p.y, q.y, take);
        swap_field(p.z, q.z, take);
        swap_field(p.t, q.t, take);
    }
    let inv = fe_inv(p.z);
    let x = fe_canonical(mul(p.x, inv));
    let y = mul(p.y, inv);
    var encoded = fe_to_bytes(y);
    encoded[31] |= ((x.a[0] & 1) << 7) as! u8;
    return encoded;
}
// Little-endian reduction modulo the Ed25519 subgroup order.
fn scalar_mod(bytes: const u8[:]) -> u8[32] {
    var r: u8[32] = [0; 32];
    for j in bytes.len * 8 {
        let k = bytes.len * 8 - 1 - j;
        var carry = ((bytes[k / 8] as i64) >> (k % 8)) & 1;
        var diff:   u8[32] = [0; 32];
        var borrow: i64    = 0;
        for i in 32 {
            let v = 2 * (r[i] as i64) + carry;
            r[i] = v as! u8;
            carry = v >> 8;
            let d = 256 + (r[i] as i64) - ORDER[i] - borrow;
            diff[i] = d as! u8;
            borrow = 1 - (d >> 8);
        }
        let mask = (255 * borrow) as! u8;
        for i in 32 { r[i] = (r[i] & mask) | (diff[i] & ~mask); }
    }
    return r;
}
fn sign_ed25519(seed: const u8[:], key: const u8[:], message: const u8[:], signature: u8[:]) -> bool {
    if seed.len != 32 || key.len != 32 || signature.len != 64 { return false; }
    var expanded = sha512(seed);
    expanded[0] &= 248;
    expanded[31] = (expanded[31] & 63) | 64;
    let pk = public_point(expanded[..32]);
    if key != pk[..] { return false; }
    var input = str(expanded[32..]);
    input.append(message);
    let digest = sha512(input);
    let r = scalar_mod(digest);
    let point = public_point(r);
    var challenge = str(point[..]);
    challenge.append(pk);
    challenge.append(message);
    let hash = sha512(challenge);
    let h = scalar_mod(hash);
    var acc: i64[64] = [0; 64];
    for i in 32 {
        acc[i] += r[i];
        for j in 32 { acc[i + j] += (h[i] as i64) * expanded[j]; }
    }
    var bytes: u8[64] = [0; 64];
    for i in 64 {
        bytes[i] = acc[i] as! u8;
        if i < 63 { acc[i + 1] += acc[i] >> 8; }
    }
    let s = scalar_mod(bytes);
    for i in 32 { signature[i] = point[i]; signature[32 + i] = s[i]; }
    return true;
}

// In-handshake CertificateRequest with empty context. No post-handshake auth.
fn requests_ed25519(s: const u8[:]) -> bool {
    return requests_scheme(s, 0x0807);
}
fn requests_scheme(s: const u8[:], wanted: i64) -> bool {
    if wanted != 0x0807 && wanted != 0x0403 { return false; }
    if s.len < 15 || s[0] != 13 || big(s, 1, 3) != s.len - 4 || s[4] != 0 || big(s, 5, 2) != s.len - 7 { return false; }
    var off = 7;
    var seen: i64 = 0;
    var found = false;
    while off < s.len {
        if off + 4 > s.len { return false; }
        let kind = big(s, off, 2);
        let size = big(s, off + 2, 2);
        off += 4;
        let end = off + size;
        if end > s.len || (kind != 13 && kind != 47 && kind != 50 && kind != 5 && kind != 18) { return false; }
        let flag: i64 = 1 << kind;
        if (seen & flag) != 0 { return false; }
        seen |= flag;
        if kind == 13 || kind == 50 {
            if size < 4 || size % 2 != 0 || big(s, off, 2) != size - 2 { return false; }
            var has = false;
            for i in (size - 2) / 2 { if big(s, off + 2 + i * 2, 2) == wanted { has = true; } }
            if !has { return false; }
            if kind == 13 { found = true; }
        } else if kind == 47 {
            if size < 5 || big(s, off, 2) != size - 2 { return false; }
            var at = off + 2;
            while at < end {
                let n = big(s, at, 2);
                if n <= 0 || at + 2 + n > end { return false; }
                at += 2 + n;
            }
        } else if size != 0 { return false; }
        off = end;
    }
    return found;
}
// RFC 5915 ECPrivateKey with namedCurve P-256 and uncompressed publicKey.
// The other accepted format is the legacy raw 32-byte Ed25519 seed.
fn client_scheme(secret: const u8[:]) -> i64 {
    if secret.len == 32 { return 0x0807; }
    if secret.len != 121 || secret[..7] != "\x30\x77\x02\x01\x01\x04\x20" { return 0; }
    if secret[39..56] != "\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00" || secret[56] != 4 { return 0; }
    return 0x0403;
}
fn client_proof(leaf: const u8[:], seed: const u8[:], transcript: u8[>..]&, flight: u8[>..]&) -> bool {
    if leaf.len == 0 || leaf.len > 16000 || client_scheme(seed) == 0 { return false; }
    var doc = Span { 0, 0, leaf.len };
    var outer = Span { .. };
    var t = Span { .. };
    var part = Span { .. };
    var spki = Span { .. };
    var key = Span { .. };
    if !tlv(leaf, doc, 48, outer) || doc.pos != doc.end || !tlv(leaf, outer, 48, t) { return false; }
    if !tlv(leaf, t, 160, part) || !tlv(leaf, t, 2, part) { return false; }
    for i in 4 { if !tlv(leaf, t, 48, part) { return false; } }
    if !tlv(leaf, t, 48, spki) { return false; }
    let scheme = client_scheme(seed);
    if scheme == 0x0403 {
        if !tlv(leaf, spki, 48, part) || leaf[part.first..part.end] != "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07" { return false; }
    } else if !algorithm(leaf, spki) { return false; }
    if !tlv(leaf, spki, 3, key) || key.first >= key.end || leaf[key.first] != 0 || spki.pos != spki.end { return false; }
    let point = leaf[key.first + 1..key.end];
    if scheme == 0x0403 && seed[56..] != point { return false; }
    var msg = str("");
    put16(msg, 0x0b00);
    put16(msg, leaf.len + 9);
    put16(msg, 0);
    put16(msg, leaf.len + 5);
    msg.push(0);
    put16(msg, leaf.len);
    msg.append(leaf);
    put16(msg, 0);
    var hash = sha256_init();
    sha256_update(hash, transcript);
    sha256_update(hash, msg);
    let digest = sha256_final(hash);
    var signed = str("");
    for i in 64 { signed.push(32); }
    signed.append("TLS 1.3, client CertificateVerify");
    signed.push(0);
    signed.append(digest);
    var signature = str("");
    if scheme == 0x0403 {
        if !crypto_ecdsa::sign_p256(seed[7..39], point, signed, signature) { return false; }
    } else {
        var sig: u8[64] = [0; 64];
        if !sign_ed25519(seed, point, signed, sig) { return false; }
        signature.append(sig);
    }
    put16(msg, 0x0f00);
    put16(msg, signature.len + 4);
    put16(msg, scheme);
    put16(msg, signature.len);
    msg.append(signature);
    flight.append(msg);
    transcript.append(msg);
    return true;
}

// CertificateEntry vectors with empty per-entry extensions. An optional
// transmitted root must equal the local anchor and is never trusted on its own.
fn server_path(entries: const u8[:], trust: const u8[:], host: const u8[:], now: i64, scheme: i64, key: u8[:]) -> bool {
    var offsets: i64[3] = [0; 3];
    var ends:    i64[3] = [0; 3];
    var count = 0;
    var pos = 0;
    while pos < entries.len {
        if count >= 3 { return false; }
        let len = big(entries, pos, 3);
        let stop = pos + 3 + len;
        if len < 1 || len > 16384 || big(entries, stop, 2) != 0 { return false; }
        offsets[count] = pos + 3;
        ends[count] = stop;
        pos = stop + 2;
        count += 1;
    }
    if count == 0 { return false; }
    let leaf = entries[offsets[0]..ends[0]];
    if scheme == 0x0807 {
        return count == 1 && trust.len == 32 && key.len == 32 && validate_chain(leaf, trust, host, now, key);
    }
    if scheme != 0x0403 || trust.len <= 32 || key.len != 65 { return false; }
    if count > 1 && entries[offsets[count - 1]..ends[count - 1]] == trust { count -= 1; }
    if count > 2 { return false; }
    let intermediate = if count == 2 { entries[offsets[1]..ends[1]] } else { "" };
    return crypto_x509::validate_p256(leaf, intermediate, trust, host, now, key);
}

// ===========================================================================
// Pure-K RFC 8446 TLS 1.3 Server (+ Optional mTLS), Flexible Client & P-256 Helpers
// ===========================================================================

fn ecdsa_generate_sec1(out: u8[:]) -> bool {
    return crypto_ecdsa::generate_sec1(out);
}

// Re-derive the point. The public suffix of a SEC1 file alone proves no key ownership.
fn ecdsa_matches_sec1(key: const u8[:], point: const u8[:]) -> bool {
    var derived: u8[121] = [0; 121];
    return key.len == 121 && crypto_ecdsa::encode_sec1(key[7..39], derived[..]) &&
           derived[..] == key && derived[56..121] == point;
}

fn ecdsa_sign_p256(secret: const u8[:], point: const u8[:], msg: const u8[:], out: u8[>..]&) -> bool {
    return crypto_ecdsa::sign_p256(secret, point, msg, out);
}

fn ecdsa_verify_p256(point: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    var pk = crypto_ecdsa::PublicKey { .. };
    if crypto_ecdsa::init(pk, point) != 0 { return false; }
    return crypto_ecdsa::verify_ecdsa(pk, "ECDSA-P256-SHA256-DER", msg, sig) == 0;
}

fn put24(buf: u8[>..]&, v: i64) {
    buf.push(((v >> 16) & 255) as! u8);
    buf.push(((v >> 8) & 255) as! u8);
    buf.push((v & 255) as! u8);
}

// Parse an X.509v3 P-256 DER cert: extract TBS range, signature DER, 65-byte P-256 public key,
// serial hex, Subject CN & Subject Organization (O).
fn x509_parse_p256(der: const u8[:], tbs_start: i64&, tbs_end: i64&,
                   sig_out: u8[>..]&, pub_out: u8[>..]&, serial_hex: u8[>..]&,
                   cn_out: u8[>..]&, org_out: u8[>..]&) -> bool {
    var doc = Span { 0, 0, der.len };
    var outer = Span { .. };
    if !tlv(der, doc, 48, outer) || doc.pos != doc.end { return false; }
    let t0 = outer.pos;
    var tbs = Span { .. };
    var sigalg = Span { .. };
    var sigbit = Span { .. };
    if !tlv(der, outer, 48, tbs) || !tlv(der, outer, 48, sigalg) || !tlv(der, outer, 3, sigbit) || outer.pos != outer.end { return false; }
    if sigbit.end - sigbit.first < 9 || der[sigbit.first] != 0 { return false; }
    tbs_start = t0;
    tbs_end = tbs.end;
    sig_out.clear();
    sig_out.append(der[sigbit.first + 1..sigbit.end]);

    var part = Span { .. };
    // Optional [0] version
    if tbs.pos < tbs.end && der[tbs.pos] == 160 {
        if !tlv(der, tbs, 160, part) { return false; }
    }
    var ser = Span { .. };
    var issuer = Span { .. };
    var validity = Span { .. };
    var subject = Span { .. };
    var spki = Span { .. };
    if !tlv(der, tbs, 2, ser) { return false; }
    if !tlv(der, tbs, 48, part) { return false; } // sig alg
    // RFC 5280 §4.1.1.2: tbsCertificate.signature MUST equal outer Certificate.signatureAlgorithm.
    if der[part.first..part.end] != der[sigalg.first..sigalg.end] { return false; }
    if !tlv(der, tbs, 48, issuer) { return false; }
    if !tlv(der, tbs, 48, validity) { return false; }
    if !tlv(der, tbs, 48, subject) { return false; }
    if !tlv(der, tbs, 48, spki) { return false; }

    serial_hex.clear();
    hex_encode(der[ser.first..ser.end], serial_hex);

    // Extract 65-byte uncompressed P-256 public key from SubjectPublicKeyInfo
    var spki_alg = Span { .. };
    var spki_key = Span { .. };
    if !tlv(der, spki, 48, spki_alg) || !tlv(der, spki, 3, spki_key) { return false; }
    if spki_key.end - spki_key.first != 66 || der[spki_key.first] != 0 || der[spki_key.first + 1] != 4 { return false; }
    pub_out.clear();
    pub_out.append(der[spki_key.first + 1..spki_key.end]);

    // Extract Subject CN (2.5.4.3 = 55 04 03) and O (2.5.4.10 = 55 04 0a)
    cn_out.clear();
    org_out.clear();
    let oid_cn: u8[3] = [85, 4, 3];
    let oid_o:  u8[3] = [85, 4, 10];
    while subject.pos < subject.end {
        var rdn = Span { .. };
        if !tlv(der, subject, 49, rdn) { break; }
        while rdn.pos < rdn.end {
            var atv = Span { .. };
            if !tlv(der, rdn, 48, atv) { break; }
            var oid = Span { .. };
            if !tlv(der, atv, 6, oid) { break; }
            if atv.pos + 2 > atv.end { break; }
            let vtag = der[atv.pos];
            var val = Span { .. };
            if !tlv(der, atv, vtag, val) { break; }
            if der[oid.first..oid.end] == oid_cn[..] && cn_out.len == 0 {
                cn_out.append(der[val.first..val.end]);
            } else if der[oid.first..oid.end] == oid_o[..] && org_out.len == 0 {
                org_out.append(der[val.first..val.end]);
            }
        }
    }
    return true;
}

fn x509_dn_extract_cn_o(dn: const u8[:], cn_out: u8[>..]&, org_out: u8[>..]&) {
    cn_out.clear();
    org_out.clear();
    let oid_cn: u8[3] = [85, 4, 3];
    let oid_o:  u8[3] = [85, 4, 10];
    var sp = Span { 0, 0, dn.len };
    while sp.pos < sp.end {
        var rdn = Span { .. };
        if !tlv(dn, sp, 49, rdn) { break; }
        while rdn.pos < rdn.end {
            var atv = Span { .. };
            if !tlv(dn, rdn, 48, atv) { break; }
            var oid = Span { .. };
            if !tlv(dn, atv, 6, oid) { break; }
            if atv.pos + 2 > atv.end { break; }
            let vtag = dn[atv.pos];
            var val = Span { .. };
            if !tlv(dn, atv, vtag, val) { break; }
            if dn[oid.first..oid.end] == oid_cn[..] && cn_out.len == 0 {
                cn_out.append(dn[val.first..val.end]);
            } else if dn[oid.first..oid.end] == oid_o[..] && org_out.len == 0 {
                org_out.append(dn[val.first..val.end]);
            }
        }
    }
}

fn x509_has_bytes(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || hay.len < needle.len { return false; }
    for i in hay.len - needle.len + 1 {
        var ok = true;
        for j in needle.len {
            if hay[i + j] != needle[j] { ok = false; break; }
        }
        if ok { return true; }
    }
    return false;
}

fn x509_extract_issuer_subject(der: const u8[:], issuer_out: u8[>..]&, subject_out: u8[>..]&,
                               exts_out: u8[>..]&, not_before: u8[>..]&, not_after: u8[>..]&, check_at: i64 = 0) -> bool {
    issuer_out.clear(); subject_out.clear(); exts_out.clear(); not_before.clear(); not_after.clear();
    var doc = Span { 0, 0, der.len };
    var outer = Span { .. };
    if !tlv(der, doc, 48, outer) || doc.pos != doc.end { return false; }
    var tbs = Span { .. };
    if !tlv(der, outer, 48, tbs) { return false; }
    var part = Span { .. };
    if tbs.pos < tbs.end && der[tbs.pos] == 160 {
        if !tlv(der, tbs, 160, part) { return false; }
    }
    var ser = Span { .. };
    var issuer = Span { .. };
    var validity = Span { .. };
    var subject = Span { .. };
    var spki = Span { .. };
    if !tlv(der, tbs, 2, ser) || !tlv(der, tbs, 48, part) || !tlv(der, tbs, 48, issuer) || !tlv(der, tbs, 48, validity) || !tlv(der, tbs, 48, subject) || !tlv(der, tbs, 48, spki) {
        return false;
    }
    // Metadata-only callers may still inspect an expired certificate for rotation.
    if check_at != 0 && !crypto_x509::valid_interval(der[validity.first..validity.end], check_at) { return false; }
    issuer_out.append(der[issuer.first..issuer.end]);
    subject_out.append(der[subject.first..subject.end]);
    var t_nb = Span { .. };
    var t_na = Span { .. };
    if validity.pos < validity.end {
        let tag1 = der[validity.pos];
        if (tag1 == 23 || tag1 == 24) && tlv(der, validity, tag1, t_nb) {
            not_before.append(der[t_nb.first..t_nb.end]);
        }
        if validity.pos < validity.end {
            let tag2 = der[validity.pos];
            if (tag2 == 23 || tag2 == 24) && tlv(der, validity, tag2, t_na) {
                not_after.append(der[t_na.first..t_na.end]);
            }
        }
    }
    while tbs.pos < tbs.end {
        if der[tbs.pos] == 163 {
            var e3 = Span { .. };
            if tlv(der, tbs, 163, e3) {
                exts_out.append(der[e3.first..e3.end]);
            }
            break;
        }
        let tg = der[tbs.pos];
        if !tlv(der, tbs, tg, part) { break; }
    }
    return true;
}

fn x509_ascii_lower(c: u8) -> u8 {
    return if c >= 'A' && c <= 'Z' { c + 32 } else { c };
}

fn x509_ci_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if x509_ascii_lower(a[i]) != x509_ascii_lower(b[i]) { return false; }
    }
    return true;
}

// RFC 6125 DNS matching: exact case-insensitive match or single-label leftmost wildcard (*.example.com).
fn x509_dns_match(pat: const u8[:], host: const u8[:]) -> bool {
    if pat.len == 0 || host.len == 0 { return false; }
    if x509_ci_eq(pat, host) { return true; }
    if pat.len >= 4 && pat[0] == '*' && pat[1] == '.' {
        let suffix = pat[1..]; // ".example.com"
        // Require at least two labels in wildcard suffix (never allow "*.com").
        var dots: i64 = 0;
        for i in suffix.len { if suffix[i] == '.' { dots += 1; } }
        if dots < 2 || host.len <= suffix.len { return false; }
        let label_len = host.len - suffix.len;
        if label_len <= 0 { return false; }
        for i in label_len { if host[i] == '.' { return false; } }
        return x509_ci_eq(host[label_len..], suffix);
    }
    return false;
}

// Strict ASN.1 Extension TLV lookup inside [3] EXPLICIT Extensions (SEQUENCE OF Extension).
fn x509_find_ext(exts: const u8[:], oid_target: const u8[:], val_out: Span&) -> bool {
    val_out = Span { .. };
    var doc = Span { 0, 0, exts.len };
    var seq = Span { .. };
    if !tlv(exts, doc, 48, seq) { return false; }
    while seq.pos < seq.end {
        var ext = Span { .. };
        if !tlv(exts, seq, 48, ext) { return false; }
        var oid = Span { .. };
        if !tlv(exts, ext, 6, oid) { return false; }
        if ext.pos < ext.end && exts[ext.pos] == 1 {
            var crit = Span { .. };
            if !tlv(exts, ext, 1, crit) { return false; }
        }
        var oct = Span { .. };
        if !tlv(exts, ext, 4, oct) || ext.pos != ext.end { return false; }
        if exts[oid.first..oid.end] == oid_target {
            val_out = oct;
            return true;
        }
    }
    return false;
}

fn x509_has_eku(exts: const u8[:], eku_oid: const u8[:]) -> bool {
    let oid_eku: u8[3] = [0x55, 0x1d, 0x25];
    let oid_any: u8[4] = [0x55, 0x1d, 0x25, 0x00];
    var oct = Span { .. };
    if !x509_find_ext(exts, oid_eku[..], oct) { return false; }
    var seq = Span { .. };
    if !tlv(exts, oct, 48, seq) || oct.pos != oct.end { return false; }
    while seq.pos < seq.end {
        var kp = Span { .. };
        if !tlv(exts, seq, 6, kp) { return false; }
        if exts[kp.first..kp.end] == eku_oid || exts[kp.first..kp.end] == oid_any[..] {
            return true;
        }
    }
    return false;
}

// Enforce RFC 5280 KeyUsage bits when the KeyUsage extension (2.5.29.15) is present.
fn x509_key_usage_allows(exts: const u8[:], required_mask: u8) -> bool {
    let oid_ku: u8[3] = [0x55, 0x1d, 0x0f];
    var oct = Span { .. };
    if !x509_find_ext(exts, oid_ku[..], oct) { return true; }
    var bs = Span { .. };
    if !tlv(exts, oct, 3, bs) || oct.pos != oct.end { return false; }
    if bs.end - bs.first < 2 || exts[bs.first] > 7 { return false; }
    return (exts[bs.first + 1] & required_mask) != 0;
}

fn x509_host_matches(exts: const u8[:], cn: const u8[:], host: const u8[:]) -> bool {
    if host.len == 0 { return true; }
    // Parse IPv4 literal if applicable
    var ip4: u8[4] = [0; 4];
    var oct_n: i64 = 0; var val: i64 = 0; var dig: i64 = 0; var is_ip = true;
    for i in host.len {
        let c = host[i];
        if c == '.' {
            if dig == 0 || val > 255 || oct_n >= 3 { is_ip = false; break; }
            ip4[oct_n] = val as! u8; oct_n += 1; val = 0; dig = 0;
        } else if c >= '0' && c <= '9' {
            val = val * 10 + (c - '0'); dig += 1;
        } else { is_ip = false; break; }
    }
    let is_ip4 = is_ip && oct_n == 3 && dig > 0 && val <= 255;
    if is_ip4 { ip4[3] = val as! u8; }

    // Strict ASN.1 SAN (OID 2.5.29.17) TLV traversal.
    let oid_san: u8[3] = [0x55, 0x1d, 0x11];
    var san_oct = Span { .. };
    if x509_find_ext(exts, oid_san[..], san_oct) {
        var gns = Span { .. };
        if !tlv(exts, san_oct, 48, gns) || san_oct.pos != san_oct.end { return false; }
        while gns.pos < gns.end {
            let tg = exts[gns.pos];
            var gn = Span { .. };
            if !tlv(exts, gns, tg, gn) { return false; }
            if tg == 0x87 && is_ip4 && gn.end - gn.first == 4 && exts[gn.first..gn.end] == ip4[..] {
                return true;
            }
            if tg == 0x82 && !is_ip4 && x509_dns_match(exts[gn.first..gn.end], host) {
                return true;
            }
        }
        // RFC 6125 / RFC 9525: when SAN is present, NEVER fall back to Subject CN.
        return false;
    }
    return if is_ip4 { cn == host } else { x509_dns_match(cn, host) };
}

fn x509_is_ca_true(exts: const u8[:]) -> bool {
    let oid_bc: u8[3] = [0x55, 0x1d, 0x13];
    var oct = Span { .. };
    if !x509_find_ext(exts, oid_bc[..], oct) { return false; }
    var bc = Span { .. };
    if !tlv(exts, oct, 48, bc) || oct.pos != oct.end { return false; }
    if bc.pos < bc.end && exts[bc.pos] == 1 {
        var flag = Span { .. };
        if tlv(exts, bc, 1, flag) && flag.end - flag.first == 1 && exts[flag.first] != 0 {
            return true;
        }
    }
    return false;
}

fn parse_x509_time_bytes(raw: const u8[:]) -> i64 {
    if raw.len != 13 && raw.len != 15 { return -1; }
    if raw[raw.len - 1] != 90 { return -1; }
    var n: i64 = 0;
    for i in raw.len - 1 {
        let c = raw[i];
        if c < 48 || c > 57 { return -1; }
        n = n * 10 + (c - 48);
    }
    if raw.len == 13 {
        let yy = n / 10000000000;
        let prefix: i64 = if yy < 50 { 20000000000000 } else { 19000000000000 };
        n += prefix;
    }
    return if crypto_x509::valid_date(n) { n } else { -1 };
}

fn utc_now_ymdhms() -> i64 {
    let dt = time::utc_datetime();
    let now = (dt.year as i64) * 10000000000 + (dt.month as i64) * 100000000 +
              (dt.day as i64) * 1000000 + (dt.hour as i64) * 10000 +
              (dt.minute as i64) * 100 + dt.second;
    return if crypto_x509::valid_date(now) { now } else { -1 };
}

fn x509_verify_signed_by_ca_exp(leaf_der: const u8[:], ca_der: const u8[:],
                                want_client_auth: bool, expected_host: const u8[:],
                                leaf_pub_out: u8[>..]&, cn_out: u8[>..]&, org_out: u8[>..]&,
                                not_after_out: i64&) -> bool {
    not_after_out = 0;
    var ca_t0:  i64     = 0; var ca_t1: i64 = 0;
    var ca_sig: u8[>..] = []; var ca_pub: u8[>..] = []; var ca_ser: u8[>..] = [];
    var ca_cn:  u8[>..] = []; var ca_org: u8[>..] = [];
    if !x509_parse_p256(ca_der, ca_t0, ca_t1, ca_sig, ca_pub, ca_ser, ca_cn, ca_org) { return false; }

    var lf_t0:  i64     = 0; var lf_t1: i64 = 0;
    var lf_sig: u8[>..] = []; var lf_ser: u8[>..] = [];
    if !x509_parse_p256(leaf_der, lf_t0, lf_t1, lf_sig, leaf_pub_out, lf_ser, cn_out, org_out) { return false; }

    var ca_iss: u8[>..] = []; var ca_sub: u8[>..] = []; var ca_exts: u8[>..] = []; var ca_nb: u8[>..] = []; var ca_na: u8[>..] = [];
    var lf_iss: u8[>..] = []; var lf_sub: u8[>..] = []; var lf_exts: u8[>..] = []; var lf_nb: u8[>..] = []; var lf_na: u8[>..] = [];
    let now = utc_now_ymdhms();
    if now < 0 { return false; }
    if !x509_extract_issuer_subject(ca_der, ca_iss, ca_sub, ca_exts, ca_nb, ca_na, now) { return false; }
    if !x509_extract_issuer_subject(leaf_der, lf_iss, lf_sub, lf_exts, lf_nb, lf_na, now) { return false; }

    let ca_exp = parse_x509_time_bytes(ca_na[..]);
    let lf_exp = parse_x509_time_bytes(lf_na[..]);
    if ca_exp < 0 || lf_exp < 0 { return false; }
    not_after_out = if lf_exp < ca_exp { lf_exp } else { ca_exp };

    // 1. Issuer DN must match CA Subject DN
    if lf_iss.len == 0 || lf_iss[..] != ca_sub[..] { return false; }
    // 2. BasicConstraints & KeyUsage: CA must be CA:TRUE (+ keyCertSign if KU present), leaf must NOT be CA:TRUE (+ digitalSignature if KU present)
    if !x509_is_ca_true(ca_exts[..]) || !x509_key_usage_allows(ca_exts[..], 0x04) { return false; }
    if x509_is_ca_true(lf_exts[..]) || !x509_key_usage_allows(lf_exts[..], 0x80) { return false; }
    // 3. Strict ASN.1 EKU enforcement (clientAuth vs serverAuth inside OID 2.5.29.37)
    let eku_srv: u8[8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    let eku_cli: u8[8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    if want_client_auth {
        if !x509_has_eku(lf_exts[..], eku_cli[..]) { return false; }
    } else {
        if !x509_has_eku(lf_exts[..], eku_srv[..]) { return false; }
        if expected_host.len > 0 && !x509_host_matches(lf_exts[..], cn_out[..], expected_host) { return false; }
    }
    // 4. Cryptographic ECDSA P-256 signature verification
    return ecdsa_verify_p256(ca_pub[..], leaf_der[lf_t0..lf_t1], lf_sig[..]);
}

// Verify an intermediate CA certificate signed by a trusted parent CA (BasicConstraints CA:TRUE, keyCertSign, validity, DN, ECDSA).
fn x509_verify_intermediate_ca(inter_der: const u8[:], parent_der: const u8[:]) -> bool {
    var pa_t0: i64 = 0; var pa_t1: i64 = 0;
    var pa_sig: u8[>..] = []; var pa_pub: u8[>..] = []; var pa_ser: u8[>..] = [];
    var pa_cn: u8[>..] = []; var pa_org: u8[>..] = [];
    if !x509_parse_p256(parent_der, pa_t0, pa_t1, pa_sig, pa_pub, pa_ser, pa_cn, pa_org) { return false; }
    var in_t0: i64 = 0; var in_t1: i64 = 0;
    var in_sig: u8[>..] = []; var in_pub: u8[>..] = []; var in_ser: u8[>..] = [];
    var in_cn: u8[>..] = []; var in_org: u8[>..] = [];
    if !x509_parse_p256(inter_der, in_t0, in_t1, in_sig, in_pub, in_ser, in_cn, in_org) { return false; }
    var pa_iss: u8[>..] = []; var pa_sub: u8[>..] = []; var pa_exts: u8[>..] = []; var pa_nb: u8[>..] = []; var pa_na: u8[>..] = [];
    var in_iss: u8[>..] = []; var in_sub: u8[>..] = []; var in_exts: u8[>..] = []; var in_nb: u8[>..] = []; var in_na: u8[>..] = [];
    let now = utc_now_ymdhms();
    if now < 0 { return false; }
    if !x509_extract_issuer_subject(parent_der, pa_iss, pa_sub, pa_exts, pa_nb, pa_na, now) { return false; }
    if !x509_extract_issuer_subject(inter_der, in_iss, in_sub, in_exts, in_nb, in_na, now) { return false; }
    if in_iss.len == 0 || in_iss[..] != pa_sub[..] { return false; }
    if !x509_is_ca_true(pa_exts[..]) || !x509_key_usage_allows(pa_exts[..], 0x04) { return false; }
    if !x509_is_ca_true(in_exts[..]) || !x509_key_usage_allows(in_exts[..], 0x04) { return false; }
    return ecdsa_verify_p256(pa_pub[..], inter_der[in_t0..in_t1], in_sig[..]);
}

fn x509_verify_signed_by_ca(leaf_der: const u8[:], ca_der: const u8[:],
                            want_client_auth: bool, expected_host: const u8[:],
                            leaf_pub_out: u8[>..]&, cn_out: u8[>..]&, org_out: u8[>..]&) -> bool {
    var unused_exp: i64 = 0;
    return x509_verify_signed_by_ca_exp(leaf_der, ca_der, want_client_auth, expected_host, leaf_pub_out, cn_out, org_out, unused_exp);
}

async fn write_all_async(fd: i64, data: const u8[:], timeout_ms: i32) -> bool {
    return await net::write_async(fd, data, timeout_ms) == data.len;
}

async fn receive_record_async(fd: i64, wire: u8[>..]&, timeout_ms: i32) -> bool {
    wire.clear();
    while wire.len < 5 {
        let n = await net::read_async(fd, wire, 5 - wire.len, timeout_ms);
        if n <= 0 { return false; }
    }
    let end = 5 + big(wire, 3, 2);
    if end <= 5 || end > 16645 || wire[1] != 3 { return false; }
    while wire.len < end {
        let n = await net::read_async(fd, wire, end - wire.len, timeout_ms);
        if n <= 0 { return false; }
    }
    return true;
}

async fn send_async(fd: i64, channel: Channel&, data: const u8[:], timeout_ms: i32) -> bool {
    var off:    i64     = 0;
    var packet: u8[>..] = [];
    while off < data.len {
        let chunk = if data.len - off > 16384 { 16384 } else { data.len - off };
        if !protect(channel.tx, 23, data[off..off + chunk], packet) { reset(channel); return false; }
        off += chunk;
    }
    if packet.len > 0 && !(await write_all_async(fd, packet[..], timeout_ms)) { reset(channel); return false; }
    return true;
}

// Read next application-data record (skips post-handshake NewSessionTicket / ChangeCipherSpec; returns false on close_notify or EOF).
async fn receive_app_async(fd: i64, channel: Channel&, out: u8[>..]&, timeout_ms: i32) -> bool {
    var packet: u8[>..] = [];
    for _ in 32 {
        if !channel.rx.live { return false; }
        if !(await receive_record_async(fd, packet, timeout_ms)) { reset(channel); return false; }
        if packet[0] == 20 { continue; } // ChangeCipherSpec
        if packet[0] == 21 { reset(channel); return false; } // Plaintext alert
        if packet[0] != 23 || packet.len < 22 || big(packet, 3, 2) != packet.len - 5 { reset(channel); return false; }
        if channel.rx.seq == 0xffffffffffffffff { reset(channel); return false; }
        var nonce = channel.rx.iv;
        for j in 8 { nonce[11 - j] ^= (channel.rx.seq >> (8 * j)) as! u8; }
        var clear: u8[>..] = [];
        if !open_message(channel.rx.key, nonce, packet[..5], packet[5..], clear) { reset(channel); return false; }
        var n = clear.len;
        while n > 0 && clear[n - 1] == 0 { n -= 1; }
        if n == 0 || n > 16385 { reset(channel); return false; }
        let kind = clear[n - 1];
        channel.rx.seq += 1;
        if kind == 23 {
            out.append(clear[..n - 1]);
            return true;
        }
        if kind == 22 { continue; } // Post-handshake message (e.g. KeyUpdate/NewSessionTicket)
        if kind == 21 { reset(channel); return false; } // Encrypted close_notify / alert
        reset(channel);
        return false;
    }
    reset(channel);
    return false;
}

async fn shutdown_async(fd: i64, channel: Channel&, timeout_ms: i32) {
    if !channel.tx.live { return; }
    var packet: u8[>..] = [];
    let alert: u8[2] = [1, 0];
    if protect(channel.tx, 21, alert, packet) {
        let _ = await write_all_async(fd, packet[..], timeout_ms);
    }
    reset(channel);
}

// Parse RFC 8446 ClientHello: extracts session_id, X25519 peer share, SNI (0x0000), ALPN ("http/1.1" / "h2"), and optional PSK extension.
fn parse_client_hello_ext(ch: const u8[:], sid_out: u8[>..]&, peer_x25519: u8[:],
                          want_http11: bool&, want_h2: bool&, sni_out: u8[>..]&,
                          has_psk_dhe: bool&, psk_ext_off: i64&, psk_ext_len: i64&) -> bool {
    has_psk_dhe = false;
    psk_ext_off = 0;
    psk_ext_len = 0;
    want_http11 = false;
    want_h2 = false;
    sni_out.clear();
    if ch.len < 42 || ch[0] != 1 || peer_x25519.len != 32 { return false; }
    let hs_len = big(ch, 1, 3);
    if 4 + hs_len != ch.len { return false; }
    var off: i64 = 38;
    let sid_len = ch[off] as i64;
    off += 1;
    if sid_len > 32 || off + sid_len + 2 > ch.len { return false; }
    sid_out.clear();
    sid_out.append(ch[off..off + sid_len]);
    off += sid_len;

    let cs_len = big(ch, off, 2);
    off += 2;
    if cs_len < 2 || cs_len % 2 != 0 || off + cs_len + 1 > ch.len { return false; }
    var has_chacha = false;
    var ci: i64 = 0;
    while ci < cs_len {
        if big(ch, off + ci, 2) == 0x1303 { has_chacha = true; break; }
        ci += 2;
    }
    if !has_chacha { return false; }
    off += cs_len;

    let comp_len = ch[off] as i64;
    off += 1 + comp_len;
    if off + 2 > ch.len { return false; }
    let ext_len = big(ch, off, 2);
    off += 2;
    let ext_end = off + ext_len;
    if ext_end > ch.len { return false; }

    var has_tls13 = false;
    var has_x25519 = false;
    want_http11 = false;
    while off + 4 <= ext_end {
        let etype = big(ch, off, 2);
        let elen = big(ch, off + 2, 2);
        off += 4;
        if off + elen > ext_end { return false; }
        if etype == 0x0000 && elen >= 5 {
            // RFC 6066 server_name (SNI) extension: list_len(2) + { name_type(1=0), name_len(2), host }
            let snl = big(ch, off, 2);
            var so = off + 2;
            let send_e = off + 2 + snl;
            while so + 3 <= send_e && so + 3 <= off + elen {
                let ntype = ch[so];
                let nlen = big(ch, so + 1, 2);
                so += 3;
                if so + nlen > off + elen { break; }
                if ntype == 0 && nlen > 0 && nlen <= 255 && sni_out.len == 0 {
                    for ni in nlen { sni_out.push(x509_ascii_lower(ch[so + ni])); }
                }
                so += nlen;
            }
        } else if etype == 0x002b && elen >= 3 {
            let vlen = ch[off] as i64;
            var vi: i64 = 0;
            while vi + 2 <= vlen && off + 1 + vi + 2 <= off + elen {
                if big(ch, off + 1 + vi, 2) == 0x0304 { has_tls13 = true; break; }
                vi += 2;
            }
        } else if etype == 0x0033 && elen >= 2 {
            let ks_len = big(ch, off, 2);
            var ko = off + 2;
            let ks_end = off + 2 + ks_len;
            while ko + 4 <= ks_end && ko + 4 <= off + elen {
                let grp = big(ch, ko, 2);
                let klen = big(ch, ko + 2, 2);
                ko += 4;
                if ko + klen > off + elen { break; }
                if grp == 0x001d && klen == 32 {
                    for i in 32 { peer_x25519[i] = ch[ko + i]; }
                    has_x25519 = true;
                }
                ko += klen;
            }
        } else if etype == 0x0010 && elen >= 2 {
            let alen = big(ch, off, 2);
            var ao = off + 2;
            let aend = off + 2 + alen;
            while ao + 1 <= aend && ao + 1 <= off + elen {
                let plen = ch[ao] as i64;
                ao += 1;
                if ao + plen > off + elen { break; }
                if ch[ao..ao + plen] == "http/1.1" { want_http11 = true; }
                else if ch[ao..ao + plen] == "h2" { want_h2 = true; }
                ao += plen;
            }
        } else if etype == 0x002d && elen >= 2 {
            let mlen = ch[off] as i64;
            if 1 + mlen == elen {
                for mi in mlen {
                    if ch[off + 1 + mi] == 1 { has_psk_dhe = true; }
                }
            }
        } else if etype == 0x0029 && elen >= 4 {
            // RFC 8446 §4.2.11: pre_shared_key MUST be the last extension in ClientHello.
            if off + elen != ext_end { return false; }
            psk_ext_off = off;
            psk_ext_len = elen;
        }
        off += elen;
    }
    return has_tls13 && has_x25519;
}

fn parse_client_hello_psk(ch: const u8[:], sid_out: u8[>..]&, peer_x25519: u8[:], want_http11: bool&,
                          has_psk_dhe: bool&, psk_ext_off: i64&, psk_ext_len: i64&) -> bool {
    var want_h2 = false;
    var sni_ign: u8[>..] = [];
    return parse_client_hello_ext(ch, sid_out, peer_x25519, want_http11, want_h2, sni_ign, has_psk_dhe, psk_ext_off, psk_ext_len);
}

fn parse_client_hello(ch: const u8[:], sid_out: u8[>..]&, peer_x25519: u8[:], want_http11: bool&) -> bool {
    var has_psk_dhe = false;
    var psk_ext_off: i64 = 0;
    var psk_ext_len: i64 = 0;
    return parse_client_hello_psk(ch, sid_out, peer_x25519, want_http11, has_psk_dhe, psk_ext_off, psk_ext_len);
}

fn ticket_window_valid(now_s: i64, issued_s: i64, expires_s: i64, max_lifetime_s: i64) -> bool
    requires valid_max: max_lifetime_s > 0 && max_lifetime_s <= 86400
    ensures bounded: result == (issued_s >= 0 && expires_s > issued_s && expires_s - issued_s <= max_lifetime_s && now_s >= issued_s && now_s < expires_s)
{
    if issued_s < 0 || expires_s <= issued_s { return false; }
    if expires_s - issued_s > max_lifetime_s { return false; }
    return now_s >= issued_s && now_s < expires_s;
}

fn put32(buf: u8[>..]&, v: u64) {
    buf.push(((v >> 24) & 255) as! u8);
    buf.push(((v >> 16) & 255) as! u8);
    buf.push(((v >> 8) & 255) as! u8);
    buf.push((v & 255) as! u8);
}

fn put64(buf: u8[>..]&, v: u64) {
    put32(buf, v >> 32);
    put32(buf, v & 0xffffffff);
}

fn build_ticket_aad(want_mtls: bool, srv_cert_der: const u8[:], ca_cert_der: const u8[:], aad: u8[>..]&) {
    aad.clear();
    aad.append("k3s-tls13-ticket-v1");
    aad.push(if want_mtls { 1 } else { 0 });
    let sh = sha256(srv_cert_der);
    let ch = sha256(ca_cert_der);
    aad.append(sh[..]);
    aad.append(ch[..]);
}

fn seal_session_ticket(ticket_key: const u8[:], aad: const u8[:], psk: const u8[:],
                       issued_s: i64, expires_s: i64, cert_not_after: i64, age_add: u64, mtls_ok: bool,
                       cn: const u8[:], org: const u8[:], blob_out: u8[>..]&) -> bool {
    if ticket_key.len != 32 || psk.len != 32 || cn.len > 255 || org.len > 255 { return false; }
    if issued_s < 0 || expires_s <= issued_s || cert_not_after < 0 { return false; }
    if mtls_ok && cert_not_after == 0 { return false; }
    var nonce: u8[12] = [0; 12];
    if !random_bytes(nonce[..]) { return false; }
    var plain: u8[>..] = [];
    plain.append(psk);
    put64(plain, issued_s as u64);
    put64(plain, expires_s as u64);
    put64(plain, cert_not_after as u64);
    put32(plain, age_add);
    plain.push(if mtls_ok { 1 } else { 0 });
    put16(plain, cn.len);
    plain.append(cn);
    put16(plain, org.len);
    plain.append(org);
    var cipher: u8[>..] = [];
    if !seal_message(ticket_key, nonce[..], aad, plain[..], cipher) { return false; }
    blob_out.clear();
    blob_out.push(1);
    blob_out.append(nonce[..]);
    blob_out.append(cipher[..]);
    return true;
}

fn open_session_ticket(ticket_key: const u8[:], aad: const u8[:], blob: const u8[:], now_s: i64, now_ymdhms: i64,
                       psk_out: u8[:], mtls_out: bool&, cert_na_out: i64&, cn_out: u8[>..]&, org_out: u8[>..]&) -> bool {
    if ticket_key.len != 32 || psk_out.len != 32 { return false; }
    if blob.len < 94 || blob.len > 1024 || blob[0] != 1 { return false; }
    var plain: u8[>..] = [];
    if !open_message(ticket_key, blob[1..13], aad, blob[13..], plain) { return false; }
    if plain.len < 65 { return false; }
    let issued_s = ld_be64(plain[..], 32) as i64;
    let expires_s = ld_be64(plain[..], 40) as i64;
    let cert_na = ld_be64(plain[..], 48) as i64;
    if !ticket_window_valid(now_s, issued_s, expires_s, 300) { return false; }
    let mflag = plain[60];
    if mflag > 1 { return false; }
    if mflag == 1 && (now_ymdhms < 0 || cert_na <= 0 || !crypto_x509::in_validity_window(0, cert_na, now_ymdhms)) {
        return false;
    }
    let cn_len = big(plain[..], 61, 2);
    if cn_len < 0 || cn_len > 255 || 63 + cn_len + 2 > plain.len { return false; }
    let org_len = big(plain[..], 63 + cn_len, 2);
    if org_len < 0 || org_len > 255 || 63 + cn_len + 2 + org_len != plain.len { return false; }
    for i in 32 { psk_out[i] = plain[i]; }
    mtls_out = (mflag == 1);
    cert_na_out = cert_na;
    cn_out.clear();
    org_out.clear();
    if cn_len > 0 { cn_out.append(plain[63..63 + cn_len]); }
    if org_len > 0 { org_out.append(plain[65 + cn_len..65 + cn_len + org_len]); }
    return true;
}

fn try_resume_psk(ch: const u8[:], psk_ext_off: i64, psk_ext_len: i64,
                  ticket_key: const u8[:], aad: const u8[:], now_s: i64, now_ymdhms: i64,
                  selected_id: i64&, early_out: u8[:],
                  mtls_out: bool&, cert_na_out: i64&, cn_out: u8[>..]&, org_out: u8[>..]&) -> bool {
    if ticket_key.len != 32 || early_out.len != 32 || psk_ext_len < 4 { return false; }
    let ext_end = psk_ext_off + psk_ext_len;
    let ids_len = big(ch, psk_ext_off, 2);
    let ids_start = psk_ext_off + 2;
    let binders_off = ids_start + ids_len;
    if ids_len <= 0 || binders_off + 2 > ext_end { return false; }
    let binders_len = big(ch, binders_off, 2);
    if binders_len <= 0 || binders_off + 2 + binders_len != ext_end { return false; }

    let trunc_h = sha256(ch[0..binders_off]);
    let zeros: u8[32] = [0; 32];
    let empty_h = sha256("");

    var io = ids_start;
    var bo = binders_off + 2;
    var idx: i64 = 0;
    while io < binders_off && bo < ext_end && idx < 16 {
        if io + 2 > binders_off { return false; }
        let id_len = big(ch, io, 2);
        io += 2;
        if id_len <= 0 || io + id_len + 4 > binders_off { return false; }
        let id_slice = ch[io..io + id_len];
        io += id_len + 4; // skip identity + obfuscated_ticket_age

        if bo + 1 > ext_end { return false; }
        let b_len = ch[bo] as i64;
        bo += 1;
        if b_len <= 0 || bo + b_len > ext_end { return false; }
        let b_slice = ch[bo..bo + b_len];
        bo += b_len;

        if b_len == 32 {
            var psk: u8[32] = [0; 32];
            var cand_mtls = false;
            var cand_na: i64 = 0;
            var cand_cn: u8[>..] = [];
            var cand_org: u8[>..] = [];
            if open_session_ticket(ticket_key, aad, id_slice, now_s, now_ymdhms, psk[..], cand_mtls, cand_na, cand_cn, cand_org) {
                let early = auth(zeros[..], psk[..]);
                let bkey = derive(early[..], "res binder", empty_h[..], 32);
                let fkey = derive(bkey[..], "finished", "", 32);
                let exp_b = auth(fkey[..], trunc_h[..]);
                var diff: u8 = 0;
                for i in 32 { diff |= exp_b[i] ^ b_slice[i]; }
                if diff == 0 {
                    selected_id = idx;
                    for i in 32 { early_out[i] = early[i]; }
                    mtls_out = cand_mtls;
                    cert_na_out = cand_na;
                    cn_out.clear(); cn_out.append(cand_cn[..]);
                    org_out.clear(); org_out.append(cand_org[..]);
                    return true;
                }
            }
        }
        idx += 1;
    }
    return false;
}

struct TlsServerIdentity {
    active: bool = false,
    want_mtls: bool = false,
    ca_cached: bool = false,
    sign_key: crypto_ecdsa::SigningKey = crypto_ecdsa::SigningKey { .. },
    ca_pk: crypto_ecdsa::PublicKey = crypto_ecdsa::PublicKey { .. },
    ca_sub: u8[256] = [0; 256],
    ca_sub_len: i64 = 0,
    ca_nb: i64 = 0,
    ca_na: i64 = 0,
    ticket_aad: u8[84] = [0; 84],
}

// Per-OS-worker cached 2x4-bit fixed-base comb for the active CA public key (kept out of async frames).
var g_ca_comb = crypto_ecdsa::VerifyComb { .. };
var g_ca_comb_x: u64[8] = [0; 8];
var g_ca_comb_y: u64[8] = [0; 8];

fn ca_comb_matches(pk: const crypto_ecdsa::PublicKey&) -> bool {
    if !g_ca_comb.active { return false; }
    for i in 8 {
        if g_ca_comb_x[i] != pk.point.x.w[i] || g_ca_comb_y[i] != pk.point.y.w[i] { return false; }
    }
    return true;
}

// Pre-validate server P-256 signing key (d*G == pub), pre-parse CA metadata, and precompute ticket AAD once.
fn tls_server_identity_init(srv_cert_der: const u8[:], srv_sec1_key: const u8[:],
                            ca_cert_der: const u8[:], out: TlsServerIdentity&) -> bool {
    out = TlsServerIdentity { .. };
    if srv_cert_der.len < 64 || srv_sec1_key.len != 121 { return false; }
    if !crypto_ecdsa::init_signing_key(out.sign_key, srv_sec1_key[7..39], srv_sec1_key[56..121]) { return false; }
    out.want_mtls = ca_cert_der.len > 0;
    var aad: u8[>..] = [];
    build_ticket_aad(out.want_mtls, srv_cert_der, ca_cert_der, aad);
    if aad.len != 84 { return false; }
    for i in 84 { out.ticket_aad[i] = aad[i]; }
    if out.want_mtls {
        var ca_t0: i64 = 0; var ca_t1: i64 = 0;
        var ca_sig: u8[>..] = []; var ca_pub: u8[>..] = []; var ca_ser: u8[>..] = [];
        var ca_cn: u8[>..] = []; var ca_org: u8[>..] = [];
        var ca_iss: u8[>..] = []; var ca_sub: u8[>..] = []; var ca_exts: u8[>..] = [];
        var ca_nb: u8[>..] = []; var ca_na: u8[>..] = [];
        if x509_parse_p256(ca_cert_der, ca_t0, ca_t1, ca_sig, ca_pub, ca_ser, ca_cn, ca_org) &&
           x509_extract_issuer_subject(ca_cert_der, ca_iss, ca_sub, ca_exts, ca_nb, ca_na, 0) &&
           x509_is_ca_true(ca_exts[..]) && ca_sub.len > 0 && ca_sub.len <= 256 {
            let nb = parse_x509_time_bytes(ca_nb[..]);
            let na = parse_x509_time_bytes(ca_na[..]);
            if nb >= 0 && na >= 0 && nb <= na && crypto_ecdsa::init(out.ca_pk, ca_pub[..]) == 0 {
                for i in ca_sub.len { out.ca_sub[i] = ca_sub[i]; }
                out.ca_sub_len = ca_sub.len;
                out.ca_nb = nb;
                out.ca_na = na;
                out.ca_cached = true;
            }
        }
    }
    out.active = true;
    return true;
}

fn x509_verify_signed_by_cached_ca_exp(leaf_der: const u8[:], id: const TlsServerIdentity&,
                                       want_client_auth: bool, expected_host: const u8[:],
                                       leaf_pub_out: u8[>..]&, cn_out: u8[>..]&, org_out: u8[>..]&,
                                       not_after_out: i64&) -> bool {
    not_after_out = 0;
    if !id.ca_cached { return false; }
    var lf_t0: i64 = 0; var lf_t1: i64 = 0;
    var lf_sig: u8[>..] = []; var lf_ser: u8[>..] = [];
    if !x509_parse_p256(leaf_der, lf_t0, lf_t1, lf_sig, leaf_pub_out, lf_ser, cn_out, org_out) { return false; }
    var lf_iss: u8[>..] = []; var lf_sub: u8[>..] = []; var lf_exts: u8[>..] = [];
    var lf_nb: u8[>..] = []; var lf_na: u8[>..] = [];
    let now = utc_now_ymdhms();
    if now < 0 || now < id.ca_nb || now > id.ca_na { return false; }
    if !x509_extract_issuer_subject(leaf_der, lf_iss, lf_sub, lf_exts, lf_nb, lf_na, now) { return false; }
    let lf_exp = parse_x509_time_bytes(lf_na[..]);
    if lf_exp < 0 { return false; }
    not_after_out = if lf_exp < id.ca_na { lf_exp } else { id.ca_na };
    if lf_iss.len != id.ca_sub_len || lf_iss[..] != id.ca_sub[0..id.ca_sub_len] { return false; }
    if x509_is_ca_true(lf_exts[..]) || !x509_key_usage_allows(lf_exts[..], 0x80) { return false; }
    let eku_srv: u8[8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    let eku_cli: u8[8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    if want_client_auth {
        if !x509_has_eku(lf_exts[..], eku_cli[..]) { return false; }
    } else {
        if !x509_has_eku(lf_exts[..], eku_srv[..]) { return false; }
        if expected_host.len > 0 && !x509_host_matches(lf_exts[..], cn_out[..], expected_host) { return false; }
    }
    if !ca_comb_matches(id.ca_pk) {
        if crypto_ecdsa::init_verify_comb(id.ca_pk, g_ca_comb) {
            for i in 8 {
                g_ca_comb_x[i] = id.ca_pk.point.x.w[i];
                g_ca_comb_y[i] = id.ca_pk.point.y.w[i];
            }
        }
    }
    if ca_comb_matches(id.ca_pk) {
        return crypto_ecdsa::verify_ecdsa_comb(g_ca_comb, "ECDSA-P256-SHA256-DER", leaf_der[lf_t0..lf_t1], lf_sig[..]) == 0;
    }
    return crypto_ecdsa::verify_ecdsa(id.ca_pk, "ECDSA-P256-SHA256-DER", leaf_der[lf_t0..lf_t1], lf_sig[..]) == 0;
}

// Read and pre-parse TLS 1.3 ClientHello (extracting SNI hostname and ALPN h2 preference)
// so callers can select a matching Ingress TLS certificate before completing the handshake.
async fn tls13_read_client_hello_async(fd: i64, timeout_ms: i32, ch_msg_out: u8[>..]&,
                                       sni_out: u8[>..]&, want_h2_out: bool&) -> bool {
    ch_msg_out.clear();
    sni_out.clear();
    want_h2_out = false;
    var rec: u8[>..] = [];
    if !(await receive_record_async(fd, rec, timeout_ms)) || rec[0] != 22 { return false; }
    ch_msg_out.append(rec[5..]);
    if ch_msg_out.len < 4 || ch_msg_out[0] != 1 { return false; }
    let ch_total = 4 + big(ch_msg_out[..], 1, 3);
    if ch_total > 16384 { return false; }
    var ch_recs: i32 = 0;
    while ch_msg_out.len < ch_total {
        if ch_recs >= 16 { return false; }
        ch_recs += 1;
        if !(await receive_record_async(fd, rec, timeout_ms)) || rec[0] != 22 { return false; }
        ch_msg_out.append(rec[5..]);
    }
    if ch_msg_out.len != ch_total { return false; }
    var sid_ign: u8[>..] = [];
    var pub_ign: u8[32] = [0; 32];
    var h11_ign = false;
    var psk_dhe = false;
    var psk_o: i64 = 0;
    var psk_l: i64 = 0;
    return parse_client_hello_ext(ch_msg_out[..], sid_ign, pub_ign[..], h11_ign, want_h2_out, sni_out, psk_dhe, psk_o, psk_l);
}

// Pure-K RFC 8446 TLS 1.3 Server Handshake (TLS_CHACHA20_POLY1305_SHA256 + X25519 + ECDSA P-256 + optional mTLS + optional stateless PSK resumption + SNI/h2 ALPN).
async fn tls13_server_handshake_async(fd: i64, srv_cert_der: const u8[:], srv_sec1_key: const u8[:],
                                      ca_cert_der:     const u8[:], ch: Channel&,
                                      client_cn:       u8[>..]&, client_org: u8[>..]&, timeout_ms: i32,
                                      extra_chain_der: const u8[:] = "",
                                      prev_ca_der: const u8[:] = "",
                                      ticket_key: const u8[:] = "",
                                      prevalidated_id: TlsServerIdentity = TlsServerIdentity { .. }) -> bool {
    var ch_msg: u8[>..] = [];
    var sni_ign: u8[>..] = [];
    var h2_ign = false;
    if !(await tls13_read_client_hello_async(fd, timeout_ms, ch_msg, sni_ign, h2_ign)) { return false; }
    var srv_c: u8[>..] = []; srv_c.append(srv_cert_der);
    var srv_k: u8[>..] = []; srv_k.append(srv_sec1_key);
    var ca_c: u8[>..] = []; ca_c.append(ca_cert_der);
    var ex_c: u8[>..] = []; ex_c.append(extra_chain_der);
    var pr_c: u8[>..] = []; pr_c.append(prev_ca_der);
    var tk_c: u8[>..] = []; tk_c.append(ticket_key);
    var ch_tmp = Channel { .. };
    var cn_tmp: u8[>..] = [];
    var org_tmp: u8[>..] = [];
    var neg_h2 = false;
    let ok = await tls13_server_handshake_from_ch_async(fd, ch_msg[..], srv_c[..], srv_k[..], ca_c[..], ch_tmp,
                                                        cn_tmp, org_tmp, timeout_ms, neg_h2,
                                                        ex_c[..], pr_c[..], tk_c[..], prevalidated_id, false);
    ch = ch_tmp;
    client_cn.clear();
    client_cn.append(cn_tmp[..]);
    client_org.clear();
    client_org.append(org_tmp[..]);
    return ok;
}

async fn tls13_server_handshake_from_ch_async(fd: i64, ch_msg: const u8[:],
                                              srv_cert_der: const u8[:], srv_sec1_key: const u8[:],
                                              ca_cert_der: const u8[:], ch: Channel&,
                                              client_cn: u8[>..]&, client_org: u8[>..]&, timeout_ms: i32,
                                              negotiated_h2_out: bool&,
                                              extra_chain_der: const u8[:] = "",
                                              prev_ca_der: const u8[:] = "",
                                              ticket_key: const u8[:] = "",
                                              prevalidated_id: TlsServerIdentity = TlsServerIdentity { .. },
                                              allow_h2: bool = false) -> bool {
    reset(ch);
    negotiated_h2_out = false;
    if srv_cert_der.len < 64 { return false; }
    var id = prevalidated_id;
    if !id.active {
        if !tls_server_identity_init(srv_cert_der, srv_sec1_key, ca_cert_der, id) { return false; }
    }
    var rec: u8[>..] = [];
    var sid:      u8[>..] = [];
    var peer_pub: u8[32]  = [0; 32];
    var want_http11 = false;
    var want_h2 = false;
    var sni_ign: u8[>..] = [];
    var has_psk_dhe = false;
    var psk_ext_off: i64 = 0;
    var psk_ext_len: i64 = 0;
    if !parse_client_hello_ext(ch_msg, sid, peer_pub[..], want_http11, want_h2, sni_ign, has_psk_dhe, psk_ext_off, psk_ext_len) { return false; }
    let neg_h2 = allow_h2 && want_h2;
    negotiated_h2_out = neg_h2;

    let want_mtls = id.want_mtls;
    let use_tickets = ticket_key.len == 32;
    var tkey: u8[32] = [0; 32];
    if use_tickets { for i in 32 { tkey[i] = ticket_key[i]; } }
    var ticket_aad: u8[84] = [0; 84];
    if use_tickets { for i in 84 { ticket_aad[i] = id.ticket_aad[i]; } }

    let zeros: u8[32] = [0; 32];
    let empty_h = sha256("");
    var early: u8[32] = [0; 32];
    var resumed = false;
    var selected_psk: i64 = 0;
    var res_mtls = false;
    var res_cert_na: i64 = 0;
    var res_cn: u8[>..] = [];
    var res_org: u8[>..] = [];
    let now_s = clock_ns() / 1000000000;
    if use_tickets && has_psk_dhe && psk_ext_len > 0 {
        let now_ymdhms = utc_now_ymdhms();
        resumed = try_resume_psk(ch_msg[..], psk_ext_off, psk_ext_len, tkey[..], ticket_aad[..], now_s, now_ymdhms,
                                 selected_psk, early[..], res_mtls, res_cert_na, res_cn, res_org);
    }
    if !resumed {
        let e0 = auth(zeros[..], zeros[..]);
        for i in 32 { early[i] = e0[i]; }
    }

    var ent: u8[64] = [0; 64];
    if !random_bytes(ent[..]) { return false; }
    var base9: u8[32] = [0; 32];
    base9[0] = 9;
    var srv_pub: u8[32] = [0; 32];
    var shared:  u8[32] = [0; 32];
    if !x25519(ent[32..], base9[..], srv_pub[..]) || !x25519(ent[32..], peer_pub[..], shared[..]) { return false; }

    // Build ServerHello
    var sh_body: u8[>..] = [];
    put16(sh_body, 0x0303);
    sh_body.append(ent[..32]);
    sh_body.push(sid.len as! u8);
    sh_body.append(sid[..]);
    put16(sh_body, 0x1303); // TLS_CHACHA20_POLY1305_SHA256
    sh_body.push(0);
    // Extensions: supported_versions(0x002b)=0x0304 + key_share(0x0033)=x25519 [+ pre_shared_key(0x0029)]
    put16(sh_body, if resumed { 52 } else { 46 });
    put16(sh_body, 0x002b); put16(sh_body, 2); put16(sh_body, 0x0304);
    put16(sh_body, 0x0033); put16(sh_body, 36); put16(sh_body, 0x001d); put16(sh_body, 32);
    sh_body.append(srv_pub[..]);
    if resumed {
        put16(sh_body, 0x0029); put16(sh_body, 2); put16(sh_body, selected_psk);
    }

    var sh: u8[>..] = [];
    sh.push(2);
    put24(sh, sh_body.len);
    sh.append(sh_body[..]);

    var out_wire: u8[>..] = [];
    out_wire.push(22); put16(out_wire, 0x0303); put16(out_wire, sh.len);
    out_wire.append(sh[..]);
    if sid.len > 0 {
        let ccs: u8[6] = [20, 3, 3, 0, 1, 1];
        out_wire.append(ccs[..]);
    }

    // Handshake key schedule
    var transcript: u8[>..] = [];
    transcript.append(ch_msg[..]);
    transcript.append(sh[..]);

    let salt = derive(early[..], "derived", empty_h[..], 32);
    let hand = auth(salt[..], shared[..]);
    let hh = sha256(transcript[..]);
    let s_hs = derive(hand[..], "s hs traffic", hh[..], 32);
    let c_hs = derive(hand[..], "c hs traffic", hh[..], 32);

    var hs_tx = Session { .. };
    var hs_rx = Session { .. };
    install(hs_tx, s_hs[..]);
    install(hs_rx, c_hs[..]);

    // Build Encrypted Server Flight
    var sflight: u8[>..] = [];
    // 1. EncryptedExtensions (ALPN "h2" when negotiated, else "http/1.1" if offered)
    if neg_h2 {
        let ee_h2: u8[15] = [8, 0, 0, 11, 0, 9, 0, 16, 0, 5, 0, 3, 2, 'h', '2'];
        sflight.append(ee_h2[..]);
    } else if want_http11 {
        let ee_alpn: u8[21] = [8, 0, 0, 17, 0, 15, 0, 16, 0, 11, 0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
        sflight.append(ee_alpn[..]);
    } else {
        let ee_empty: u8[6] = [8, 0, 0, 2, 0, 0];
        sflight.append(ee_empty[..]);
    }
    if !resumed {
        // 2. Optional CertificateRequest (mTLS when ca_cert_der provided)
        if want_mtls {
            // context(0) + ext_len(8) + sig_algs(0x000d, len 4, list 2: 0403 ecdsa_secp256r1_sha256)
            let cr: u8[15] = [13, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3];
            sflight.append(cr[..]);
        }
        // 3. Certificate (RFC 8446 §4.4.2: optional intermediate CA chain cert)
        let entry_total = 3 + srv_cert_der.len + 2 + (if extra_chain_der.len > 0 { 3 + extra_chain_der.len + 2 } else { 0 });
        sflight.push(11);
        put24(sflight, 1 + 3 + entry_total);
        sflight.push(0); // empty context
        put24(sflight, entry_total);
        put24(sflight, srv_cert_der.len);
        sflight.append(srv_cert_der);
        put16(sflight, 0);
        if extra_chain_der.len > 0 {
            put24(sflight, extra_chain_der.len);
            sflight.append(extra_chain_der);
            put16(sflight, 0);
        }

        // 4. CertificateVerify (ecdsa_secp256r1_sha256 = 0x0403)
        var tr_cv: u8[>..] = [];
        tr_cv.append(transcript[..]);
        tr_cv.append(sflight[..]);
        let cv_hash = sha256(tr_cv[..]);
        var signed_srv: u8[>..] = [];
        for _ in 64 { signed_srv.push(32); }
        signed_srv.append("TLS 1.3, server CertificateVerify");
        signed_srv.push(0);
        signed_srv.append(cv_hash[..]);
        var sig_srv: u8[>..] = [];
        if !crypto_ecdsa::sign_p256_key(id.sign_key, signed_srv[..], sig_srv) { return false; }
        sflight.push(15);
        put24(sflight, 4 + sig_srv.len);
        put16(sflight, 0x0403);
        put16(sflight, sig_srv.len);
        sflight.append(sig_srv[..]);
    }

    // 5. Server Finished
    var tr_fin: u8[>..] = [];
    tr_fin.append(transcript[..]);
    tr_fin.append(sflight[..]);
    let fin_key = derive(s_hs[..], "finished", "", 32);
    let srv_fin_hash = sha256(tr_fin[..]);
    let srv_vd = auth(fin_key[..], srv_fin_hash[..]);
    sflight.push(20);
    put24(sflight, 32);
    sflight.append(srv_vd[..]);

    // Protect & send ServerHello + CCS + encrypted flight in one burst!
    var soff: i64 = 0;
    while soff < sflight.len {
        let take = if sflight.len - soff > 16384 { 16384 } else { sflight.len - soff };
        if !protect(hs_tx, 22, sflight[soff..soff + take], out_wire) { return false; }
        soff += take;
    }
    if !(await write_all_async(fd, out_wire[..], timeout_ms)) { return false; }

    // Application traffic secrets depend on transcript through Server Finished
    transcript.append(sflight[..]);
    let full_srv = sha256(transcript[..]);
    let master_salt = derive(hand[..], "derived", empty_h[..], 32);
    let master = auth(master_salt[..], zeros[..]);
    let s_ap = derive(master[..], "s ap traffic", full_srv[..], 32);
    let c_ap = derive(master[..], "c ap traffic", full_srv[..], 32);

    // Read Client Handshake Flight (optional Certificate + CertificateVerify + Finished)
    var cplain: u8[>..] = [];
    var cpos:   i64     = 0;
    var got_cert = resumed || !want_mtls;
    var got_cv = true;
    var cli_pub:  u8[>..] = [];
    var cand_cn:  u8[>..] = [];
    var cand_org: u8[>..] = [];
    var cand_cert_na: i64 = if resumed { res_cert_na } else { 0 };
    var mtls_ok = if resumed { res_mtls } else { false };
    if resumed && res_mtls {
        cand_cn.append(res_cn[..]);
        cand_org.append(res_org[..]);
    }

    for _ in 32 {
        if !(await receive_record_async(fd, rec, timeout_ms)) { return false; }
        if rec[0] == 20 { continue; } // ChangeCipherSpec
        if rec[0] != 23 { return false; }
        if !decrypt(hs_rx, rec[..], 22, cplain) { return false; }

        while cpos + 4 <= cplain.len {
            let mtype = cplain[cpos];
            let mlen = big(cplain, cpos + 1, 3);
            if cpos + 4 + mlen > cplain.len { break; }
            let msg = cplain[cpos..cpos + 4 + mlen];
            cpos += 4 + mlen;

            if !got_cert {
                if mtype != 11 || mlen < 4 { return false; }
                let ctx_len = msg[4] as i64;
                if 5 + ctx_len + 3 > msg.len { return false; }
                let clist_len = big(msg, 5 + ctx_len, 3);
                if clist_len > 0 {
                    let e_off = 5 + ctx_len + 3;
                    if e_off + 3 > msg.len { return false; }
                    let cert_len = big(msg, e_off, 3);
                    if e_off + 3 + cert_len > msg.len { return false; }
                    let cli_der = msg[e_off + 3..e_off + 3 + cert_len];
                    let cli_ok = (if id.ca_cached { x509_verify_signed_by_cached_ca_exp(cli_der, id, true, "", cli_pub, cand_cn, cand_org, cand_cert_na) }
                                  else { x509_verify_signed_by_ca_exp(cli_der, ca_cert_der, true, "", cli_pub, cand_cn, cand_org, cand_cert_na) }) ||
                                 (prev_ca_der.len > 0 && x509_verify_signed_by_ca_exp(cli_der, prev_ca_der, true, "", cli_pub, cand_cn, cand_org, cand_cert_na));
                    if !cli_ok { return false; }
                    got_cv = false;
                }
                transcript.append(msg);
                got_cert = true;
            } else if !got_cv {
                if mtype != 15 || mlen < 6 { return false; }
                let scheme = big(msg, 4, 2);
                let slen = big(msg, 6, 2);
                if scheme != 0x0403 || 8 + slen != msg.len { return false; }
                let cv_h = sha256(transcript[..]);
                var signed_cli: u8[>..] = [];
                for _ in 64 { signed_cli.push(32); }
                signed_cli.append("TLS 1.3, client CertificateVerify");
                signed_cli.push(0);
                signed_cli.append(cv_h[..]);
                if !ecdsa_verify_p256(cli_pub[..], signed_cli[..], msg[8..8 + slen]) { return false; }
                transcript.append(msg);
                got_cv = true;
                mtls_ok = true;
            } else {
                if mtype != 20 || mlen != 32 { return false; }
                let c_fin_key = derive(c_hs[..], "finished", "", 32);
                let c_fin_h = sha256(transcript[..]);
                let exp_vd = auth(c_fin_key[..], c_fin_h[..]);
                var diff: u8 = 0;
                for i in 32 { diff |= exp_vd[i] ^ msg[4 + i]; }
                if diff != 0 { return false; }
                transcript.append(msg);
                install(ch.tx, s_ap[..]);
                install(ch.rx, c_ap[..]);
                client_cn.clear();
                client_org.clear();
                if mtls_ok {
                    client_cn.append(cand_cn[..]);
                    client_org.append(cand_org[..]);
                }
                // Issue RFC 8446 §4.6.1 NewSessionTicket post-handshake when server ticket key is configured.
                if use_tickets {
                    let fin_tr = sha256(transcript[..]);
                    let res_master = derive(master[..], "res master", fin_tr[..], 32);
                    var nst_rand: u8[12] = [0; 12];
                    if random_bytes(nst_rand[..]) {
                        let new_psk = derive(res_master[..], "resumption", nst_rand[0..8], 32);
                        let age_add = ((nst_rand[8] as u64) << 24) | ((nst_rand[9] as u64) << 16) |
                                      ((nst_rand[10] as u64) << 8) | (nst_rand[11] as u64);
                        let issued_s = clock_ns() / 1000000000;
                        let expires_s = issued_s + 300;
                        var tblob: u8[>..] = [];
                        if seal_session_ticket(tkey[..], ticket_aad[..], new_psk[..], issued_s, expires_s,
                                               if mtls_ok { cand_cert_na } else { 0 }, age_add,
                                               mtls_ok, client_cn[..], client_org[..], tblob) {
                            var nst_body: u8[>..] = [];
                            put32(nst_body, 300);
                            put32(nst_body, age_add);
                            nst_body.push(8);
                            nst_body.append(nst_rand[0..8]);
                            put16(nst_body, tblob.len);
                            nst_body.append(tblob[..]);
                            put16(nst_body, 0); // no ticket extensions
                            var nst_msg: u8[>..] = [];
                            nst_msg.push(4);
                            put24(nst_msg, nst_body.len);
                            nst_msg.append(nst_body[..]);
                            var nst_wire: u8[>..] = [];
                            if protect(ch.tx, 22, nst_msg[..], nst_wire) {
                                let _ = await write_all_async(fd, nst_wire[..], timeout_ms);
                            }
                        }
                    }
                }
                return true;
            }
        }
    }
    return false;
}

// Parse ServerHello accepting both empty and non-empty legacy_session_id and arbitrary extension order.
fn parse_server_hello_flex(sh: const u8[:], peer_x25519: u8[:]) -> bool {
    if sh.len < 44 || sh[0] != 2 || peer_x25519.len != 32 { return false; }
    if 4 + big(sh, 1, 3) != sh.len { return false; }
    var off: i64 = 38;
    let sid_len = sh[off] as i64;
    off += 1 + sid_len;
    if off + 5 > sh.len { return false; }
    if big(sh, off, 2) != 0x1303 || sh[off + 2] != 0 { return false; }
    off += 3;
    let ext_len = big(sh, off, 2);
    off += 2;
    let ext_end = off + ext_len;
    if ext_end != sh.len { return false; }
    var has_v = false;
    var has_ks = false;
    while off + 4 <= ext_end {
        let et = big(sh, off, 2);
        let el = big(sh, off + 2, 2);
        off += 4;
        if off + el > ext_end { return false; }
        if et == 0x002b && el == 2 && big(sh, off, 2) == 0x0304 { has_v = true; }
        else if et == 0x0033 && el == 36 && big(sh, off, 2) == 0x001d && big(sh, off + 2, 2) == 32 {
            for i in 32 { peer_x25519[i] = sh[off + 4 + i]; }
            has_ks = true;
        }
        off += el;
    }
    return has_v && has_ks;
}

// Pure-K RFC 8446 TLS 1.3 Client Handshake (shared core for server-auth and mutual TLS).
fn tls13_client_handshake_inner(fd: i64, host: const u8[:], ca_cert_der: const u8[:],
                                cli_cert_der: const u8[:], cli_key_sec1: const u8[:],
                                ch: Channel&, alt_ca_der: const u8[:],
                                insecure_skip_verify: bool) -> bool {
    reset(ch);
    var ent: u8[64] = [0; 64];
    if fd <= 0 || !random_bytes(ent[..]) { return false; }
    var base9: u8[32] = [0; 32];
    base9[0] = 9;
    var cli_pub: u8[32]  = [0; 32];
    var hello:   u8[>..] = [];
    if !x25519(ent[32..], base9[..], cli_pub[..]) || !client_hello(host, ent[..32], cli_pub[..], hello, false, insecure_skip_verify) { return false; }

    var pkt: u8[>..] = [];
    pkt.push(22); put16(pkt, 0x0301); put16(pkt, hello.len);
    pkt.append(hello[..]);
    if !write_all(fd, pkt[..]) { return false; }

    if !receive_record(fd, pkt) || pkt[0] != 22 { return false; }
    var srv_pub: u8[32] = [0; 32];
    if !parse_server_hello_flex(pkt[5..], srv_pub[..]) { return false; }
    var shared: u8[32] = [0; 32];
    if !x25519(ent[32..], srv_pub[..], shared[..]) { return false; }

    var transcript: u8[>..] = [];
    transcript.append(hello[..]);
    transcript.append(pkt[5..]);

    let zeros: u8[32] = [0; 32];
    let empty_h = sha256("");
    let early = auth(zeros[..], zeros[..]);
    let salt = derive(early[..], "derived", empty_h[..], 32);
    let hand = auth(salt[..], shared[..]);
    let hh = sha256(transcript[..]);
    let s_hs = derive(hand[..], "s hs traffic", hh[..], 32);
    let c_hs = derive(hand[..], "c hs traffic", hh[..], 32);

    var hs_rx = Session { .. };
    var hs_tx = Session { .. };
    install(hs_rx, s_hs[..]);
    install(hs_tx, c_hs[..]);

    var plain: u8[>..] = [];
    var pos:   i64     = 0;
    var got_ee = false;
    var got_cert = false;
    var got_cv = false;
    var saw_cert_req = false;
    var srv_cert_pub: u8[>..] = [];

    for _ in 32 {
        if !receive_record(fd, pkt) { return false; }
        if pkt[0] == 20 { continue; }
        if pkt[0] != 23 { return false; }
        if !decrypt(hs_rx, pkt[..], 22, plain) { return false; }

        while pos + 4 <= plain.len {
            let mtype = plain[pos];
            let mlen = big(plain, pos + 1, 3);
            if pos + 4 + mlen > plain.len { break; }
            let msg = plain[pos..pos + 4 + mlen];
            pos += 4 + mlen;

            if !got_ee {
                if mtype != 8 { return false; }
                transcript.append(msg);
                got_ee = true;
            } else if !got_cert && mtype == 13 {
                saw_cert_req = true;
                transcript.append(msg);
            } else if !got_cert {
                if mtype != 11 || mlen < 7 { return false; }
                let ctx_l = msg[4] as i64;
                if 5 + ctx_l + 3 > msg.len { return false; }
                let clist_l = big(msg, 5 + ctx_l, 3);
                let clist_end = 5 + ctx_l + 3 + clist_l;
                if clist_end > msg.len || clist_l < 5 { return false; }
                var cpos_c = 5 + ctx_l + 3;
                var cert_offs: i64[4] = [0; 4];
                var cert_lens: i64[4] = [0; 4];
                var cert_cnt: i64 = 0;
                while cpos_c + 3 <= clist_end && cert_cnt < 4 {
                    let cl = big(msg, cpos_c, 3);
                    cpos_c += 3;
                    if cpos_c + cl + 2 > clist_end { return false; }
                    cert_offs[cert_cnt] = cpos_c;
                    cert_lens[cert_cnt] = cl;
                    cert_cnt += 1;
                    cpos_c += cl;
                    let exl = big(msg, cpos_c, 2);
                    cpos_c += 2 + exl;
                    if cpos_c > clist_end { return false; }
                }
                if cert_cnt == 0 { return false; }
                let srv_der = msg[cert_offs[0]..cert_offs[0] + cert_lens[0]];
                var scn: u8[>..] = []; var sorg: u8[>..] = [];
                if ca_cert_der.len > 0 {
                    var ok_srv = x509_verify_signed_by_ca(srv_der, ca_cert_der, false, host, srv_cert_pub, scn, sorg);
                    if !ok_srv && alt_ca_der.len > 0 {
                        ok_srv = x509_verify_signed_by_ca(srv_der, alt_ca_der, false, host, srv_cert_pub, scn, sorg);
                    }
                    // Support 1-2 intermediate CAs in TLS Certificate chain -> trusted root CA
                    if !ok_srv && cert_cnt >= 2 {
                        let inter1 = msg[cert_offs[1]..cert_offs[1] + cert_lens[1]];
                        var inter_ok = x509_verify_intermediate_ca(inter1, ca_cert_der) ||
                                       (alt_ca_der.len > 0 && x509_verify_intermediate_ca(inter1, alt_ca_der));
                        if !inter_ok && cert_cnt >= 3 {
                            let inter2 = msg[cert_offs[2]..cert_offs[2] + cert_lens[2]];
                            let root2_ok = x509_verify_intermediate_ca(inter2, ca_cert_der) ||
                                           (alt_ca_der.len > 0 && x509_verify_intermediate_ca(inter2, alt_ca_der));
                            if root2_ok { inter_ok = x509_verify_intermediate_ca(inter1, inter2); }
                        }
                        if inter_ok {
                            ok_srv = x509_verify_signed_by_ca(srv_der, inter1, false, host, srv_cert_pub, scn, sorg);
                        }
                    }
                    if !ok_srv && !insecure_skip_verify { return false; }
                } else if !insecure_skip_verify {
                    return false;
                }
                transcript.append(msg);
                got_cert = true;
            } else if !got_cv {
                if mtype != 15 || mlen < 6 { return false; }
                let scheme = big(msg, 4, 2);
                let slen = big(msg, 6, 2);
                if 8 + slen != msg.len { return false; }
                if scheme == 0x0403 && srv_cert_pub.len > 0 {
                    let cv_h = sha256(transcript[..]);
                    var signed_srv: u8[>..] = [];
                    for _ in 64 { signed_srv.push(32); }
                    signed_srv.append("TLS 1.3, server CertificateVerify");
                    signed_srv.push(0);
                    signed_srv.append(cv_h[..]);
                    if !ecdsa_verify_p256(srv_cert_pub[..], signed_srv[..], msg[8..8 + slen]) { return false; }
                } else if !insecure_skip_verify {
                    return false;
                }
                transcript.append(msg);
                got_cv = true;
            } else {
                if mtype != 20 || mlen != 32 { return false; }
                let s_fk = derive(s_hs[..], "finished", "", 32);
                let s_fh = sha256(transcript[..]);
                let exp_vd = auth(s_fk[..], s_fh[..]);
                var diff: u8 = 0;
                for i in 32 { diff |= exp_vd[i] ^ msg[4 + i]; }
                if diff != 0 { return false; }
                transcript.append(msg);

                let full_srv = sha256(transcript[..]);
                let msalt = derive(hand[..], "derived", empty_h[..], 32);
                let master = auth(msalt[..], zeros[..]);
                let c_ap = derive(master[..], "c ap traffic", full_srv[..], 32);
                let s_ap = derive(master[..], "s ap traffic", full_srv[..], 32);

                // Send client flight: Certificate + CertificateVerify (if requested and supplied) or empty Certificate + Finished
                var cflight: u8[>..] = [];
                if saw_cert_req {
                    if cli_cert_der.len > 0 || cli_key_sec1.len > 0 {
                        if !client_proof(cli_cert_der, cli_key_sec1, transcript, cflight) { return false; }
                    } else {
                        let empty_cert: u8[8] = [11, 0, 0, 4, 0, 0, 0, 0];
                        cflight.append(empty_cert[..]);
                        transcript.append(empty_cert[..]);
                    }
                }
                let c_fk = derive(c_hs[..], "finished", "", 32);
                let c_fh = sha256(transcript[..]);
                let c_vd = auth(c_fk[..], c_fh[..]);
                cflight.push(20); put24(cflight, 32); cflight.append(c_vd[..]);

                var reply_wire: u8[>..] = [];
                if !protect(hs_tx, 22, cflight[..], reply_wire) || !write_all(fd, reply_wire[..]) { return false; }
                install(ch.tx, c_ap[..]);
                install(ch.rx, s_ap[..]);
                return true;
            }
        }
    }
    return false;
}

// Pure-K RFC 8446 TLS 1.3 Client Handshake (verified against ca_cert_der; sends empty Certificate if server requests optional mTLS).
fn tls13_client_handshake(fd: i64, host: const u8[:], ca_cert_der: const u8[:], ch: Channel&,
                          alt_ca_der: const u8[:] = "", insecure_skip_verify: bool = false) -> bool {
    return tls13_client_handshake_inner(fd, host, ca_cert_der, "", "", ch, alt_ca_der, insecure_skip_verify);
}

// Pure-K RFC 8446 TLS 1.3 Mutual TLS Client Handshake (sends P-256 or Ed25519 Certificate + CertificateVerify when server sends CertificateRequest).
fn tls13_client_handshake_mtls(fd: i64, host: const u8[:], ca_cert_der: const u8[:],
                               cli_cert_der: const u8[:], cli_key_sec1: const u8[:],
                               ch: Channel&, alt_ca_der: const u8[:] = "",
                               insecure_skip_verify: bool = false) -> bool {
    return tls13_client_handshake_inner(fd, host, ca_cert_der, cli_cert_der, cli_key_sec1, ch, alt_ca_der, insecure_skip_verify);
}
