namespace modular;
import std;
// Little-endian base-2^32 limbs. Zero-BCE 8-limb CIOS Montgomery arithmetic for P-256.
struct Num { w: u64[8] = [0; 8] }
struct Field { n: i64, modulus: Num, inv: u64, one: Num, r2: Num = Num { .. } }
let MASK: u64 = 0xffffffff;

inline fn load(s: const u8[:]) -> Num {
    var a = Num { .. };
    let len = s.len;
    for i in len {
        let idx = (i >> 2) & 7;
        a.w[idx] |= (s[len - 1 - i] as u64) << ((i & 3) << 3);
    }
    return a;
}

inline fn store(a: Num, dst: u8[:]) {
    let len = dst.len;
    for i in len {
        let idx = (i >> 2) & 7;
        dst[len - 1 - i] = ((a.w[idx] >> ((i & 3) << 3)) & 255) as! u8;
    }
}

inline fn small(v: u64) -> Num { var a = Num { .. }; a.w[0] = v; return a; }

inline fn cmp(a: Num, b: Num, n: i64) -> i64 {
    var j = n;
    while j > 0 {
        j -= 1;
        let idx = j & 7;
        if a.w[idx] != b.w[idx] { return if a.w[idx] < b.w[idx] { -1 } else { 1 }; }
    }
    return 0;
}

inline fn zero(a: Num, n: i64) -> bool {
    return (a.w[0] | a.w[1] | a.w[2] | a.w[3] | a.w[4] | a.w[5] | a.w[6] | a.w[7]) == 0;
}

inline fn subtract(a: Num,b: Num,z: Num&) -> u64 {
    var borrow: u64 = 0;
    for i in 8 {
        let v = a.w[i] - b.w[i] - borrow;
        z.w[i] = v & MASK;
        borrow = v >> 63;
    }
    return borrow;
}

inline fn sub_raw(a: Num,b: Num,n: i64) -> Num {
    var z = Num { .. };
    let _ = subtract(a,b,z);
    return z;
}

inline fn choose(a: Num,b: Num,bit_value: u64) -> Num {
    let mask = bit_value * MASK;
    var z = Num { .. };
    for i in 8 { z.w[i] = a.w[i] ^ ((a.w[i] ^ b.w[i]) & mask); }
    return z;
}

// The caller supplies a value below twice the modulus, including its
// carry limb. Compute both candidates before selecting the canonical one.
inline fn normalize(f: const Field&,z: Num,carry: u64) -> Num {
    var reduced = Num { .. };
    let borrow = subtract(z,f.modulus,reduced);
    return choose(z,reduced,carry | (borrow ^ 1));
}

inline fn add_raw(a: Num, b: Num, n: i64, z: Num&) -> u64 {
    var carry: u64 = 0;
    for i in 8 {
        let v = a.w[i] + b.w[i] + carry;
        z.w[i] = v & MASK; carry = v >> 32;
    }
    return carry;
}

inline fn add(f: const Field&, a: Num, b: Num) -> Num {
    var z = Num { .. }; let carry = add_raw(a, b, 8, z);
    return normalize(f,z,carry);
}

inline fn sub(f: const Field&, a: Num, b: Num) -> Num {
    var diff = Num { .. };
    let borrow = subtract(a,b,diff);
    var corrected = Num { .. };
    let _ = add_raw(diff,f.modulus,8,corrected);
    return choose(diff,corrected,borrow);
}

inline fn enter(f: const Field&, x: Num) -> Num {
    return mul_core(f, x, f.r2);
}

fn field(modulus: const u8[:]) -> Field {
    let m = load(modulus); var inv: u64 = 1; for j in 5 { inv *= 2 - m.w[0] * inv; }
    var f = Field { n: 8, modulus: m, inv: (0 - inv) & MASK, one: Num { .. }, r2: Num { .. } };
    var a = small(1); for j in 256 { a = add(f, a, a); } f.one = a;
    for j in 256 { a = add(f, a, a); } f.r2 = a;
    return f;
}

// Register-scalar 8-limb CIOS Montgomery multiply (zero scratch array, zero BCE!)
fn mul_into(f: const Field&, a: const Num&, b: const Num&, out: Num&) {
    let b0 = b.w[0]; let b1 = b.w[1]; let b2 = b.w[2]; let b3 = b.w[3];
    let b4 = b.w[4]; let b5 = b.w[5]; let b6 = b.w[6]; let b7 = b.w[7];
    let m0 = f.modulus.w[0]; let m1 = f.modulus.w[1]; let m2 = f.modulus.w[2]; let m3 = f.modulus.w[3];
    let m4 = f.modulus.w[4]; let m5 = f.modulus.w[5]; let m6 = f.modulus.w[6]; let m7 = f.modulus.w[7];
    let inv = f.inv;
    var t0: u64 = 0; var t1: u64 = 0; var t2: u64 = 0; var t3: u64 = 0;
    var t4: u64 = 0; var t5: u64 = 0; var t6: u64 = 0; var t7: u64 = 0; var t8: u64 = 0;
    for i in 8 {
        let ai = a.w[i];
        var v = t0 + ai * b0; t0 = v & MASK; var c = v >> 32;
        v = t1 + ai * b1 + c; t1 = v & MASK; c = v >> 32;
        v = t2 + ai * b2 + c; t2 = v & MASK; c = v >> 32;
        v = t3 + ai * b3 + c; t3 = v & MASK; c = v >> 32;
        v = t4 + ai * b4 + c; t4 = v & MASK; c = v >> 32;
        v = t5 + ai * b5 + c; t5 = v & MASK; c = v >> 32;
        v = t6 + ai * b6 + c; t6 = v & MASK; c = v >> 32;
        v = t7 + ai * b7 + c; t7 = v & MASK; c = v >> 32;
        let s1 = t8 + c; let tn = s1 & MASK; let tn1 = s1 >> 32;
        let q = (t0 * inv) & MASK;
        v = t0 + q * m0; c = v >> 32;
        v = t1 + q * m1 + c; t0 = v & MASK; c = v >> 32;
        v = t2 + q * m2 + c; t1 = v & MASK; c = v >> 32;
        v = t3 + q * m3 + c; t2 = v & MASK; c = v >> 32;
        v = t4 + q * m4 + c; t3 = v & MASK; c = v >> 32;
        v = t5 + q * m5 + c; t4 = v & MASK; c = v >> 32;
        v = t6 + q * m6 + c; t5 = v & MASK; c = v >> 32;
        v = t7 + q * m7 + c; t6 = v & MASK; c = v >> 32;
        let s2 = tn + c; t7 = s2 & MASK; t8 = tn1 + (s2 >> 32);
    }
    var v0 = t0 - m0; let r0 = v0 & MASK; var brw = v0 >> 63;
    var v1 = t1 - m1 - brw; let r1 = v1 & MASK; brw = v1 >> 63;
    var v2 = t2 - m2 - brw; let r2 = v2 & MASK; brw = v2 >> 63;
    var v3 = t3 - m3 - brw; let r3 = v3 & MASK; brw = v3 >> 63;
    var v4 = t4 - m4 - brw; let r4 = v4 & MASK; brw = v4 >> 63;
    var v5 = t5 - m5 - brw; let r5 = v5 & MASK; brw = v5 >> 63;
    var v6 = t6 - m6 - brw; let r6 = v6 & MASK; brw = v6 >> 63;
    var v7 = t7 - m7 - brw; let r7 = v7 & MASK; brw = v7 >> 63;
    let mask = (t8 | (brw ^ 1)) * MASK;
    out.w[0] = t0 ^ ((t0 ^ r0) & mask);
    out.w[1] = t1 ^ ((t1 ^ r1) & mask);
    out.w[2] = t2 ^ ((t2 ^ r2) & mask);
    out.w[3] = t3 ^ ((t3 ^ r3) & mask);
    out.w[4] = t4 ^ ((t4 ^ r4) & mask);
    out.w[5] = t5 ^ ((t5 ^ r5) & mask);
    out.w[6] = t6 ^ ((t6 ^ r6) & mask);
    out.w[7] = t7 ^ ((t7 ^ r7) & mask);
}

fn mul(f: const Field&, a: Num, b: Num) -> Num {
    var out = Num { .. };
    mul_into(f, a, b, out);
    return out;
}

inline fn mul_core(f: const Field&, a: Num, b: Num) -> Num {
    var out = Num { .. };
    mul_into(f, a, b, out);
    return out;
}

inline fn leave(f: const Field&, a: Num) -> Num { return mul(f, a, small(1)); }
inline fn bit(a: Num, pos: i64) -> bool { return ((a.w[(pos >> 5) & 7] >> (pos & 31)) & 1) != 0; }
fn power(f: const Field&, base: Num, exponent: Num, bits: i64) -> Num {
    var v = f.one; var i = bits; while i > 0 { i -= 1; v = mul(f, v, v); if bit(exponent, i) { v = mul(f, v, base); } } return v;
}
