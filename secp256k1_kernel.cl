// Portable OpenCL 1.2 Kernel for Dormant Bitcoin Hunter
// Implements:
//   - 4x64-bit secp256k1 field arithmetic (using native ulong + mul_hi)
//   - Batch Affine Point Addition (P + j*G) with Montgomery's Batch Modular Inversion
//   - 6-way GLV Endomorphism + Curve Negation Symmetry (6 keys / 12 addresses per EC step)
//   - Register-only SHA-256 (33-byte compressed & 65-byte uncompressed) + RIPEMD-160
//   - Two-stage GPU lookup: L1/L2 Bloom filter + 64-bit open-addressed hash table

#ifndef BATCH_STEPS
#define BATCH_STEPS 32
#endif

#ifndef BLOOM_BITS_MASK
#define BLOOM_BITS_MASK 0xFFFFFU   // 1,048,576 bits = 128 KB
#endif

#ifndef TABLE_MASK
#define TABLE_MASK 0x1FFFFU        // 131,072 entries = 1 MB
#endif

#define MAX_HITS 64

// secp256k1 prime P = 2^256 - 0x1000003D1
#define SECP_P0 0xFFFFFFFEFFFFFC2FUL
#define SECP_P1 0xFFFFFFFFFFFFFFFFUL
#define SECP_P2 0xFFFFFFFFFFFFFFFFUL
#define SECP_P3 0xFFFFFFFFFFFFFFFFUL
#define SECP_C  0x00000001000003D1UL

// GLV endomorphism cube roots of unity in F_p: beta^3 == 1 (mod p)
#define GLV_B0  0xC1396C28719501EEUL
#define GLV_B1  0x9CF0497512F58995UL
#define GLV_B2  0x6E64479EAC3434E9UL
#define GLV_B3  0x7AE96A2B657C0710UL

// beta^2 mod p
#define GLV_B20 0x3EC693D68E6AFA40UL
#define GLV_B21 0x630FB68AED0A766AUL
#define GLV_B22 0x919BB86153CBCB16UL
#define GLV_B23 0x851695D49A83F8EFUL

typedef struct {
    ulong v[4]; // little-endian 64-bit limbs
} fe_t;

typedef struct {
    uint tid;
    uint step;          // 1..BATCH_STEPS
    uint sym_id;        // 0:k, 1:n-k, 2:lam*k, 3:n-lam*k, 4:lam^2*k, 5:n-lam^2*k
    uint is_compressed; // 1 = compressed, 0 = uncompressed
    uint hash160[5];    // 20-byte RIPEMD-160 digest (5 little-endian uints)
} hit_t;

// ---------------------------------------------------------------------------
// 256-bit Field Arithmetic mod P (secp256k1)
// ---------------------------------------------------------------------------

inline int fe_gte_p(const fe_t a) {
    return (a.v[3] == SECP_P3) && (a.v[2] == SECP_P2) && (a.v[1] == SECP_P1) && (a.v[0] >= SECP_P0);
}

inline fe_t fe_normalize(fe_t a) {
    if (fe_gte_p(a)) {
        ulong s0 = a.v[0] + SECP_C;
        ulong c  = (s0 < a.v[0]) ? 1UL : 0UL;
        ulong s1 = a.v[1] + c; c = (s1 < a.v[1]) ? 1UL : 0UL;
        ulong s2 = a.v[2] + c; c = (s2 < a.v[2]) ? 1UL : 0UL;
        ulong s3 = a.v[3] + c;
        a.v[0] = s0; a.v[1] = s1; a.v[2] = s2; a.v[3] = s3;
    }
    return a;
}

inline fe_t fe_add(const fe_t a, const fe_t b) {
    fe_t r;
    ulong c = 0UL;
    ulong t, c1, c2;

    t = a.v[0] + b.v[0]; c1 = (t < a.v[0]); r.v[0] = t; c = c1;
    t = a.v[1] + b.v[1]; c1 = (t < a.v[1]); r.v[1] = t + c; c2 = (r.v[1] < t); c = c1 + c2;
    t = a.v[2] + b.v[2]; c1 = (t < a.v[2]); r.v[2] = t + c; c2 = (r.v[2] < t); c = c1 + c2;
    t = a.v[3] + b.v[3]; c1 = (t < a.v[3]); r.v[3] = t + c; c2 = (r.v[3] < t); c = c1 + c2;

    if (c || fe_gte_p(r)) {
        ulong s0 = r.v[0] + SECP_C; ulong cc = (s0 < r.v[0]);
        ulong s1 = r.v[1] + cc;     cc = (s1 < r.v[1]);
        ulong s2 = r.v[2] + cc;     cc = (s2 < r.v[2]);
        ulong s3 = r.v[3] + cc;
        r.v[0] = s0; r.v[1] = s1; r.v[2] = s2; r.v[3] = s3;
    }
    return r;
}

inline fe_t fe_sub(const fe_t a, const fe_t b) {
    fe_t r;
    ulong br = 0UL;
    ulong t, b1, b2;

    t = a.v[0] - b.v[0]; b1 = (a.v[0] < b.v[0]); r.v[0] = t; br = b1;
    t = a.v[1] - b.v[1]; b1 = (a.v[1] < b.v[1]); r.v[1] = t - br; b2 = (t < br); br = b1 + b2;
    t = a.v[2] - b.v[2]; b1 = (a.v[2] < b.v[2]); r.v[2] = t - br; b2 = (t < br); br = b1 + b2;
    t = a.v[3] - b.v[3]; b1 = (a.v[3] < b.v[3]); r.v[3] = t - br; b2 = (t < br); br = b1 + b2;

    if (br) {
        // Add P == subtract SECP_C mod 2^256
        ulong s0 = r.v[0] - SECP_C; ulong bb = (r.v[0] < SECP_C);
        ulong s1 = r.v[1] - bb;     bb = (r.v[1] < bb);
        ulong s2 = r.v[2] - bb;     bb = (r.v[2] < bb);
        ulong s3 = r.v[3] - bb;
        r.v[0] = s0; r.v[1] = s1; r.v[2] = s2; r.v[3] = s3;
    }
    return r;
}

inline fe_t fe_neg(const fe_t a) {
    if ((a.v[0] | a.v[1] | a.v[2] | a.v[3]) == 0UL) {
        return a;
    }
    fe_t p;
    p.v[0] = SECP_P0; p.v[1] = SECP_P1; p.v[2] = SECP_P2; p.v[3] = SECP_P3;
    return fe_sub(p, a);
}

// Accumulate (a * b) into (lo, hi) with carry into extra
#define MULADD(a, b, r0, r1, r2) do { \
    ulong _lo = (a) * (b); \
    ulong _hi = mul_hi((a), (b)); \
    (r0) += _lo; \
    ulong _c = ((r0) < _lo) ? 1UL : 0UL; \
    (r1) += _hi; \
    ulong _c2 = ((r1) < _hi) ? 1UL : 0UL; \
    (r1) += _c; \
    _c2 += ((r1) < _c) ? 1UL : 0UL; \
    (r2) += _c2; \
} while (0)

inline fe_t fe_mul(const fe_t a, const fe_t b) {
    ulong t[8];
    ulong r0 = 0UL, r1 = 0UL, r2 = 0UL;

    // Column 0
    MULADD(a.v[0], b.v[0], r0, r1, r2);
    t[0] = r0; r0 = r1; r1 = r2; r2 = 0UL;

    // Column 1
    MULADD(a.v[0], b.v[1], r0, r1, r2);
    MULADD(a.v[1], b.v[0], r0, r1, r2);
    t[1] = r0; r0 = r1; r1 = r2; r2 = 0UL;

    // Column 2
    MULADD(a.v[0], b.v[2], r0, r1, r2);
    MULADD(a.v[1], b.v[1], r0, r1, r2);
    MULADD(a.v[2], b.v[0], r0, r1, r2);
    t[2] = r0; r0 = r1; r1 = r2; r2 = 0UL;

    // Column 3
    MULADD(a.v[0], b.v[3], r0, r1, r2);
    MULADD(a.v[1], b.v[2], r0, r1, r2);
    MULADD(a.v[2], b.v[1], r0, r1, r2);
    MULADD(a.v[3], b.v[0], r0, r1, r2);
    t[3] = r0; r0 = r1; r1 = r2; r2 = 0UL;

    // Column 4
    MULADD(a.v[1], b.v[3], r0, r1, r2);
    MULADD(a.v[2], b.v[2], r0, r1, r2);
    MULADD(a.v[3], b.v[1], r0, r1, r2);
    t[4] = r0; r0 = r1; r1 = r2; r2 = 0UL;

    // Column 5
    MULADD(a.v[2], b.v[3], r0, r1, r2);
    MULADD(a.v[3], b.v[2], r0, r1, r2);
    t[5] = r0; r0 = r1; r1 = r2; r2 = 0UL;

    // Column 6
    MULADD(a.v[3], b.v[3], r0, r1, r2);
    t[6] = r0;
    t[7] = r1;

    // Reduce 512-bit t[0..7] mod P using 2^256 == SECP_C (mod P)
    // First pass: t[0..3] += t[4..7] * SECP_C
    ulong c0 = 0UL, c1 = 0UL, c2 = 0UL;
    ulong u[4];

    c0 = t[0];
    MULADD(t[4], SECP_C, c0, c1, c2);
    u[0] = c0; c0 = c1; c1 = c2; c2 = 0UL;

    c0 += t[1]; if (c0 < t[1]) c1++;
    MULADD(t[5], SECP_C, c0, c1, c2);
    u[1] = c0; c0 = c1; c1 = c2; c2 = 0UL;

    c0 += t[2]; if (c0 < t[2]) c1++;
    MULADD(t[6], SECP_C, c0, c1, c2);
    u[2] = c0; c0 = c1; c1 = c2; c2 = 0UL;

    c0 += t[3]; if (c0 < t[3]) c1++;
    MULADD(t[7], SECP_C, c0, c1, c2);
    u[3] = c0;
    ulong ov = c1; // at most ~34 bits

    // Second pass: u[0..3] += ov * SECP_C
    ulong ov_lo = ov * SECP_C;
    ulong ov_hi = mul_hi(ov, SECP_C);

    fe_t res;
    ulong cc;
    res.v[0] = u[0] + ov_lo; cc = (res.v[0] < u[0]) ? 1UL : 0UL;
    ulong s1 = u[1] + ov_hi; ulong cc1 = (s1 < u[1]) ? 1UL : 0UL;
    res.v[1] = s1 + cc;      cc = cc1 + ((res.v[1] < s1) ? 1UL : 0UL);
    res.v[2] = u[2] + cc;    cc = (res.v[2] < u[2]) ? 1UL : 0UL;
    res.v[3] = u[3] + cc;    cc = (res.v[3] < u[3]) ? 1UL : 0UL;

    if (cc || fe_gte_p(res)) {
        ulong z0 = res.v[0] + SECP_C; cc = (z0 < res.v[0]);
        ulong z1 = res.v[1] + cc;     cc = (z1 < res.v[1]);
        ulong z2 = res.v[2] + cc;     cc = (z2 < res.v[2]);
        ulong z3 = res.v[3] + cc;
        res.v[0] = z0; res.v[1] = z1; res.v[2] = z2; res.v[3] = z3;
    }
    return res;
}

inline fe_t fe_sqr(const fe_t a) {
    return fe_mul(a, a);
}

inline fe_t fe_sqr_n(fe_t a, int n) {
    for (int i = 0; i < n; i++) {
        a = fe_sqr(a);
    }
    return a;
}

// Modular inverse via Fermat's Little Theorem: a^(P - 2) mod P
// Optimal secp256k1 addition chain: 255 squarings + 14 multiplications (branchless)
inline fe_t fe_inv(const fe_t a) {
    fe_t x2   = fe_mul(fe_sqr(a), a);
    fe_t x3   = fe_mul(fe_sqr(x2), a);
    fe_t x6   = fe_mul(fe_sqr_n(x3, 3), x3);
    fe_t x9   = fe_mul(fe_sqr_n(x6, 3), x3);
    fe_t x11  = fe_mul(fe_sqr_n(x9, 2), x2);
    fe_t x22  = fe_mul(fe_sqr_n(x11, 11), x11);
    fe_t x44  = fe_mul(fe_sqr_n(x22, 22), x22);
    fe_t x88  = fe_mul(fe_sqr_n(x44, 44), x44);
    fe_t x176 = fe_mul(fe_sqr_n(x88, 88), x88);
    fe_t x220 = fe_mul(fe_sqr_n(x176, 44), x44);
    fe_t x223 = fe_mul(fe_sqr_n(x220, 3), x3);

    fe_t t = fe_sqr_n(x223, 23);
    t = fe_mul(t, x22);
    t = fe_sqr_n(t, 5);
    t = fe_mul(t, a);
    t = fe_sqr_n(t, 3);
    t = fe_mul(t, x2);
    t = fe_sqr_n(t, 2);
    t = fe_mul(t, a);
    return t;
}

// ---------------------------------------------------------------------------
// Register-Only SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

__constant uint SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

#define ROR32(x, n) rotate((uint)(x), (uint)(32 - (n)))
#define ROL32(x, n) rotate((uint)(x), (uint)(n))
#define BSWAP32(x)  ((((x) & 0xFFU) << 24) | (((x) & 0xFF00U) << 8) | (((x) >> 8) & 0xFF00U) | (((x) >> 24) & 0xFFU))

inline void sha256_transform(uint state[8], const uint block[16]) {
    uint w[16];
    for (int i = 0; i < 16; i++) w[i] = block[i];

    uint a = state[0], b = state[1], c = state[2], d = state[3];
    uint e = state[4], f = state[5], g = state[6], h = state[7];

    #pragma unroll 4
    for (int i = 0; i < 64; i++) {
        uint wi;
        if (i < 16) {
            wi = w[i];
        } else {
            uint w15 = w[(i - 15) & 15];
            uint w2  = w[(i - 2)  & 15];
            uint s0  = ROR32(w15, 7) ^ ROR32(w15, 18) ^ (w15 >> 3);
            uint s1  = ROR32(w2, 17) ^ ROR32(w2, 19)  ^ (w2 >> 10);
            wi = w[(i - 16) & 15] + s0 + w[(i - 7) & 15] + s1;
            w[i & 15] = wi;
        }
        uint S1  = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint ch  = (e & f) ^ ((~e) & g);
        uint t1  = h + S1 + ch + SHA256_K[i] + wi;
        uint S0  = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint maj = (a & b) ^ (a & c) ^ (b & c);
        uint t2  = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

inline void sha256_compressed(uint prefix, const fe_t x, uint digest[8]) {
    uint x0 = (uint)(x.v[3] >> 32), x1 = (uint)x.v[3];
    uint x2 = (uint)(x.v[2] >> 32), x3 = (uint)x.v[2];
    uint x4 = (uint)(x.v[1] >> 32), x5 = (uint)x.v[1];
    uint x6 = (uint)(x.v[0] >> 32), x7 = (uint)x.v[0];

    uint w[16];
    w[0] = (prefix << 24) | (x0 >> 8);
    w[1] = (x0 << 24) | (x1 >> 8);
    w[2] = (x1 << 24) | (x2 >> 8);
    w[3] = (x2 << 24) | (x3 >> 8);
    w[4] = (x3 << 24) | (x4 >> 8);
    w[5] = (x4 << 24) | (x5 >> 8);
    w[6] = (x5 << 24) | (x6 >> 8);
    w[7] = (x6 << 24) | (x7 >> 8);
    w[8] = (x7 << 24) | 0x00800000U;
    w[9] = 0U; w[10] = 0U; w[11] = 0U; w[12] = 0U; w[13] = 0U; w[14] = 0U;
    w[15] = 264U; // 33 * 8 bits

    digest[0] = 0x6a09e667U; digest[1] = 0xbb67ae85U; digest[2] = 0x3c6ef372U; digest[3] = 0xa54ff53aU;
    digest[4] = 0x510e527fU; digest[5] = 0x9b05688cU; digest[6] = 0x1f83d9abU; digest[7] = 0x5be0cd19U;
    sha256_transform(digest, w);
}

inline void sha256_uncompressed(const fe_t x, const fe_t y, uint digest[8]) {
    uint x0 = (uint)(x.v[3] >> 32), x1 = (uint)x.v[3];
    uint x2 = (uint)(x.v[2] >> 32), x3 = (uint)x.v[2];
    uint x4 = (uint)(x.v[1] >> 32), x5 = (uint)x.v[1];
    uint x6 = (uint)(x.v[0] >> 32), x7 = (uint)x.v[0];

    uint y0 = (uint)(y.v[3] >> 32), y1 = (uint)y.v[3];
    uint y2 = (uint)(y.v[2] >> 32), y3 = (uint)y.v[2];
    uint y4 = (uint)(y.v[1] >> 32), y5 = (uint)y.v[1];
    uint y6 = (uint)(y.v[0] >> 32), y7 = (uint)y.v[0];

    uint w[16];
    w[0]  = 0x04000000U | (x0 >> 8);
    w[1]  = (x0 << 24) | (x1 >> 8);
    w[2]  = (x1 << 24) | (x2 >> 8);
    w[3]  = (x2 << 24) | (x3 >> 8);
    w[4]  = (x3 << 24) | (x4 >> 8);
    w[5]  = (x4 << 24) | (x5 >> 8);
    w[6]  = (x5 << 24) | (x6 >> 8);
    w[7]  = (x6 << 24) | (x7 >> 8);
    w[8]  = (x7 << 24) | (y0 >> 8);
    w[9]  = (y0 << 24) | (y1 >> 8);
    w[10] = (y1 << 24) | (y2 >> 8);
    w[11] = (y2 << 24) | (y3 >> 8);
    w[12] = (y3 << 24) | (y4 >> 8);
    w[13] = (y4 << 24) | (y5 >> 8);
    w[14] = (y5 << 24) | (y6 >> 8);
    w[15] = (y6 << 24) | (y7 >> 8);

    digest[0] = 0x6a09e667U; digest[1] = 0xbb67ae85U; digest[2] = 0x3c6ef372U; digest[3] = 0xa54ff53aU;
    digest[4] = 0x510e527fU; digest[5] = 0x9b05688cU; digest[6] = 0x1f83d9abU; digest[7] = 0x5be0cd19U;
    sha256_transform(digest, w);

    w[0] = (y7 << 24) | 0x00800000U;
    w[1] = 0U; w[2] = 0U; w[3] = 0U; w[4] = 0U; w[5] = 0U; w[6] = 0U; w[7] = 0U;
    w[8] = 0U; w[9] = 0U; w[10] = 0U; w[11] = 0U; w[12] = 0U; w[13] = 0U; w[14] = 0U;
    w[15] = 520U; // 65 * 8 bits
    sha256_transform(digest, w);
}

// ---------------------------------------------------------------------------
// Register-Only RIPEMD-160 (32-byte input -> 20-byte HASH160)
// ---------------------------------------------------------------------------

#define RMD_F1(x, y, z) ((x) ^ (y) ^ (z))
#define RMD_F2(x, y, z) (((x) & (y)) | ((~(x)) & (z)))
#define RMD_F3(x, y, z) (((x) | (~(y))) ^ (z))
#define RMD_F4(x, y, z) (((x) & (z)) | ((y) & (~(z))))
#define RMD_F5(x, y, z) ((x) ^ ((y) | (~(z))))

#define RMD_FF(a, b, c, d, e, x, s)  { (a) += RMD_F1((b), (c), (d)) + (x);               (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_GG(a, b, c, d, e, x, s)  { (a) += RMD_F2((b), (c), (d)) + (x) + 0x5a827999U; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_HH(a, b, c, d, e, x, s)  { (a) += RMD_F3((b), (c), (d)) + (x) + 0x6ed9eba1U; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_II(a, b, c, d, e, x, s)  { (a) += RMD_F4((b), (c), (d)) + (x) + 0x8f1bbcdcU; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_JJ(a, b, c, d, e, x, s)  { (a) += RMD_F5((b), (c), (d)) + (x) + 0xa953fd4eU; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }

#define RMD_FFF(a, b, c, d, e, x, s) { (a) += RMD_F1((b), (c), (d)) + (x);               (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_GGG(a, b, c, d, e, x, s) { (a) += RMD_F2((b), (c), (d)) + (x) + 0x7a6d76e9U; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_HHH(a, b, c, d, e, x, s) { (a) += RMD_F3((b), (c), (d)) + (x) + 0x6d703ef3U; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_III(a, b, c, d, e, x, s) { (a) += RMD_F4((b), (c), (d)) + (x) + 0x5c4dd124U; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }
#define RMD_JJJ(a, b, c, d, e, x, s) { (a) += RMD_F5((b), (c), (d)) + (x) + 0x50a28be6U; (a) = ROL32((a), (s)) + (e); (c) = ROL32((c), 10); }

inline void ripemd160_32(const uint sha[8], uint out[5]) {
    uint X[16];
    for (int i = 0; i < 8; i++) X[i] = BSWAP32(sha[i]);
    X[8] = 0x00000080U;
    X[9] = 0U; X[10] = 0U; X[11] = 0U; X[12] = 0U; X[13] = 0U;
    X[14] = 256U;
    X[15] = 0U;

    uint aa = 0x67452301U, bb = 0xefcdab89U, cc = 0x98badcfeU, dd = 0x10325476U, ee = 0xc3d2e1f0U;
    uint aaa = aa, bbb = bb, ccc = cc, ddd = dd, eee = ee;

    // Left rounds
    RMD_FF(aa, bb, cc, dd, ee, X[ 0], 11); RMD_FF(ee, aa, bb, cc, dd, X[ 1], 14);
    RMD_FF(dd, ee, aa, bb, cc, X[ 2], 15); RMD_FF(cc, dd, ee, aa, bb, X[ 3], 12);
    RMD_FF(bb, cc, dd, ee, aa, X[ 4],  5); RMD_FF(aa, bb, cc, dd, ee, X[ 5],  8);
    RMD_FF(ee, aa, bb, cc, dd, X[ 6],  7); RMD_FF(dd, ee, aa, bb, cc, X[ 7],  9);
    RMD_FF(cc, dd, ee, aa, bb, X[ 8], 11); RMD_FF(bb, cc, dd, ee, aa, X[ 9], 13);
    RMD_FF(aa, bb, cc, dd, ee, X[10], 14); RMD_FF(ee, aa, bb, cc, dd, X[11], 15);
    RMD_FF(dd, ee, aa, bb, cc, X[12],  6); RMD_FF(cc, dd, ee, aa, bb, X[13],  7);
    RMD_FF(bb, cc, dd, ee, aa, X[14],  9); RMD_FF(aa, bb, cc, dd, ee, X[15],  8);

    RMD_GG(ee, aa, bb, cc, dd, X[ 7],  7); RMD_GG(dd, ee, aa, bb, cc, X[ 4],  6);
    RMD_GG(cc, dd, ee, aa, bb, X[13],  8); RMD_GG(bb, cc, dd, ee, aa, X[ 1], 13);
    RMD_GG(aa, bb, cc, dd, ee, X[10], 11); RMD_GG(ee, aa, bb, cc, dd, X[ 6],  9);
    RMD_GG(dd, ee, aa, bb, cc, X[15],  7); RMD_GG(cc, dd, ee, aa, bb, X[ 3], 15);
    RMD_GG(bb, cc, dd, ee, aa, X[12],  7); RMD_GG(aa, bb, cc, dd, ee, X[ 0], 12);
    RMD_GG(ee, aa, bb, cc, dd, X[ 9], 15); RMD_GG(dd, ee, aa, bb, cc, X[ 5],  9);
    RMD_GG(cc, dd, ee, aa, bb, X[ 2], 11); RMD_GG(bb, cc, dd, ee, aa, X[14],  7);
    RMD_GG(aa, bb, cc, dd, ee, X[11], 13); RMD_GG(ee, aa, bb, cc, dd, X[ 8], 12);

    RMD_HH(dd, ee, aa, bb, cc, X[ 3], 11); RMD_HH(cc, dd, ee, aa, bb, X[10], 13);
    RMD_HH(bb, cc, dd, ee, aa, X[14],  6); RMD_HH(aa, bb, cc, dd, ee, X[ 4],  7);
    RMD_HH(ee, aa, bb, cc, dd, X[ 9], 14); RMD_HH(dd, ee, aa, bb, cc, X[15],  9);
    RMD_HH(cc, dd, ee, aa, bb, X[ 8], 13); RMD_HH(bb, cc, dd, ee, aa, X[ 1], 15);
    RMD_HH(aa, bb, cc, dd, ee, X[ 2], 14); RMD_HH(ee, aa, bb, cc, dd, X[ 7],  8);
    RMD_HH(dd, ee, aa, bb, cc, X[ 0], 13); RMD_HH(cc, dd, ee, aa, bb, X[ 6],  6);
    RMD_HH(bb, cc, dd, ee, aa, X[13],  5); RMD_HH(aa, bb, cc, dd, ee, X[11], 12);
    RMD_HH(ee, aa, bb, cc, dd, X[ 5],  7); RMD_HH(dd, ee, aa, bb, cc, X[12],  5);

    RMD_II(cc, dd, ee, aa, bb, X[ 1], 11); RMD_II(bb, cc, dd, ee, aa, X[ 9], 12);
    RMD_II(aa, bb, cc, dd, ee, X[11], 14); RMD_II(ee, aa, bb, cc, dd, X[10], 15);
    RMD_II(dd, ee, aa, bb, cc, X[ 0], 14); RMD_II(cc, dd, ee, aa, bb, X[ 8], 15);
    RMD_II(bb, cc, dd, ee, aa, X[12],  9); RMD_II(aa, bb, cc, dd, ee, X[ 4],  8);
    RMD_II(ee, aa, bb, cc, dd, X[13],  9); RMD_II(dd, ee, aa, bb, cc, X[ 3], 14);
    RMD_II(cc, dd, ee, aa, bb, X[ 7],  5); RMD_II(bb, cc, dd, ee, aa, X[15],  6);
    RMD_II(aa, bb, cc, dd, ee, X[14],  8); RMD_II(ee, aa, bb, cc, dd, X[ 5],  6);
    RMD_II(dd, ee, aa, bb, cc, X[ 6],  5); RMD_II(cc, dd, ee, aa, bb, X[ 2], 12);

    RMD_JJ(bb, cc, dd, ee, aa, X[ 4],  9); RMD_JJ(aa, bb, cc, dd, ee, X[ 0], 15);
    RMD_JJ(ee, aa, bb, cc, dd, X[ 5],  5); RMD_JJ(dd, ee, aa, bb, cc, X[ 9], 11);
    RMD_JJ(cc, dd, ee, aa, bb, X[ 7],  6); RMD_JJ(bb, cc, dd, ee, aa, X[12],  8);
    RMD_JJ(aa, bb, cc, dd, ee, X[ 2], 13); RMD_JJ(ee, aa, bb, cc, dd, X[10], 12);
    RMD_JJ(dd, ee, aa, bb, cc, X[14],  5); RMD_JJ(cc, dd, ee, aa, bb, X[ 1], 12);
    RMD_JJ(bb, cc, dd, ee, aa, X[ 3], 13); RMD_JJ(aa, bb, cc, dd, ee, X[ 8], 14);
    RMD_JJ(ee, aa, bb, cc, dd, X[11], 11); RMD_JJ(dd, ee, aa, bb, cc, X[ 6],  8);
    RMD_JJ(cc, dd, ee, aa, bb, X[15],  5); RMD_JJ(bb, cc, dd, ee, aa, X[13],  6);

    // Parallel right rounds
    RMD_JJJ(aaa, bbb, ccc, ddd, eee, X[ 5],  8); RMD_JJJ(eee, aaa, bbb, ccc, ddd, X[14],  9);
    RMD_JJJ(ddd, eee, aaa, bbb, ccc, X[ 7],  9); RMD_JJJ(ccc, ddd, eee, aaa, bbb, X[ 0], 11);
    RMD_JJJ(bbb, ccc, ddd, eee, aaa, X[ 9], 13); RMD_JJJ(aaa, bbb, ccc, ddd, eee, X[ 2], 15);
    RMD_JJJ(eee, aaa, bbb, ccc, ddd, X[11], 15); RMD_JJJ(ddd, eee, aaa, bbb, ccc, X[ 4],  5);
    RMD_JJJ(ccc, ddd, eee, aaa, bbb, X[13],  7); RMD_JJJ(bbb, ccc, ddd, eee, aaa, X[ 6],  7);
    RMD_JJJ(aaa, bbb, ccc, ddd, eee, X[15],  8); RMD_JJJ(eee, aaa, bbb, ccc, ddd, X[ 8], 11);
    RMD_JJJ(ddd, eee, aaa, bbb, ccc, X[ 1], 14); RMD_JJJ(ccc, ddd, eee, aaa, bbb, X[10], 14);
    RMD_JJJ(bbb, ccc, ddd, eee, aaa, X[ 3], 12); RMD_JJJ(aaa, bbb, ccc, ddd, eee, X[12],  6);

    RMD_III(eee, aaa, bbb, ccc, ddd, X[ 6],  9); RMD_III(ddd, eee, aaa, bbb, ccc, X[11], 13);
    RMD_III(ccc, ddd, eee, aaa, bbb, X[ 3], 15); RMD_III(bbb, ccc, ddd, eee, aaa, X[ 7],  7);
    RMD_III(aaa, bbb, ccc, ddd, eee, X[ 0], 12); RMD_III(eee, aaa, bbb, ccc, ddd, X[13],  8);
    RMD_III(ddd, eee, aaa, bbb, ccc, X[ 5],  9); RMD_III(ccc, ddd, eee, aaa, bbb, X[10], 11);
    RMD_III(bbb, ccc, ddd, eee, aaa, X[14],  7); RMD_III(aaa, bbb, ccc, ddd, eee, X[15],  7);
    RMD_III(eee, aaa, bbb, ccc, ddd, X[ 8], 12); RMD_III(ddd, eee, aaa, bbb, ccc, X[12],  7);
    RMD_III(ccc, ddd, eee, aaa, bbb, X[ 4],  6); RMD_III(bbb, ccc, ddd, eee, aaa, X[ 9], 15);
    RMD_III(aaa, bbb, ccc, ddd, eee, X[ 1], 13); RMD_III(eee, aaa, bbb, ccc, ddd, X[ 2], 11);

    RMD_HHH(ddd, eee, aaa, bbb, ccc, X[15],  9); RMD_HHH(ccc, ddd, eee, aaa, bbb, X[ 5],  7);
    RMD_HHH(bbb, ccc, ddd, eee, aaa, X[ 1], 15); RMD_HHH(aaa, bbb, ccc, ddd, eee, X[ 3], 11);
    RMD_HHH(eee, aaa, bbb, ccc, ddd, X[ 7],  8); RMD_HHH(ddd, eee, aaa, bbb, ccc, X[14],  6);
    RMD_HHH(ccc, ddd, eee, aaa, bbb, X[ 6],  6); RMD_HHH(bbb, ccc, ddd, eee, aaa, X[ 9], 14);
    RMD_HHH(aaa, bbb, ccc, ddd, eee, X[11], 12); RMD_HHH(eee, aaa, bbb, ccc, ddd, X[ 8], 13);
    RMD_HHH(ddd, eee, aaa, bbb, ccc, X[12],  5); RMD_HHH(ccc, ddd, eee, aaa, bbb, X[ 2], 14);
    RMD_HHH(bbb, ccc, ddd, eee, aaa, X[10], 13); RMD_HHH(aaa, bbb, ccc, ddd, eee, X[ 0], 13);
    RMD_HHH(eee, aaa, bbb, ccc, ddd, X[ 4],  7); RMD_HHH(ddd, eee, aaa, bbb, ccc, X[13],  5);

    RMD_GGG(ccc, ddd, eee, aaa, bbb, X[ 8], 15); RMD_GGG(bbb, ccc, ddd, eee, aaa, X[ 6],  5);
    RMD_GGG(aaa, bbb, ccc, ddd, eee, X[ 4],  8); RMD_GGG(eee, aaa, bbb, ccc, ddd, X[ 1], 11);
    RMD_GGG(ddd, eee, aaa, bbb, ccc, X[ 3], 14); RMD_GGG(ccc, ddd, eee, aaa, bbb, X[11], 14);
    RMD_GGG(bbb, ccc, ddd, eee, aaa, X[15],  6); RMD_GGG(aaa, bbb, ccc, ddd, eee, X[ 0], 14);
    RMD_GGG(eee, aaa, bbb, ccc, ddd, X[ 5],  6); RMD_GGG(ddd, eee, aaa, bbb, ccc, X[12],  9);
    RMD_GGG(ccc, ddd, eee, aaa, bbb, X[ 2], 12); RMD_GGG(bbb, ccc, ddd, eee, aaa, X[13],  9);
    RMD_GGG(aaa, bbb, ccc, ddd, eee, X[ 9], 12); RMD_GGG(eee, aaa, bbb, ccc, ddd, X[ 7],  5);
    RMD_GGG(ddd, eee, aaa, bbb, ccc, X[10], 15); RMD_GGG(ccc, ddd, eee, aaa, bbb, X[14],  8);

    RMD_FFF(bbb, ccc, ddd, eee, aaa, X[12],  8); RMD_FFF(aaa, bbb, ccc, ddd, eee, X[15],  5);
    RMD_FFF(eee, aaa, bbb, ccc, ddd, X[10], 12); RMD_FFF(ddd, eee, aaa, bbb, ccc, X[ 4],  9);
    RMD_FFF(ccc, ddd, eee, aaa, bbb, X[ 1], 12); RMD_FFF(bbb, ccc, ddd, eee, aaa, X[ 5],  5);
    RMD_FFF(aaa, bbb, ccc, ddd, eee, X[ 8], 14); RMD_FFF(eee, aaa, bbb, ccc, ddd, X[ 7],  6);
    RMD_FFF(ddd, eee, aaa, bbb, ccc, X[ 6],  8); RMD_FFF(ccc, ddd, eee, aaa, bbb, X[ 2], 13);
    RMD_FFF(bbb, ccc, ddd, eee, aaa, X[13],  6); RMD_FFF(aaa, bbb, ccc, ddd, eee, X[14],  5);
    RMD_FFF(eee, aaa, bbb, ccc, ddd, X[ 0], 15); RMD_FFF(ddd, eee, aaa, bbb, ccc, X[ 3], 13);
    RMD_FFF(ccc, ddd, eee, aaa, bbb, X[ 9], 11); RMD_FFF(bbb, ccc, ddd, eee, aaa, X[11], 11);

    uint t = 0xefcdab89U + cc + ddd;
    out[1] = 0x98badcfeU + dd + eee;
    out[2] = 0x10325476U + ee + aaa;
    out[3] = 0xc3d2e1f0U + aa + bbb;
    out[4] = 0x67452301U + bb + ccc;
    out[0] = t;
}

// ---------------------------------------------------------------------------
// Two-Stage GPU Lookup: 128 KB Bloom Filter -> 1 MB Open-Addressed 64-bit Table
// ---------------------------------------------------------------------------

inline void check_hash160(
    const uint h[5],
    const uint tid,
    const uint step,
    const uint sym_id,
    const uint is_compressed,
    __global const uint *bloom,
    __global const ulong *table,
    __global hit_t *hits,
    __global volatile uint *hit_count
) {
    ulong key = ((ulong)h[0]) | (((ulong)h[1]) << 32);

    // Stage 1: 3-probe Bloom filter (rejects >99.85% of misses in L1/L2 cache)
    uint b0 = (uint)(key & BLOOM_BITS_MASK);
    if (!((bloom[b0 >> 5] >> (b0 & 31U)) & 1U)) return;

    uint b1 = (uint)((key >> 20) & BLOOM_BITS_MASK);
    if (!((bloom[b1 >> 5] >> (b1 & 31U)) & 1U)) return;

    uint b2 = (uint)((key >> 40) & BLOOM_BITS_MASK);
    if (!((bloom[b2 >> 5] >> (b2 & 31U)) & 1U)) return;

    // Stage 2: Exact 64-bit prefix probe in open-addressed hash table
    uint idx = (uint)((key ^ (key >> 32)) & TABLE_MASK);
    while (1) {
        ulong entry = table[idx];
        if (entry == 0UL) return;
        if (entry == key) {
            uint slot = atomic_inc(hit_count);
            if (slot < MAX_HITS) {
                hits[slot].tid = tid;
                hits[slot].step = step;
                hits[slot].sym_id = sym_id;
                hits[slot].is_compressed = is_compressed;
                hits[slot].hash160[0] = h[0];
                hits[slot].hash160[1] = h[1];
                hits[slot].hash160[2] = h[2];
                hits[slot].hash160[3] = h[3];
                hits[slot].hash160[4] = h[4];
            }
            return;
        }
        idx = (idx + 1U) & TABLE_MASK;
    }
}

inline void hash_and_check_pair(
    const fe_t x,
    const fe_t y_pos,
    const fe_t y_neg,
    const uint c_pos_prefix,
    const uint c_neg_prefix,
    const uint tid,
    const uint step,
    const uint sym_pos,
    const uint sym_neg,
    __global const uint *bloom,
    __global const ulong *table,
    __global hit_t *hits,
    __global volatile uint *hit_count
) {
    uint sha[8];
    uint rmd[5];

    // +P compressed
    sha256_compressed(c_pos_prefix, x, sha);
    ripemd160_32(sha, rmd);
    check_hash160(rmd, tid, step, sym_pos, 1U, bloom, table, hits, hit_count);

    // -P compressed
    sha256_compressed(c_neg_prefix, x, sha);
    ripemd160_32(sha, rmd);
    check_hash160(rmd, tid, step, sym_neg, 1U, bloom, table, hits, hit_count);

    // +P uncompressed
    sha256_uncompressed(x, y_pos, sha);
    ripemd160_32(sha, rmd);
    check_hash160(rmd, tid, step, sym_pos, 0U, bloom, table, hits, hit_count);

    // -P uncompressed
    sha256_uncompressed(x, y_neg, sha);
    ripemd160_32(sha, rmd);
    check_hash160(rmd, tid, step, sym_neg, 0U, bloom, table, hits, hit_count);
}

// ---------------------------------------------------------------------------
// Main Persistent-State Batch Hunter Kernel
// ---------------------------------------------------------------------------
// Each work-item holds an affine point P = (state_x[tid], state_y[tid]).
// In one kernel launch, it computes Q_j = P + G_j for j = 1..BATCH_STEPS using
// Montgomery's batch modular inversion (1 fe_inv per BATCH_STEPS points!),
// expands each Q_j via 6-way GLV + Negation symmetry (12 addresses per step),
// checks all hashes on-device, and saves Q_{BATCH_STEPS} back as the new P.

__kernel void hunt_batch(
    __global fe_t *state_x,
    __global fe_t *state_y,
    __constant fe_t *g_table_x,   // affine x of 1*G .. BATCH_STEPS*G
    __constant fe_t *g_table_y,   // affine y of 1*G .. BATCH_STEPS*G
    __global const uint *bloom,
    __global const ulong *table,
    __global hit_t *hits,
    __global volatile uint *hit_count,
    const uint num_threads
) {
    uint tid = get_global_id(0);
    if (tid >= num_threads) return;

    fe_t px = state_x[tid];
    fe_t py = state_y[tid];

    // Precompute delta_x[j] = g_x[j] - px and cumulative products for Montgomery batch inversion
    fe_t prod[BATCH_STEPS];
    fe_t dx0 = fe_sub(g_table_x[0], px);
    prod[0] = dx0;
    for (int j = 1; j < BATCH_STEPS; j++) {
        fe_t dx = fe_sub(g_table_x[j], px);
        prod[j] = fe_mul(prod[j - 1], dx);
    }

    // Single modular inversion for the entire batch!
    fe_t inv_all = fe_inv(prod[BATCH_STEPS - 1]);

    fe_t beta;
    beta.v[0] = GLV_B0; beta.v[1] = GLV_B1; beta.v[2] = GLV_B2; beta.v[3] = GLV_B3;
    fe_t beta2;
    beta2.v[0] = GLV_B20; beta2.v[1] = GLV_B21; beta2.v[2] = GLV_B22; beta2.v[3] = GLV_B23;

    fe_t next_px, next_py;

    // Back-substitute to recover inv(dx[j]) and evaluate Q_j = P + (j+1)*G
    for (int j = BATCH_STEPS - 1; j >= 0; j--) {
        fe_t gx = g_table_x[j];
        fe_t gy = g_table_y[j];
        fe_t dx = fe_sub(gx, px);

        fe_t dx_inv;
        if (j > 0) {
            dx_inv = fe_mul(inv_all, prod[j - 1]);
            inv_all = fe_mul(inv_all, dx);
        } else {
            dx_inv = inv_all;
        }

        // Affine point addition: Q_j = P + G_{j+1}
        fe_t dy  = fe_sub(gy, py);
        fe_t lam = fe_mul(dy, dx_inv);
        fe_t qx  = fe_sub(fe_sub(fe_sqr(lam), px), gx);
        fe_t qy  = fe_sub(fe_mul(lam, fe_sub(px, qx)), py);

        // Save the last point Q_{BATCH_STEPS} as the persistent starting point for next batch
        if (j == BATCH_STEPS - 1) {
            next_px = qx;
            next_py = qy;
        }

        // Expand Q_j via 6-way GLV + Negation symmetry (12 Bitcoin addresses!)
        fe_t qy_neg = fe_neg(qy);
        uint c_pos = (qy.v[0] & 1UL) ? 3U : 2U;
        uint c_neg = c_pos ^ 1U;
        uint step = (uint)(j + 1);

        // Symmetries 0 & 1: (qx, qy) [k] and (qx, -qy) [n - k]
        hash_and_check_pair(qx, qy, qy_neg, c_pos, c_neg, tid, step, 0U, 1U, bloom, table, hits, hit_count);

        // Symmetries 2 & 3: (beta*qx, qy) [lam*k] and (beta*qx, -qy) [n - lam*k]
        fe_t qx1 = fe_mul(qx, beta);
        hash_and_check_pair(qx1, qy, qy_neg, c_pos, c_neg, tid, step, 2U, 3U, bloom, table, hits, hit_count);

        // Symmetries 4 & 5: (beta^2*qx, qy) [lam^2*k] and (beta^2*qx, -qy) [n - lam^2*k]
        fe_t qx2 = fe_mul(qx, beta2);
        hash_and_check_pair(qx2, qy, qy_neg, c_pos, c_neg, tid, step, 4U, 5U, bloom, table, hits, hit_count);
    }

    // Persist advanced point back to VRAM for zero-upload next batch
    state_x[tid] = next_px;
    state_y[tid] = next_py;
}
