#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>

// CrackMe #3 — a stripped serial validator (noise + function-naming target).
//
// Built STRIPPED: no symbol names survive, so every routine shows up as an
// anonymous FUN_... in the disassembler. Functionality is spread across ~20
// functions, most of which are plausible helpers (hashing, CRC, hex, Galois
// mult, a version tag) that do NOT gate the check. Only validate() decides, and
// it turns on three relations between the key's four groups.
//
//   CrackMe3 <serial>     serial = four base32 groups, e.g. MB77O-7Y5RW-AZKWU-S5GZD
//
// The key is CONSTRUCTIBLE: pick group A freely, the other three are determined
// by calc_b / calc_c / calc_d. Reverse those three and you have a keygen.

#define MASK25 0x1FFFFFFu
static const char *ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// ---- bit/byte helpers -----------------------------------------------------

__attribute__((noinline))
static uint32_t rotl25(uint32_t x, unsigned r) {
    return ((x << r) | (x >> (25 - r))) & MASK25;
}

__attribute__((noinline))
static uint32_t rotr25(uint32_t x, unsigned r) {
    return ((x >> r) | (x << (25 - r))) & MASK25;
}

// Diffusion mix used to derive group B from group A.
__attribute__((noinline))
static uint32_t mix25(uint32_t x) {
    x = (x ^ rotl25(x, 7)) & MASK25;
    x = (x + 0x15A3C5u) & MASK25;
    x = (x ^ rotr25(x, 11)) & MASK25;
    return x;
}

// FNV-1a 32-bit — used to derive group C.
__attribute__((noinline))
static uint32_t fnv1a(const uint8_t *buf, int n) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < n; ++i) {
        h ^= buf[i];
        h *= 16777619u;
    }
    return h;
}

// Fold a 32-bit hash down into 25 bits.
__attribute__((noinline))
static uint32_t fold25(uint32_t h) {
    return (h ^ (h >> 25)) & MASK25;
}

// Little-endian 3-byte spill of a 25-bit group value.
__attribute__((noinline))
static void bytes3(uint32_t v, uint8_t *out) {
    out[0] = (uint8_t)(v);
    out[1] = (uint8_t)(v >> 8);
    out[2] = (uint8_t)(v >> 16);
}

// ---- the three group relations (the actual check) -------------------------

__attribute__((noinline))
static uint32_t calc_b(uint32_t A) { return mix25(A); }

__attribute__((noinline))
static uint32_t calc_c(uint32_t A, uint32_t B) {
    uint8_t buf[6];
    bytes3(A, buf);
    bytes3(B, buf + 3);
    return fold25(fnv1a(buf, 6));
}

__attribute__((noinline))
static uint32_t calc_d(uint32_t A, uint32_t B, uint32_t C) {
    return (A + rotl25(B, 5) + rotr25(C, 9) + 0x0ACE01u) & MASK25;
}

// ---- base32 group coding --------------------------------------------------

__attribute__((noinline))
static int b32val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return 0xFF;
}

__attribute__((noinline))
static int is_b32(int c) { return b32val(c) != 0xFF; }

__attribute__((noinline))
static uint32_t grp_decode(const char *p) {
    uint32_t v = 0;
    for (int k = 0; k < 5; ++k) v = (v << 5) | (uint32_t)b32val((unsigned char)p[k]);
    return v;
}

__attribute__((noinline))
static void grp_encode(uint32_t v, char *out) {
    for (int k = 0; k < 5; ++k) out[k] = ALPHA[(v >> (5 * (4 - k))) & 31];
    out[5] = 0;
}

// Normalize: uppercase, drop '-' and spaces; returns packed length.
__attribute__((noinline))
static int norm(const char *raw, char *out, int cap) {
    int n = 0;
    for (const char *p = raw; *p && n < cap - 1; ++p) {
        if (*p == '-' || *p == ' ') continue;
        out[n++] = (char)toupper((unsigned char)*p);
    }
    out[n] = 0;
    return n;
}

// The gate: four groups, three relations.
__attribute__((noinline))
static int validate(const char *raw) {
    char buf[64];
    if (norm(raw, buf, sizeof buf) != 20) return 0;
    for (int i = 0; i < 20; ++i) if (!is_b32((unsigned char)buf[i])) return 0;
    uint32_t A = grp_decode(buf + 0);
    uint32_t B = grp_decode(buf + 5);
    uint32_t C = grp_decode(buf + 10);
    uint32_t D = grp_decode(buf + 15);
    if (B != calc_b(A)) return 0;
    if (C != calc_c(A, B)) return 0;
    if (D != calc_d(A, B, C)) return 0;
    return 1;
}

// ---- flag ------------------------------------------------------------------

static const uint8_t kflag[8] = { 0x9e,0x4d,0x1c,0x7b,0xa6,0x30,0xd2,0x5f };
static const uint8_t enc[] = {
    0xf8,0x21,0x7d,0x1c,0xdd,0x43,0xa6,0x2d,0xaf,0x3d,0x6c,0x48,0xc2,0x6f,0xa1,0x26,
    0xf3,0x2f,0x2c,0x17,0xd5,0x6f,0xb3,0x2d,0xad,0x12,0x72,0x4b,0xcf,0x43,0xe1,0x22
};

__attribute__((noinline))
static void reveal_flag(void) {
    unsigned long n = sizeof(enc);
    char *out = (char *)malloc(n + 1);
    for (unsigned long i = 0; i < n; ++i) out[i] = (char)(enc[i] ^ kflag[i % 8]);
    out[n] = 0;
    printf("%s\n", out);
    free(out);
}

// ---- decorative helpers (reachable via banner(); none of these gate) -------

__attribute__((noinline))
static uint8_t gf_mul(uint8_t a, uint8_t b) {   // GF(2^8) multiply, poly 0x1b
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) p ^= a;
        uint8_t hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

__attribute__((noinline))
static uint16_t crc16(const char *s) {          // GF-mixed rolling checksum (red herring)
    uint16_t c = 0xFFFF;
    for (; *s; ++s) {
        c ^= (uint8_t)*s;
        c = (uint16_t)((c >> 1) ^ ((uint16_t)gf_mul((uint8_t)c, 0x07) << 4));
    }
    return c;
}

__attribute__((noinline))
static void to_hex(uint32_t v, int digits, char *out) {
    static const char *H = "0123456789ABCDEF";
    for (int i = 0; i < digits; ++i) out[digits - 1 - i] = H[(v >> (4 * i)) & 0xF];
    out[digits] = 0;
}

__attribute__((noinline))
static void str_rev(char *s) {
    int n = (int)strlen(s);
    for (int i = 0; i < n / 2; ++i) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
}

__attribute__((noinline))
static void build_ver(char *out) {              // "v1.0+<tag>", tag from crc16 via grp_encode
    char tag[6];
    grp_encode(crc16("CrackMe3"), tag);
    sprintf(out, "v1.0+%s", tag);
}

__attribute__((noinline))
static void banner(void) {
    char ver[32], hx[6], rev[16];
    build_ver(ver);
    to_hex(fnv1a((const uint8_t *)"objc-crackme3", 13), 4, hx);
    strcpy(rev, "edoc");
    str_rev(rev);
    NSLog(@"objc-crackme3 %s [%s] %s", ver, hx, rev);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        banner();
        if (argc < 2) {
            NSLog(@"usage: %s <serial>   (e.g. XXXXX-XXXXX-XXXXX-XXXXX)", argv[0]);
            return 2;
        }
        if (validate(argv[1])) {
            NSLog(@"ACCESS GRANTED");
            reveal_flag();
            return 0;
        }
        NSLog(@"ACCESS DENIED");
        return 1;
    }
}
