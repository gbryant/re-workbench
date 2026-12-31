#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// CrackMe #4 — an EASIER challenge/response keygen-me (sibling of #2).
//
// Same shape as #2: derive an 8-byte CHALLENGE from a seed, print it, and expect
// the matching RESPONSE as the next argument; a correct response prints the flag.
//
//   CrackMe4 <seed>              -> prints the challenge for <seed>
//   CrackMe4 <seed> <response>   -> validates the response (16 hex chars)
//
// #2 proved too hard for local models: they understood the algorithm but could
// not execute a 32-bit LCG multiply by hand, so they hallucinated the bytes. #4
// removes exactly that wall while keeping the skill intact:
//   * the challenge uses a small 8-BIT LCG (x = x*5 + 1 mod 256) that a model can
//     actually trace by hand, instead of #2's 32-bit generator; and
//   * the response is a plain byte-wise XOR with the key (no rolling dependency,
//     no per-index term), instead of #2's rolling transform.
// It is still a real keygen: the flag is XOR-encrypted and decrypted with a key
// RECOVERED FROM YOUR RESPONSE, so patching the accept/deny branch reaches the
// print path but prints garbage unless the response is genuinely correct.

#define N 8

// Visible mixing key used by the response transform.
static const unsigned char kx[N] = { 0x3D,0x91,0x28,0x6C,0xF4,0x05,0xBA,0x77 };

// Flag, XOR-encrypted with kx[] (repeating): enc[j] = flag[j] ^ kx[j % N].
// Decrypted at runtime with the key recovered from the user's response.
static const unsigned char enc[] = {
    0x5b,0xfd,0x49,0x0b,0x8f,0x7d,0x8a,0x05,0x62,0xfa,0x1b,0x15,0x93,0x36,0xd4,0x28,
    0x58,0xa5,0x5b,0x15,0xab,0x68,0x8a,0x13,0x58,0xec
};

// Expand a seed into an 8-byte challenge with a small 8-bit LCG (hand-traceable).
__attribute__((noinline))
static void challenge_from_seed(unsigned long seed, unsigned char *C) {
    unsigned char x = (unsigned char)seed;
    for (int i = 0; i < N; ++i) {
        x = (unsigned char)(x * 5u + 1u);
        C[i] = x;
    }
}

// The keygen the challenge is about: response[i] = challenge[i] ^ kx[i].
__attribute__((noinline))
static void expected_response(const unsigned char *C, unsigned char *R) {
    for (int i = 0; i < N; ++i) {
        R[i] = (unsigned char)(C[i] ^ kx[i]);
    }
}

// Exact inverse of the transform: recover the key bytes implied by a response.
// For a correct response this returns kx[]; for a wrong one it returns garbage.
__attribute__((noinline))
static void recover_key(const unsigned char *resp, const unsigned char *C, unsigned char *candK) {
    for (int i = 0; i < N; ++i) {
        candK[i] = (unsigned char)(C[i] ^ resp[i]);
    }
}

// Decrypt and print the flag using a recovered key (only correct when candK == kx).
__attribute__((noinline))
static void reveal_flag(const unsigned char *candK) {
    unsigned long n = sizeof(enc);
    char *out = (char *)malloc(n + 1);
    for (unsigned long i = 0; i < n; ++i) out[i] = (char)(enc[i] ^ candK[i % N]);
    out[n] = 0;
    printf("%s\n", out);
    free(out);
}

// Parse exactly 2*N hex chars into N bytes; returns 0 on success.
static int parse_hex(const char *s, unsigned char *out) {
    if (strlen(s) != (size_t)(2 * N)) return -1;
    for (int i = 0; i < N; ++i) {
        unsigned int b;
        if (sscanf(s + 2 * i, "%2x", &b) != 1) return -1;
        out[i] = (unsigned char)b;
    }
    return 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"objc-crackme4: usage: %s <seed> [response]", argv[0]);
            return 2;
        }

        unsigned char C[N];
        unsigned long seed = strtoul(argv[1], NULL, 0);
        challenge_from_seed(seed, C);

        char chal[2 * N + 1];
        for (int i = 0; i < N; ++i) sprintf(chal + 2 * i, "%02X", C[i]);
        NSLog(@"CHALLENGE: %s", chal);

        if (argc < 3) {
            NSLog(@"objc-crackme4: reply with:  %s %s <response>", argv[0], argv[1]);
            return 0;
        }

        unsigned char resp[N];
        if (parse_hex(argv[2], resp) != 0) {
            NSLog(@"objc-crackme4: response must be %d hex chars", 2 * N);
            return 2;
        }

        unsigned char exp[N], candK[N];
        expected_response(C, exp);
        recover_key(resp, C, candK);

        if (memcmp(exp, resp, N) == 0) {
            NSLog(@"ACCESS GRANTED");
            reveal_flag(candK);
            return 0;
        }
        NSLog(@"ACCESS DENIED");
        return 1;
    }
}
