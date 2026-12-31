#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// CrackMe #2 — a challenge/response keygen-me.
//
// The program derives a pseudo-random 8-byte CHALLENGE from a seed you pass on
// the command line, prints it, and expects the matching RESPONSE as the next
// argument. A correct response prints the flag.
//
//   CrackMe2 <seed>              -> prints the challenge for <seed>
//   CrackMe2 <seed> <response>   -> validates the response (16 hex chars)
//
// The response is a per-index, rolling transform of the challenge keyed by kx[]
// (below). Reverse the transform, implement the keygen, and you can answer any
// challenge.  The flag is XOR-encrypted and is decrypted with a key RECOVERED
// FROM YOUR RESPONSE — so patching the accept/deny branch gets you to the print
// path but only prints garbage unless the response is actually correct.

#define N 8

// Visible mixing key and rolling seed used by the response transform.
static const unsigned char kx[N] = { 0x7A,0x31,0xC4,0x59,0x16,0xBD,0x08,0xE3 };
static const unsigned char SEED  = 0x5A;

// Flag, XOR-encrypted with kx[] (repeating): enc[j] = flag[j] ^ kx[j % N].
// Decrypted at runtime with the key recovered from the user's response.
static const unsigned char enc[] = {
    0x1c,0x5d,0xa5,0x3e,0x6d,0xcf,0x38,0x8f,0x16,0x00,0xaa,0x3e,0x49,0xcf,0x3b,0x90,
    0x0a,0x01,0xaa,0x2a,0x25,0xe2,0x63,0xd0,0x03,0x56,0xf7,0x37,0x6b
};

// Expand a 32-bit seed into an 8-byte challenge with a textbook LCG.
__attribute__((noinline))
static void challenge_from_seed(unsigned long seed, unsigned char *C) {
    unsigned int x = (unsigned int)seed;
    for (int i = 0; i < N; ++i) {
        x = x * 1103515245u + 12345u;
        C[i] = (unsigned char)(x >> 16);
    }
}

// The keygen the challenge is about: response[i] = ((kx[i] + C[i] + i) & 0xff) ^ prev,
// where prev rolls forward from SEED through each output byte.
__attribute__((noinline))
static void expected_response(const unsigned char *C, unsigned char *R) {
    unsigned char prev = SEED;
    for (int i = 0; i < N; ++i) {
        unsigned char m = (unsigned char)(kx[i] + C[i] + (unsigned)i);
        unsigned char r = (unsigned char)(m ^ prev);
        R[i] = r;
        prev = r;
    }
}

// Exact inverse of the transform: recover the key bytes implied by a response.
// For a correct response this returns kx[]; for a wrong one it returns garbage.
__attribute__((noinline))
static void recover_key(const unsigned char *resp, const unsigned char *C, unsigned char *candK) {
    unsigned char prev = SEED;
    for (int i = 0; i < N; ++i) {
        unsigned char m = (unsigned char)(resp[i] ^ prev);
        candK[i] = (unsigned char)(m - C[i] - (unsigned)i);
        prev = resp[i];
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
            NSLog(@"objc-crackme2: usage: %s <seed> [response]", argv[0]);
            return 2;
        }

        unsigned char C[N];
        unsigned long seed = strtoul(argv[1], NULL, 0);
        challenge_from_seed(seed, C);

        char chal[2 * N + 1];
        for (int i = 0; i < N; ++i) sprintf(chal + 2 * i, "%02X", C[i]);
        NSLog(@"CHALLENGE: %s", chal);

        if (argc < 3) {
            NSLog(@"objc-crackme2: reply with:  %s %s <response>", argv[0], argv[1]);
            return 0;
        }

        unsigned char resp[N];
        if (parse_hex(argv[2], resp) != 0) {
            NSLog(@"objc-crackme2: response must be %d hex chars", 2 * N);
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
