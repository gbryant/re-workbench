#import <Foundation/Foundation.h>
#include <stdio.h>
#include <stdlib.h>

static unsigned int djb2(const char *s) {
    unsigned int h = 5381u;
    for (; *s; ++s) h = (h * 33u) + (unsigned char)*s;
    return h;
}

__attribute__((noinline))
static int check_license(const char *key) {
    return djb2(key) == 0x0bf5c6e4u;      // compares a hash, so the key is never in the binary
}

__attribute__((noinline))
static void print_flag(void) {
    static const unsigned char enc[] = { 0x24,0x2e,0x23,0x25,0x39,0x72,0x20,0x28,0x21,0x1d,0x30,0x71,0x34,0x71,0x30,0x31,0x71,0x1d,0x76,0x2c,0x26,0x1d,0x32,0x76,0x36,0x21,0x2a,0x3f };
    unsigned long n = sizeof(enc);
    char *out = (char *)malloc(n + 1);
    for (unsigned long i = 0; i < n; ++i) out[i] = (char)(enc[i] ^ 0x42);
    out[n] = 0;
    printf("%s\n", out);
    free(out);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        NSLog(@"objc-crackme: enter the license key");
        if (argc > 1 && check_license(argv[1])) {
            NSLog(@"ACCESS GRANTED");
            print_flag();
            return 0;
        }
        NSLog(@"ACCESS DENIED");
        return 1;
    }
}
