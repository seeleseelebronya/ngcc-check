#include "CryptHash_AlgorithmInstance.h"
#include <stdio.h>
#include <string.h>

static void fill(unsigned char *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        buf[i] = (unsigned char)(11U + 37U * i);
}

static int run_case(int digest_bits, const unsigned char *msg, unsigned long long bits, const char *name)
{
    unsigned char a[digest_bits / 8], b[digest_bits / 8];
    memset(a, 0, sizeof(a));
    memset(b, 0xff, sizeof(b));
    if (CryptHash(digest_bits, msg, bits, a, 5, 5) != 0 ||
        CryptHash(digest_bits, msg, bits, b, 5, 5) != 0 ||
        memcmp(a, b, sizeof(a)) != 0) {
        printf("FAIL Iphe-%d %s\n", digest_bits, name);
        return 1;
    }
    return 0;
}

int main(void)
{
    static const unsigned char abc[] = {'a', 'b', 'c'};
    static const unsigned char short_msg[] = {0x80, 0x7f, 0x01, 0xfe};
    unsigned char long_msg[4096], bit_msg[2] = {0xb6, 0x80}, out[1024 / 8];
    int fail = 0;

    fill(long_msg, sizeof(long_msg));
    static const int digest_lengths[] = {512, 768, 1024};
    for (size_t i = 0; i < sizeof(digest_lengths) / sizeof(digest_lengths[0]); i++) {
        int digest_bits = digest_lengths[i];
        fail |= run_case(digest_bits, 0, 0, "empty");
        fail |= run_case(digest_bits, abc, 24, "abc");
        fail |= run_case(digest_bits, short_msg, 29, "short");
        fail |= run_case(digest_bits, long_msg, (unsigned long long)sizeof(long_msg) * 8ULL, "long");
        fail |= run_case(digest_bits, bit_msg, 1, "1-bit");
        fail |= run_case(digest_bits, bit_msg, 7, "7-bit");
        fail |= run_case(digest_bits, bit_msg, 9, "9-bit");
        fail |= run_case(digest_bits, bit_msg, 15, "15-bit");
    }

    if (CryptHash(256, abc, 24, out, 5, 5) == 0) {
        puts("FAIL invalid digest length");
        fail = 1;
    }
    puts(fail ? "FAIL" : "PASS");
    return fail;
}
