/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

#include "CryptHash_AlgorithmInstance.h"
#include <string.h>
#include <stdint.h>

typedef struct __attribute__((aligned(64))) {
    uint64_t w[8][4];
} State2048;

static const unsigned BIT_PERM[8] = {1, 7, 5, 2, 4, 6, 0, 3};

static const unsigned A[8] = { 1,  2,  4,  7, 26, 49, 55, 58 };
static const unsigned B[8] = { 3,  5, 15,  9, 46,  6, 19, 47 };
static const unsigned C[8] = {14, 23, 17, 12, 13, 50, 56, 61 };
static const unsigned D[8] = {36, 60, 24, 40, 37, 25, 57, 28 };

static inline uint64_t rotl64(uint64_t x, unsigned r)
{
    r &= 63;
    return r ? ((x << r) | (x >> (64 - r))) : x;
}

static inline uint64_t round_constant(unsigned round)
{
    uint64_t x = 0x9e3779b97f4a7c15ULL ^ (uint64_t)round;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static void chichi_scalar(State2048 *s)
{
    uint64_t x[8][4];
    memcpy(x, s->w, sizeof(x));

    for (int j = 0; j < 4; j++) {
        s->w[0][j] = x[0][j] ^ (~x[1][j] & x[2][j]);
        s->w[1][j] = x[4][j] ^ (~x[2][j] & x[0][j]);
        s->w[2][j] = x[3][j] ^ (~x[0][j] & x[1][j]);
        s->w[3][j] = ~x[1][j] ^ (~x[4][j] & ~x[5][j]);
        s->w[4][j] = x[2][j] ^ (~x[5][j] & x[6][j]);
        s->w[5][j] = x[5][j] ^ (~x[6][j] & x[7][j]);
        s->w[6][j] = x[6][j] ^ (~x[7][j] & x[3][j]);
        s->w[7][j] = x[7][j] ^ (~x[3][j] & x[4][j]);
    }
}

static void bitperm_scalar(State2048 *s)
{
    uint64_t t[8][4];

    for (int old = 0; old < 8; old++) {
        int nw = (int)BIT_PERM[old];
        for (int j = 0; j < 4; j++) {
            t[nw][j] = s->w[old][j];
        }
    }

    for (int r = 0; r < 8; r++) {
        for (int j = 0; j < 4; j++) {
            s->w[r][j] = t[r][j];
        }
    }
}

static void row_mix_one_scalar(uint64_t x[4], unsigned a, unsigned b,
                               unsigned c, unsigned d)
{
    uint64_t t[4] = {x[0], x[1], x[2], x[3]};

    x[0] = t[0] ^ rotl64(t[1], a) ^ rotl64(t[2], b) ^
           rotl64(t[3], c) ^ rotl64(t[0], d);
    x[1] = t[1] ^ rotl64(t[2], a) ^ rotl64(t[3], b) ^
           rotl64(t[0], c) ^ rotl64(t[1], d);
    x[2] = t[2] ^ rotl64(t[3], a) ^ rotl64(t[0], b) ^
           rotl64(t[1], c) ^ rotl64(t[2], d);
    x[3] = t[3] ^ rotl64(t[0], a) ^ rotl64(t[1], b) ^
           rotl64(t[2], c) ^ rotl64(t[3], d);
}

static void row_mix_scalar(State2048 *s)
{
    for (int i = 0; i < 8; i++) {
        row_mix_one_scalar(s->w[i], A[i], B[i], C[i], D[i]);
    }
}

static void add_constant_scalar(State2048 *s, unsigned round)
{
    s->w[0][0] ^= round_constant(round);
}

static void permute2048_scalar(State2048 *s, unsigned rounds)
{
    for (unsigned r = 0; r < rounds; r++) {
        chichi_scalar(s);
        bitperm_scalar(s);
        row_mix_scalar(s);
        add_constant_scalar(s, r);
    }
}
static void permutation(unsigned char *state, unsigned rounds)
{
    State2048 s;
    memcpy(s.w, state, sizeof(s.w));
    permute2048_scalar(&s, rounds);
    memcpy(state, s.w, sizeof(s.w));
}

static void absorb_permute(unsigned char state[256], unsigned rate,
                           unsigned rounds, int feed_forward)
{
    if (!feed_forward) {
        permutation(state, rounds);
        return;
    }

    unsigned char saved[256];
    memcpy(saved + rate, state + rate, 256 - rate);
    permutation(state, rounds);
    for (unsigned j = rate; j < 256; ++j)
        state[j] ^= saved[j];
}

/* Absorb complete blocks directly, then construct the one padding block. */
static void absorb(unsigned char state[256], unsigned rate, const unsigned char *msg,
                   unsigned long long bits, unsigned rounds, int feed_forward)
{
    const unsigned rate_bits = rate * 8;
    while (bits >= rate_bits) {
        for (unsigned j = 0; j < rate; ++j)
            state[j] ^= msg[j];
        absorb_permute(state, rate, rounds, feed_forward);
        bits -= rate_bits;
        msg += rate;
    }

    unsigned bytes = (unsigned)(bits / 8);
    unsigned tail = (unsigned)(bits % 8);
    for (unsigned j = 0; j < bytes; ++j)
        state[j] ^= msg[j];
    if (tail)
        state[bytes] ^= msg[bytes] & (unsigned char)(0xffU << (8 - tail));
    state[bytes] ^= (unsigned char)(0x80U >> tail);
    if (feed_forward)
        state[rate] ^= 0x80;
    absorb_permute(state, rate, rounds, feed_forward);
}

int CryptHash(int digest_bits, const unsigned char *msg,
              unsigned long long msg_bits, unsigned char *digest, unsigned rounds)
{
    unsigned char state[256] = {0};
    unsigned rate;
    int feed_forward = digest_bits == 768 || digest_bits == 1024;
    switch (digest_bits) {
    case 384: rate = 160; break;
    case 512: rate = 128; break;
    case 768: rate = 152; break;
    case 1024: rate = 120; break;
    default: return -1;
    }
    if (!digest || (!msg && msg_bits) || rounds < 1 || rounds > (feed_forward ? 16U : 15U))
        return -1;
    absorb(state, rate, msg, msg_bits, rounds, feed_forward);
    unsigned bytes = (unsigned)digest_bits / 8;
    memcpy(digest, state + (feed_forward ? 256 - bytes : 0), bytes);
    return 0;
}

int MegaSconXOF(int instance_bits, int output_bits, const unsigned char *msg,
                unsigned long long msg_bits, unsigned char *output, unsigned rounds)
{
    unsigned char state[256] = {0};
    if ((instance_bits != 384 && instance_bits != 512) || output_bits < 1 ||
        !output || (!msg && msg_bits) || rounds < 1 || rounds > 15)
        return -1;
    unsigned rate = instance_bits == 384 ? 160 : 128;
    absorb(state, rate, msg, msg_bits, rounds, 0);
    unsigned bytes = ((unsigned)output_bits + 7) / 8;
    while (bytes > rate) {
        memcpy(output, state, rate);
        output += rate;
        bytes -= rate;
        permutation(state, rounds);
    }
    memcpy(output, state, bytes);
    if (output_bits % 8)
        output[bytes - 1] &= (unsigned char)(0xffU << (8 - output_bits % 8));
    return 0;
}
