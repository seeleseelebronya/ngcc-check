/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

/**
 * @file
 * @brief MEGASCON fixed-length hashing and extendable output.
 *
 * @note All functions borrow their buffers for the duration of the call.
 *       They retain no pointers, transfer no ownership and perform no heap
 *       allocation or deallocation. Temporary arrays have automatic storage
 *       duration. Only outputs and in-place state are modified.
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

/**
 * @brief Rotate a row word to the left.
 * @param[in] x Word to rotate.
 * @param[in] r Rotation in bits, reduced modulo 64.
 * @return The rotated word, or x for a multiple of 64.
 */
static inline uint64_t rotl64(uint64_t x, unsigned r)
{
    r &= 63;
    return r ? ((x << r) | (x >> (64 - r))) : x;
}

/**
 * @brief Derive the constant used at the end of one permutation round.
 * @param[in] round Zero-based round index.
 * @return The 64-bit constant to XOR into the first word.
 */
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

/**
 * @brief Apply the nonlinear layer independently to each column.
 * @param[in,out] s Eight rows of four words, updated in place.
 * @note A local snapshot supplies the original words for all eight outputs.
 */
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

/**
 * @brief Reorder the eight rows while preserving the four column positions.
 * @param[in,out] s State whose old row i moves to row BIT_PERM[i].
 * @note The destination rows are assembled locally before copying back.
 */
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

/**
 * @brief Mix one row by XORing each word with four rotated words.
 * @param[in,out] x Four words in cyclic order, updated from a local copy.
 * @param[in] a Left rotation in bits for the next word.
 * @param[in] b Left rotation in bits for the word two positions ahead.
 * @param[in] c Left rotation in bits for the preceding word.
 * @param[in] d Left rotation in bits for the current word.
 */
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

/**
 * @brief Apply the diffusion layer to all eight rows.
 * @param[in,out] s State to mix in place using the A, B, C and D entries
 *                   for each row.
 */
static void row_mix_scalar(State2048 *s)
{
    for (int i = 0; i < 8; i++) {
        row_mix_one_scalar(s->w[i], A[i], B[i], C[i], D[i]);
    }
}

/**
 * @brief Inject the round constant into the first state word.
 * @param[in,out] s State whose word w[0][0] is updated by XOR.
 * @param[in] round Zero-based round index passed to round_constant().
 */
static void add_constant_scalar(State2048 *s, unsigned round)
{
    s->w[0][0] ^= round_constant(round);
}

/**
 * @brief Run the scalar permutation on the word representation.
 * @param[in,out] s The 2048-bit state, updated after each layer.
 * @param[in] rounds Number of rounds to execute starting at round zero.
 * @note Each round applies ChiChi, row permutation, row mixing and constant
 *       injection in that order.
 */
static void permute2048_scalar(State2048 *s, unsigned rounds)
{
    for (unsigned r = 0; r < rounds; r++) {
        chichi_scalar(s);
        bitperm_scalar(s);
        row_mix_scalar(s);
        add_constant_scalar(s, r);
    }
}

/**
 * @brief Apply the word permutation to a byte-oriented state.
 * @param[in,out] state Writable 256-byte state, replaced with the result.
 * @param[in] rounds Number of rounds selected for the instance.
 * @note A local State2048 holds the native word representation during mixing.
 */
static void permutation(unsigned char *state, unsigned rounds)
{
    State2048 s;
    memcpy(s.w, state, sizeof(s.w));
    permute2048_scalar(&s, rounds);
    memcpy(state, s.w, sizeof(s.w));
}

/**
 * @brief Finish one absorption block after the input has been XORed in.
 * @param[in,out] state Writable 256-byte state.
 * @param[in] rate Size of the rate portion in bytes.
 * @param[in] rounds Permutation round count for the selected instance.
 * @param[in] feed_forward Nonzero for the 768- and 1024-bit fixed digests.
 * @note With feed-forward enabled, save the capacity bytes locally and XOR
 *       them back into the same positions after permutation.
 */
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

/**
 * @brief Absorb all complete blocks, then one padded block.
 * @param[in,out] state Initialized 256-byte state, ready for output on return.
 * @param[in] rate Input block size in bytes.
 * @param[in] msg Read-only message, possibly NULL when bits is zero.
 * @param[in] bits Number of message bits, MSB first in each byte.
 * @param[in] rounds Permutation rounds per block.
 * @param[in] feed_forward Nonzero to enable capacity feed-forward and the
 *                         final marker in the first capacity byte.
 * @note Padding is applied directly to the state. Advancing msg changes
 *       only the local copy of the input pointer.
 */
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

/**
 * @brief Absorb one message and extract a fixed-length MEGASCON digest.
 *
 * @code{.c}
 * const unsigned char msg[] = {0x61, 0x62, 0x63};
 * unsigned char digest[64];
 * int rc = CryptHash(512, msg, 24, digest, 15);
 * @endcode
 *
 * @param[in] digest_bits Digest size in bits, 384, 512, 768 or 1024.
 * @param[in] msg At least ceil(msg_bits / 8) readable bytes, or NULL for zero bits.
 * @param[in] msg_bits Number of leading bits to hash, MSB first in each byte.
 * @param[out] digest Caller storage for digest_bits / 8 raw bytes.
 * @param[in] rounds From 1 to 15 for 384/512 bits or 1 to 16 for 768/1024.
 *                   The upper bound gives full rounds.
 * @retval 0 Digest written.
 * @retval -1 Invalid size, round settings or null pointer for a required
 *            buffer. The output is unchanged.
 * @note The 384/512 variants copy the beginning of the local state.
 *       The 768/1024 variants use feed-forward and copy its final bytes.
 */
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

/**
 * @brief Absorb one message and squeeze the requested number of output bits.
 *
 * @code{.c}
 * const unsigned char msg[] = {0x61, 0x62, 0x63};
 * unsigned char output[2];
 * int rc = MegaSconXOF(384, 13, msg, 24, output, 15);
 * @endcode
 *
 * @param[in] instance_bits Selects the 384- or 512-bit XOF instance.
 * @param[in] output_bits Positive number of bits to squeeze.
 * @param[in] msg At least ceil(msg_bits / 8) readable bytes, or NULL for zero bits.
 * @param[in] msg_bits Number of leading bits to absorb, MSB first per byte.
 * @param[out] output Caller storage for ceil(output_bits / 8) bytes.
 * @param[in] rounds Rounds for absorption and squeezing, 1 to 15 (full count 15).
 * @retval 0 Output written with unused low bits in the last byte cleared.
 * @retval -1 Invalid instance, length, round count or required pointer.
 *            The output is unchanged.
 * @note Only the local output pointer advances between blocks. The caller
 *       keeps the original buffer and owns it throughout the call.
 */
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
