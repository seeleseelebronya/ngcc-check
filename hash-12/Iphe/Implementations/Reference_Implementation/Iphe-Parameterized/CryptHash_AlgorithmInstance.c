/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).
*/

/**
 * @file
 * @brief Parameterized Iphe with the digest-dependent IV from section 3.1.
 *
 * @note All functions borrow their buffers for the duration of the call.
 *       They retain no pointers, transfer no ownership and perform no heap
 *       allocation or deallocation. Temporary arrays have automatic storage
 *       duration. Only outputs and in-place state are modified.
 */
#include "CryptHash_AlgorithmInstance.h"
#include <stdint.h>

typedef uint64_t word_t;

static const word_t C[26] = {
    UINT64_C(0x243f6a8885a308d3),
    UINT64_C(0x13198a2e03707344),
    UINT64_C(0xa4093822299f31d0),
    UINT64_C(0x082efa98ec4e6c89),
    UINT64_C(0x452821e638d01377),
    UINT64_C(0xbe5466cf34e90c6c),
    UINT64_C(0xc0ac29b7c97c50dd),
    UINT64_C(0x3f84d5b5b5470917),
    UINT64_C(0x9216d5d98979fb1b),
    UINT64_C(0xd1310ba698dfb5ac),
    UINT64_C(0x2ffd72dbd01adfb7),
    UINT64_C(0xb8e1afed6a267e96),
    UINT64_C(0xba7c9045f12c7f99),
    UINT64_C(0x24a19947b3916cf7),
    UINT64_C(0x0801f2e2858efc16),
    UINT64_C(0x636920d871574e69),
    UINT64_C(0xa458fea3f4933d7e),
    UINT64_C(0x0d95748f728eb658),
    UINT64_C(0x718bcd5882154aee),
    UINT64_C(0x7b54a41dc25a59b5),
    UINT64_C(0x9c30d5392af26013),
    UINT64_C(0xc5d1b023286085f0),
    UINT64_C(0xca417918b8db38ef),
    UINT64_C(0x8e79dcb0603a180e),
    UINT64_C(0x6c9e0e8bb01e8a3e),
    UINT64_C(0xd71577c1bd314b27)
};

/**
 * @brief Rotate one word during the permutation's word mixing step.
 * @param[in] x Word to rotate.
 * @param[in] n Left rotation in bits, from 1 to 63.
 * @return The rotated 64-bit word.
 */
static word_t rotl64(word_t x, unsigned n)
{
    return (x << n) | (x >> (64U - n));
}

/**
 * @brief Reduce a group of words to the mixing value for one Iphe step.
 * @param[in] x First of k consecutive words, read only.
 * @param[in] k Group size in words, a power of two from 1 to 32.
 * @return The sole word for k = 1, otherwise the combined half-group values.
 * @note Groups of 4 or 16 words combine by XOR. Other nontrivial groups
 *       combine by addition modulo 2^64. Both calls borrow slices of x.
 */
static word_t S(const word_t *x, int k)
{
    k /= 2;
    return k ? ((k & 10) ? S(x, k) ^ S(x + k, k) : S(x, k) + S(x + k, k)) : *x;
}

/**
 * @brief Apply the first steps of each requested Iphe round in place.
 * @param[in,out] x The 32-word state, overwritten after each step.
 * @param[in] rounds Number of outer rounds starting at index 0, from 1 to 5.
 * @param[in] steps_per_round Steps per round starting at index 0, from 1 to 5.
 * @note IV derivation uses (5, 5). Absorption uses the caller's settings.
 *       A local 32-word array holds intermediate values for the shuffle.
 */
static void CryptHash_AlgorithmInstance_permutation(word_t x[32],
                                                     unsigned rounds,
                                                     unsigned steps_per_round)
{
    word_t y[32];
    unsigned r, i;
    int j, k, l, g;

    for (r = 0; r < rounds; r++) {
        for (i = 0; i < steps_per_round; i++) {
            g = 2 << i;

            for (j = 0; j < 32; j += g)
                x[j] ^= C[j / g] ^ C[16 + i] ^ C[21 + r];

            for (j = 0; j < 32; j += g) {
                word_t s = S(x + j, g);
                l = j;
                for (k = 32; k > (l | g); ) {
                    k >>= 1;
                    l ^= k;
                }
                for (k = 0; k < g; k++) {
                    if (k == 0)
                        y[l] = x[l] + 3U * s;
                    else
                        y[l + k] = x[l + k] ^ (s + (s << (k + 1)));
                }
            }

            for (j = 0; j < 32; j++)
                y[j] = rotl64(y[j], (unsigned)((7 * j % 32) + 16));

            for (j = 0; j < 32; j++)
                x[j / 2 + (j % 2) * 16] = y[j];
        }
    }
}

/**
 * @brief Read one bit for the final, possibly partial message word.
 * @param[in] msg Read-only message containing the requested bit.
 * @param[in] pos Absolute bit offset, with zero at the high bit of msg[0].
 * @return The selected bit as 0 or 1.
 */
static int get_message_bit(const unsigned char *msg, unsigned long long pos)
{
    return (msg[pos / 8U] >> (7U - (unsigned)(pos % 8U))) & 1U;
}

/**
 * @brief Reverse the order of bits within one input byte.
 * @param[in] x Byte in message order.
 * @return The byte with bit i moved to bit 7 - i.
 */
static unsigned char reverse8(unsigned char x)
{
    x = (unsigned char)(((x & 0xf0U) >> 4) | ((x & 0x0fU) << 4));
    x = (unsigned char)(((x & 0xccU) >> 2) | ((x & 0x33U) << 2));
    return (unsigned char)(((x & 0xaaU) >> 1) | ((x & 0x55U) << 1));
}

/**
 * @brief Pack a complete 64-bit message word for absorption.
 * @param[in] msg Message containing eight bytes starting at base / 8.
 * @param[in] base Byte-aligned bit offset from the start of the message.
 * @return A word with the first message bit in bit 0 and the last in bit 63.
 * @note Each input byte is bit-reversed before little-endian packing.
 */
static word_t load_message_word(const unsigned char *msg, unsigned long long base)
{
    word_t w = 0;
    unsigned i;

    for (i = 0; i < 8U; i++)
        w |= (word_t)reverse8(msg[base / 8U + i]) << (8U * i);
    return w;
}

/**
 * @brief Assemble one word of the padded tail on demand.
 * @param[in] msg Original message, read only when a message bit is needed.
 * @param[in] final_base Absolute bit offset of the first unabsorbed bit.
 * @param[in] remaining_bits Message bits in the tail before padding.
 * @param[in] final_bits Total padded tail length in bits, one or two rate blocks.
 * @param[in] local_base Word offset in bits relative to final_base, including
 *                       any preceding padding block.
 * @return The selected 64 bits of the tail with 10*1 padding, first bit in bit 0.
 * @note Padding is synthesized without modifying or extending the input.
 */
static word_t load_final_word(const unsigned char *msg,
                              unsigned long long final_base,
                              unsigned long long remaining_bits,
                              unsigned final_bits, unsigned local_base)
{
    word_t w = 0;
    unsigned bit;

    for (bit = 0; bit < 64U; bit++) {
        unsigned local_pos = local_base + bit;
        if ((local_pos < remaining_bits &&
             get_message_bit(msg, final_base + local_pos)) ||
            local_pos == remaining_bits || local_pos + 1U == final_bits)
            w |= (word_t)1 << bit;
    }
    return w;
}

/**
 * @brief Serialize one digest word in little-endian order.
 * @param[out] out Eight writable bytes at the current digest position.
 * @param[in] x Word to serialize, least significant byte first.
 * @note Output bytes keep their bit order. Only input packing uses reverse8().
 */
static void store64_le(unsigned char *out, word_t x)
{
    unsigned i;

    for (i = 0; i < 8U; i++)
        out[i] = (unsigned char)(x >> (8U * i));
}

/**
 * @brief Derive the Iphe IV, absorb the padded message and emit capacity words.
 *
 * @code{.c}
 * const unsigned char msg[] = {0x61, 0x62, 0x63};
 * unsigned char digest[64];
 * int rc = CryptHash(512, msg, 24, digest, 5, 5);
 * @endcode
 *
 * @param[in] digest_bit_length Digest size in bits, 512, 768 or 1024.
 * @param[in] msg At least ceil(msg_len_bits / 8) readable bytes, or NULL for zero bits.
 * @param[in] msg_len_bits Number of leading bits to hash, MSB first in each byte.
 * @param[out] digest Caller storage for digest_bit_length / 8 raw bytes.
 * @param[in] rounds Outer rounds per absorbed block, 1 to 5.
 * @param[in] steps_per_round Inner steps per round, 1 to 5.
 * @retval 0 Digest written.
 * @retval -1 Invalid size, round settings or null pointer for a required
 *            buffer. The output is unchanged.
 * @note The IV uses the full (5, 5) permutation for every setting.
 *       The local state and feed-forward copy expire on return.
 */
int CryptHash(int digest_bit_length, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest,
              unsigned rounds, unsigned steps_per_round)
{
    word_t state[32] = {0};
    unsigned rate_bits, rate_words, capacity_words, out_words;
    unsigned long long full_blocks, final_base, block_number, block;
    unsigned remaining_bits, padding_blocks, final_bits, padding_block, i;

    if (digest == 0 || (msg == 0 && msg_len_bits != 0))
        return -1;
    if (digest_bit_length != 512 && digest_bit_length != 768 &&
        digest_bit_length != 1024)
        return -1;
    if (rounds == 0 || rounds > 5 || steps_per_round == 0 || steps_per_round > 5)
        return -1;

    rate_bits = 2048U - (unsigned)digest_bit_length - 64U;
    rate_words = rate_bits / 64U;
    capacity_words = 32U - rate_words;
    out_words = (unsigned)digest_bit_length / 64U;

    /* Updated spec §3.1: apply the full permutation to 0^d || 1^(2048-d). */
    for (i = out_words; i < 32U; i++)
        state[i] = UINT64_MAX;
    CryptHash_AlgorithmInstance_permutation(state, 5, 5);

    full_blocks = msg_len_bits / rate_bits;
    remaining_bits = (unsigned)(msg_len_bits % rate_bits);
    padding_blocks = remaining_bits > rate_bits - 2U ? 2U : 1U;
    final_bits = padding_blocks * rate_bits;

    for (block_number = 0; block_number < full_blocks; block_number++) {
        word_t feed_forward[17];
        block = block_number * rate_bits;

        for (i = 0; i < rate_words; i++)
            state[i] ^= load_message_word(msg, block + 64ULL * i);

        for (i = 0; i < capacity_words; i++)
            feed_forward[i] = state[rate_words + i];

        CryptHash_AlgorithmInstance_permutation(state, rounds, steps_per_round);

        for (i = 0; i < capacity_words; i++)
            state[rate_words + i] ^= feed_forward[i];
    }

    final_base = full_blocks * rate_bits;
    for (padding_block = 0; padding_block < padding_blocks; padding_block++) {
        word_t feed_forward[17];

        for (i = 0; i < rate_words; i++)
            state[i] ^= load_final_word(msg, final_base, remaining_bits,
                                        final_bits,
                                        padding_block * rate_bits + 64U * i);

        for (i = 0; i < capacity_words; i++)
            feed_forward[i] = state[rate_words + i];

        CryptHash_AlgorithmInstance_permutation(state, rounds, steps_per_round);

        for (i = 0; i < capacity_words; i++)
            state[rate_words + i] ^= feed_forward[i];
    }

    for (i = 0; i < out_words; i++)
        store64_le(digest + 8U * i, state[rate_words + i]);

    return 0;
}
