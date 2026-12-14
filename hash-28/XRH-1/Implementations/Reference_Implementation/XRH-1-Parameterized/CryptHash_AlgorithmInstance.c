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
 * @brief XRH-1 with independent G, H and squeezing round counts.
 *
 * @note All functions borrow their buffers for the duration of the call.
 *       They retain no pointers, transfer no ownership and perform no heap
 *       allocation or deallocation. Temporary arrays have automatic storage
 *       duration. Only outputs and in-place state are modified.
 */
#include "CryptHash_AlgorithmInstance.h"
#include <stdint.h>

enum { STATE_LANES = 20 };
#include <stddef.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#  define FORCE_INLINE __attribute__((always_inline)) inline
#else
#  define FORCE_INLINE inline
#endif

static const uint64_t ROUND_CONSTANTS[24] = {
    0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
    0x452821e638d01377ULL, 0xbe5466cf34e90c6cULL, 0xc0ac29b7c97c50ddULL, 0x3f84d5b5b5470917ULL,
    0x9216d5d98979fb1bULL, 0xd1310ba698dfb5acULL, 0x2ffd72dbd01adfb7ULL, 0xb8e1afed6a267e96ULL,
    0xba7c9045f12c7f99ULL, 0x24a19947b3916cf7ULL, 0x0801f2e2858efc16ULL, 0x636920d871574e69ULL,
    0xa458fea3f4933d7eULL, 0x0d95748f728eb658ULL, 0x718bcd5882154aeeULL, 0x7b54a41dc25a59b5ULL,
    0x9c30d5392af26013ULL, 0xc5d1b023286085f0ULL, 0xca417918b8db38efULL, 0x8e79dcb0603a180eULL
};


/**
 * @brief Evaluate 64 parallel five-bit substitutions on five bit planes.
 * @param[in] x0,x1,x2,x3,x4 Input planes passed by value.
 * @param[out] y0,y1,y2,y3,y4 Five distinct writable output words.
 * @note APPLY_SBOX20() reuses the input variables for output because all
 *       five inputs are copied before the first output write.
 */
static FORCE_INLINE void sbox_hw25_bitslice64_withtemp(
    uint64_t x0, uint64_t x1, uint64_t x2, uint64_t x3, uint64_t x4,
    uint64_t* y0, uint64_t* y1, uint64_t* y2, uint64_t* y3, uint64_t* y4)
{
    uint64_t t0, t1, t2, t3, t4, t5;
    t0 = (x0 ^ x1);
    t1 = (x2 ^ x4);
    t2 = (x0 | x2);
    t3 = ~t0;
    t4 = (x3 ^ t3);
    t5 = (t1 ^ (x1 & x4));
    *y0 = ((((x0 ^ x4) & t3) ^ (x4 & t1)) ^ (x2 & t4));
    *y1 = ((t2 ^ (x0 & x4)) ^ (x1 | (x3 ^ t5)));
    *y2 = ((x2 ^ (x3 & t1)) ^ ((x0 ^ x4) | t4));
    *y3 = ((x1 ^ t2) ^ (x3 & t1));
    *y4 = ((x3 ^ t5) ^ (x2 & t4));
}

/**
 * @brief Transform five bit planes as part of the MDS layer.
 * @param[in,out] t0,t1,t2,t3,t4 Five distinct writable words.
 * @note The new tuple is (t4, t0, t1 XOR t4, t2, t3) in terms of the old values.
 */
#define MUL(t0, t1, t2, t3, t4) do { \
        uint64_t mul_tmp = (t4); \
        (t4) = (t3); \
        (t3) = (t2); \
        (t2) = (t1) ^ mul_tmp; \
        (t1) = (t0); \
        (t0) = mul_tmp; \
    } while (0)

/**
 * @brief Mix four groups of five words in place using XOR and MUL().
 * @note MDS and the SR macros take the same 20 distinct writable words,
 *       x0 through x19, in state order. Pass plain variables because the
 *       macros may evaluate an argument more than once. They return no value.
 */
#define MDS(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19) do { \
        x0  ^= x5;  x1  ^= x6;  x2  ^= x7;  x3  ^= x8;  x4  ^= x9;   \
        x10 ^= x15; x11 ^= x16; x12 ^= x17; x13 ^= x18; x14 ^= x19;  \
        x5  ^= x10; x6  ^= x11; x7  ^= x12; x8  ^= x13; x9  ^= x14;  \
        x15 ^= x4;  x16 ^= x0;  x17 ^= x1 ^ x4;  x18 ^= x2;  x19 ^= x3;   \
        MUL(x5, x6, x7, x8, x9);                     \
        x10 ^= x19; x11 ^= x15; x12 ^= x16 ^ x19; x13 ^= x17; x14 ^= x18;  \
        x0  ^= x5;  x1  ^= x6;  x2  ^= x7;  x3  ^= x8;  x4  ^= x9;   \
        x15 ^= x0; x16 ^= x1; x17 ^= x2; x18 ^= x3; x19 ^= x4;   \
        x5  ^= x10; x6  ^= x11; x7  ^= x12; x8  ^= x13; x9  ^= x14;  \
    } while (0)

/**
 * @brief Rotate each 4-bit field left within its state word.
 * @note The four groups of five words shift by 0, 1, 2 and 3 bits,
 *       respectively. The first group stays unchanged.
 */
#define SR_X(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19) do { \
        x5 = ((x5&0x7777777777777777ULL) << 1) | ((x5&0x8888888888888888ULL) >> 3); \
        x6 = ((x6&0x7777777777777777ULL) << 1) | ((x6&0x8888888888888888ULL) >> 3); \
        x7 = ((x7&0x7777777777777777ULL) << 1) | ((x7&0x8888888888888888ULL) >> 3); \
        x8 = ((x8&0x7777777777777777ULL) << 1) | ((x8&0x8888888888888888ULL) >> 3); \
        x9 = ((x9&0x7777777777777777ULL) << 1) | ((x9&0x8888888888888888ULL) >> 3); \
        x10 = ((x10&0x3333333333333333ULL) << 2) | ((x10&0xccccccccccccccccULL) >> 2); \
        x11 = ((x11&0x3333333333333333ULL) << 2) | ((x11&0xccccccccccccccccULL) >> 2); \
        x12 = ((x12&0x3333333333333333ULL) << 2) | ((x12&0xccccccccccccccccULL) >> 2); \
        x13 = ((x13&0x3333333333333333ULL) << 2) | ((x13&0xccccccccccccccccULL) >> 2); \
        x14 = ((x14&0x3333333333333333ULL) << 2) | ((x14&0xccccccccccccccccULL) >> 2); \
        x15 = ((x15&0x1111111111111111ULL) << 3) | ((x15&0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x16 = ((x16&0x1111111111111111ULL) << 3) | ((x16&0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x17 = ((x17&0x1111111111111111ULL) << 3) | ((x17&0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x18 = ((x18&0x1111111111111111ULL) << 3) | ((x18&0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x19 = ((x19&0x1111111111111111ULL) << 3) | ((x19&0xeeeeeeeeeeeeeeeeULL) >> 1); \
    } while (0)

/**
 * @brief Rotate each 4-bit field right within its state word.
 * @note The four groups of five words shift by 0, 1, 2 and 3 bits,
 *       respectively. The first group stays unchanged.
 */
#define SR_X_INV(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19) do { \
        x5  = ((x5 &0x1111111111111111ULL) << 3) | ((x5 &0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x6  = ((x6 &0x1111111111111111ULL) << 3) | ((x6 &0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x7  = ((x7 &0x1111111111111111ULL) << 3) | ((x7 &0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x8  = ((x8 &0x1111111111111111ULL) << 3) | ((x8 &0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x9  = ((x9 &0x1111111111111111ULL) << 3) | ((x9 &0xeeeeeeeeeeeeeeeeULL) >> 1); \
        x10 = ((x10&0x3333333333333333ULL) << 2) | ((x10&0xccccccccccccccccULL) >> 2); \
        x11 = ((x11&0x3333333333333333ULL) << 2) | ((x11&0xccccccccccccccccULL) >> 2); \
        x12 = ((x12&0x3333333333333333ULL) << 2) | ((x12&0xccccccccccccccccULL) >> 2); \
        x13 = ((x13&0x3333333333333333ULL) << 2) | ((x13&0xccccccccccccccccULL) >> 2); \
        x14 = ((x14&0x3333333333333333ULL) << 2) | ((x14&0xccccccccccccccccULL) >> 2); \
        x15 = ((x15&0x7777777777777777ULL) << 1) | ((x15&0x8888888888888888ULL) >> 3); \
        x16 = ((x16&0x7777777777777777ULL) << 1) | ((x16&0x8888888888888888ULL) >> 3); \
        x17 = ((x17&0x7777777777777777ULL) << 1) | ((x17&0x8888888888888888ULL) >> 3); \
        x18 = ((x18&0x7777777777777777ULL) << 1) | ((x18&0x8888888888888888ULL) >> 3); \
        x19 = ((x19&0x7777777777777777ULL) << 1) | ((x19&0x8888888888888888ULL) >> 3); \
    } while (0)

/**
 * @brief Rotate each 16-bit field left within its state word.
 * @note The four groups of five words shift by 0, 4, 8 and 12 bits,
 *       respectively. The first group stays unchanged.
 */
#define SR_Y(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19) do { \
        x5  = ((x5 &0x0fff0fff0fff0fffULL) << 4)  | ((x5 &0xf000f000f000f000ULL) >> 12); \
        x6  = ((x6 &0x0fff0fff0fff0fffULL) << 4)  | ((x6 &0xf000f000f000f000ULL) >> 12); \
        x7  = ((x7 &0x0fff0fff0fff0fffULL) << 4)  | ((x7 &0xf000f000f000f000ULL) >> 12); \
        x8  = ((x8 &0x0fff0fff0fff0fffULL) << 4)  | ((x8 &0xf000f000f000f000ULL) >> 12); \
        x9  = ((x9 &0x0fff0fff0fff0fffULL) << 4)  | ((x9 &0xf000f000f000f000ULL) >> 12); \
        x10 = ((x10&0x00ff00ff00ff00ffULL) << 8)  | ((x10&0xff00ff00ff00ff00ULL) >> 8); \
        x11 = ((x11&0x00ff00ff00ff00ffULL) << 8)  | ((x11&0xff00ff00ff00ff00ULL) >> 8); \
        x12 = ((x12&0x00ff00ff00ff00ffULL) << 8)  | ((x12&0xff00ff00ff00ff00ULL) >> 8); \
        x13 = ((x13&0x00ff00ff00ff00ffULL) << 8)  | ((x13&0xff00ff00ff00ff00ULL) >> 8); \
        x14 = ((x14&0x00ff00ff00ff00ffULL) << 8)  | ((x14&0xff00ff00ff00ff00ULL) >> 8); \
        x15 = ((x15&0x000f000f000f000fULL) << 12) | ((x15&0xfff0fff0fff0fff0ULL) >> 4); \
        x16 = ((x16&0x000f000f000f000fULL) << 12) | ((x16&0xfff0fff0fff0fff0ULL) >> 4); \
        x17 = ((x17&0x000f000f000f000fULL) << 12) | ((x17&0xfff0fff0fff0fff0ULL) >> 4); \
        x18 = ((x18&0x000f000f000f000fULL) << 12) | ((x18&0xfff0fff0fff0fff0ULL) >> 4); \
        x19 = ((x19&0x000f000f000f000fULL) << 12) | ((x19&0xfff0fff0fff0fff0ULL) >> 4); \
    } while (0)

/**
 * @brief Rotate each 16-bit field right within its state word.
 * @note The four groups of five words shift by 0, 4, 8 and 12 bits,
 *       respectively. The first group stays unchanged.
 */
#define SR_Y_INV(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19) do { \
        x5  = ((x5 &0x000f000f000f000fULL) << 12) | ((x5 &0xfff0fff0fff0fff0ULL) >> 4); \
        x6  = ((x6 &0x000f000f000f000fULL) << 12) | ((x6 &0xfff0fff0fff0fff0ULL) >> 4); \
        x7  = ((x7 &0x000f000f000f000fULL) << 12) | ((x7 &0xfff0fff0fff0fff0ULL) >> 4); \
        x8  = ((x8 &0x000f000f000f000fULL) << 12) | ((x8 &0xfff0fff0fff0fff0ULL) >> 4); \
        x9  = ((x9 &0x000f000f000f000fULL) << 12) | ((x9 &0xfff0fff0fff0fff0ULL) >> 4); \
        x10 = ((x10&0x00ff00ff00ff00ffULL) << 8)  | ((x10&0xff00ff00ff00ff00ULL) >> 8); \
        x11 = ((x11&0x00ff00ff00ff00ffULL) << 8)  | ((x11&0xff00ff00ff00ff00ULL) >> 8); \
        x12 = ((x12&0x00ff00ff00ff00ffULL) << 8)  | ((x12&0xff00ff00ff00ff00ULL) >> 8); \
        x13 = ((x13&0x00ff00ff00ff00ffULL) << 8)  | ((x13&0xff00ff00ff00ff00ULL) >> 8); \
        x14 = ((x14&0x00ff00ff00ff00ffULL) << 8)  | ((x14&0xff00ff00ff00ff00ULL) >> 8); \
        x15 = ((x15&0x0fff0fff0fff0fffULL) << 4)  | ((x15&0xf000f000f000f000ULL) >> 12); \
        x16 = ((x16&0x0fff0fff0fff0fffULL) << 4)  | ((x16&0xf000f000f000f000ULL) >> 12); \
        x17 = ((x17&0x0fff0fff0fff0fffULL) << 4)  | ((x17&0xf000f000f000f000ULL) >> 12); \
        x18 = ((x18&0x0fff0fff0fff0fffULL) << 4)  | ((x18&0xf000f000f000f000ULL) >> 12); \
        x19 = ((x19&0x0fff0fff0fff0fffULL) << 4)  | ((x19&0xf000f000f000f000ULL) >> 12); \
    } while (0)

/**
 * @brief Rotate each 64-bit field left within its state word.
 * @note The four groups of five words shift by 0, 16, 32 and 48 bits,
 *       respectively. The first group stays unchanged.
 */
#define SR_Z(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19) do { \
        x5  = (x5  << 16) | (x5  >> 48); \
        x6  = (x6  << 16) | (x6  >> 48); \
        x7  = (x7  << 16) | (x7  >> 48); \
        x8  = (x8  << 16) | (x8  >> 48); \
        x9  = (x9  << 16) | (x9  >> 48); \
        x10 = (x10 << 32) | (x10 >> 32); \
        x11 = (x11 << 32) | (x11 >> 32); \
        x12 = (x12 << 32) | (x12 >> 32); \
        x13 = (x13 << 32) | (x13 >> 32); \
        x14 = (x14 << 32) | (x14 >> 32); \
        x15 = (x15 << 48) | (x15 >> 16); \
        x16 = (x16 << 48) | (x16 >> 16); \
        x17 = (x17 << 48) | (x17 >> 16); \
        x18 = (x18 << 48) | (x18 >> 16); \
        x19 = (x19 << 48) | (x19 >> 16); \
    } while (0)

/**
 * @brief Rotate each 64-bit field right within its state word.
 * @note The four groups of five words shift by 0, 16, 32 and 48 bits,
 *       respectively. The first group stays unchanged.
 */
#define SR_Z_INV(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19) do { \
        x5  = (x5  << 48) | (x5  >> 16); \
        x6  = (x6  << 48) | (x6  >> 16); \
        x7  = (x7  << 48) | (x7  >> 16); \
        x8  = (x8  << 48) | (x8  >> 16); \
        x9  = (x9  << 48) | (x9  >> 16); \
        x10 = (x10 << 32) | (x10 >> 32); \
        x11 = (x11 << 32) | (x11 >> 32); \
        x12 = (x12 << 32) | (x12 >> 32); \
        x13 = (x13 << 32) | (x13 >> 32); \
        x14 = (x14 << 32) | (x14 >> 32); \
        x15 = (x15 << 16) | (x15 >> 48); \
        x16 = (x16 << 16) | (x16 >> 48); \
        x17 = (x17 << 16) | (x17 >> 48); \
        x18 = (x18 << 16) | (x18 >> 48); \
        x19 = (x19 << 16) | (x19 >> 48); \
    } while (0)

/**
 * @brief Substitute each group of five words in the current round.
 * @note This statement macro reads and overwrites the local variables
 *       x0 through x19 in XRH1280(). It takes no arguments and returns no value.
 */
#define APPLY_SBOX20() do { \
    sbox_hw25_bitslice64_withtemp(x0, x1, x2, x3, x4,  &x0,  &x1,  &x2,  &x3,  &x4); \
    sbox_hw25_bitslice64_withtemp(x5, x6, x7, x8, x9,  &x5,  &x6,  &x7,  &x8,  &x9); \
    sbox_hw25_bitslice64_withtemp(x10,x11,x12,x13,x14, &x10, &x11, &x12, &x13, &x14); \
    sbox_hw25_bitslice64_withtemp(x15,x16,x17,x18,x19, &x15, &x16, &x17, &x18, &x19); \
} while (0)

/**
 * @brief Apply the selected interval of XRH-1 permutation rounds in place.
 * @param[in] R0 First round index, inclusive.
 * @param[in] R1 End round index, exclusive.
 * @param[in,out] buf State of 20 consecutive 64-bit words.
 * @note The absolute round index selects both the constant and the X/Y/Z
 *       phase. The state is loaded into local words and written back once.
 */
static void XRH1280(int R0, int R1, uint64_t *restrict buf)
{
    /* Load state into locals once */
    uint64_t x0 = buf[0],  x1 = buf[1],  x2 = buf[2],  x3 = buf[3],  x4 = buf[4];
    uint64_t x5 = buf[5],  x6 = buf[6],  x7 = buf[7],  x8 = buf[8],  x9 = buf[9];
    uint64_t x10 = buf[10], x11 = buf[11], x12 = buf[12], x13 = buf[13], x14 = buf[14];
    uint64_t x15 = buf[15], x16 = buf[16], x17 = buf[17], x18 = buf[18], x19 = buf[19];

    int phase = R0 % 3; /* equivalent to i % 3 but without modulo */
    for (int i = R0; i < R1; ++i) {
        /* Layer 1: 4 parallel S-boxes */
        APPLY_SBOX20();

        /* MDS */
        MDS(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);

        /* Layer 2: 4 parallel S-boxes */
        APPLY_SBOX20();

        /* SR by phase */
        if (phase == 0) {
            SR_X(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);
        } else if (phase == 1) {
            SR_Y(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);
        } else {
            SR_Z(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);
        }

        /* MDS */
        MDS(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);

        /* inverse SR matching the same phase */
        if (phase == 0) {
            SR_X_INV(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);
        } else if (phase == 1) {
            SR_Y_INV(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);
        } else {
            SR_Z_INV(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19);
        }

        /* Add round constant to x0 */
        x0 ^= ROUND_CONSTANTS[i];

        /* advance phase: 0 -> 1 -> 2 -> 0 */
        phase += 1;
        if (phase == 3) phase = 0;
    }

    /* Store back once */
    buf[0]=x0;  buf[1]=x1;  buf[2]=x2;  buf[3]=x3;  buf[4]=x4;
    buf[5]=x5;  buf[6]=x6;  buf[7]=x7;  buf[8]=x8;  buf[9]=x9;
    buf[10]=x10; buf[11]=x11; buf[12]=x12; buf[13]=x13; buf[14]=x14;
    buf[15]=x15; buf[16]=x16; buf[17]=x17; buf[18]=x18; buf[19]=x19;
}

/**
 * @brief Apply G, capacity feed-forward and H to one absorbed block.
 * @param[in,out] state The 20-word state after the block has been XORed in.
 * @param[in] rate_words Number of rate words before the capacity region.
 * @param[in] g_rounds Number of rounds beginning at index 0, from 1 to 9.
 * @param[in] h_rounds Number of rounds beginning at index 9, from 1 to 9.
 * @note Only the capacity words from the local snapshot are XORed back
 *       between G and H.
 */
static void absorb_permute(uint64_t state[STATE_LANES], unsigned rate_words,
                           unsigned g_rounds, unsigned h_rounds)
{
    uint64_t initial_state[STATE_LANES];
    memcpy(initial_state, state, sizeof(initial_state));
    XRH1280(0, g_rounds, state);
    for (unsigned j = rate_words; j < STATE_LANES; ++j)
        state[j] ^= initial_state[j];
    XRH1280(9, 9 + h_rounds, state);
}

/**
 * @brief Absorb a padded message and squeeze a fixed-length XRH-1 digest.
 *
 * @code{.c}
 * const unsigned char msg[] = {0x61, 0x62, 0x63};
 * unsigned char digest[64];
 * int rc = CryptHash(512, msg, 24, digest, 9, 9, 18);
 * @endcode
 *
 * @param[in] digest_bits Digest size in bits, 512, 768 or 1024.
 * @param[in] msg At least ceil(msg_bits / 8) readable bytes, or NULL for zero bits.
 * @param[in] msg_bits Number of leading bits to hash, MSB first in each byte.
 * @param[out] digest Caller storage for digest_bits / 8 raw bytes.
 * @param[in] g_rounds G rounds from index 0, 1 to 9.
 * @param[in] h_rounds H rounds from index 9, 1 to 9.
 * @param[in] squeeze_rounds Rounds between output blocks, 1 to 18.
 * @retval 0 Digest written.
 * @retval -1 Invalid size, round settings or null pointer for a required
 *            buffer. The output is unchanged.
 * @note A 512-bit digest fits in the first block. Longer digests use
 *       additional permutations and advance only the local digest pointer.
 */
int CryptHash(int digest_bits, const unsigned char *msg,
              unsigned long long msg_bits, unsigned char *digest, unsigned g_rounds,
              unsigned h_rounds, unsigned squeeze_rounds)
{
    if ((digest_bits != 512 && digest_bits != 768 && digest_bits != 1024) ||
        !digest || (!msg && msg_bits) ||
        g_rounds < 1 || g_rounds > 9 || h_rounds < 1 || h_rounds > 9 ||
        squeeze_rounds < 1 || squeeze_rounds > 18)
        return -1;

    uint64_t state[STATE_LANES] = {0};
    unsigned char *state_bytes = (unsigned char *)state;
    unsigned rate_bits = STATE_LANES * 64 - (unsigned)digest_bits - 64;
    unsigned rate_bytes = rate_bits / 8;
    unsigned rate_words = rate_bits / 64;

    while (msg_bits >= rate_bits) {
        for (unsigned j = 0; j < rate_bytes; ++j)
            state_bytes[j] ^= msg[j];
        absorb_permute(state, rate_words, g_rounds, h_rounds);
        msg += rate_bytes;
        msg_bits -= rate_bits;
    }

    unsigned bytes = (unsigned)(msg_bits / 8);
    unsigned tail = (unsigned)(msg_bits % 8);
    for (unsigned j = 0; j < bytes; ++j)
        state_bytes[j] ^= msg[j];
    if (tail)
        state_bytes[bytes] ^= msg[bytes] & (unsigned char)(0xffU << (8 - tail));
    state_bytes[bytes] ^= (unsigned char)(0x80U >> tail);
    if (msg_bits == rate_bits - 1)
        absorb_permute(state, rate_words, g_rounds, h_rounds);
    state_bytes[rate_bytes - 1] ^= 0x01;
    absorb_permute(state, rate_words, g_rounds, h_rounds);

    unsigned output_bytes = (unsigned)digest_bits / 8;
    while (output_bytes > rate_bytes) {
        memcpy(digest, state_bytes, rate_bytes);
        digest += rate_bytes;
        output_bytes -= rate_bytes;
        XRH1280(0, squeeze_rounds, state);
    }
    memcpy(digest, state_bytes, output_bytes);
    return 0;
}
