#ifndef PARAMETERIZED_HASH_PARAMETERS_H
#define PARAMETERIZED_HASH_PARAMETERS_H

#include "CryptHash_AlgorithmInstance.h"

#define HASH_NAME "XRH-1"
#define HASH_DIGEST_BITS "512|768|1024"
#define HASH_ROUND_LABELS "g h squeeze"
#define HASH_ROUND_COUNT 3
#define HASH_DEFAULT_BITS 512

static const int hash_digest_lengths[] = {512, 768, 1024};

static inline void full_rounds(int bits, unsigned r[HASH_ROUND_COUNT])
{
    (void)bits;
    const unsigned standard[] = {9, 9, 18};
    for (unsigned j = 0; j < HASH_ROUND_COUNT; ++j)
        r[j] = standard[j];
}

static inline int hash_with_rounds(int bits, const unsigned char *msg,
                                   unsigned long long msg_bits, unsigned char *digest,
                                   const unsigned r[HASH_ROUND_COUNT])
{
    return CryptHash(bits, msg, msg_bits, digest, r[0], r[1], r[2]);
}

#endif
