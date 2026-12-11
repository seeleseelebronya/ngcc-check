#ifndef PARAMETERIZED_HASH_DRIVER_H
#define PARAMETERIZED_HASH_DRIVER_H

#include "parameters.h"
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>

static inline int parse_number(const char *text, unsigned long long *value)
{
    char *end;
    if (*text < '0' || *text > '9')
        return -1;
    errno = 0;
    *value = strtoull(text, &end, 10);
    return errno == ERANGE || *end != '\0' ? -1 : 0;
}

static inline int parse_digest_length(const char *text, int *bits)
{
    unsigned long long value;
    if (parse_number(text, &value) != 0)
        return -1;
    for (size_t j = 0; j < sizeof(hash_digest_lengths) / sizeof(hash_digest_lengths[0]); ++j) {
        if (value == (unsigned)hash_digest_lengths[j]) {
            *bits = hash_digest_lengths[j];
            return 0;
        }
    }
    return -1;
}

static inline int hash_full(int bits, const unsigned char *msg,
                            unsigned long long msg_bits, unsigned char *digest)
{
    unsigned rounds[HASH_ROUND_COUNT];
    full_rounds(bits, rounds);
    return hash_with_rounds(bits, msg, msg_bits, digest, rounds);
}

#endif
