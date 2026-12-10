/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

#ifndef IPHE_PARAMETERIZED_CRYPTHASH_ALGORITHM_INSTANCE_H
#define IPHE_PARAMETERIZED_CRYPTHASH_ALGORITHM_INSTANCE_H

#ifdef __cplusplus
extern "C" {
#endif

/* digest_bit_length is 512, 768, or 1024. The caller supplies
 * digest_bit_length / 8 bytes for digest. The message length is in bits.
 *
 * rounds and steps_per_round set the loop bounds for r and i respectively.
 * These bounds apply when absorbing message and padding blocks. Both
 * indices start at zero, and both bounds must be in [1, 5].
 * IV derivation always uses (5, 5), regardless of the supplied bounds.
 *
 * Returns 0 on success or -1 for invalid arguments.
 */
int CryptHash(int digest_bit_length, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest,
              unsigned rounds, unsigned steps_per_round);

#ifdef __cplusplus
}
#endif

#endif
