/**
 * @file
 * @brief Dispatch parameterized Cuishen calls to the matching Octarx backend.
 *
 * @note All functions borrow their buffers for the duration of the call.
 *       They retain no pointers, transfer no ownership and perform no heap
 *       allocation or deallocation. Temporary arrays have automatic storage
 *       duration. Only outputs and in-place state are modified.
 */
#include "CryptHash_AlgorithmInstance.h"

/**
 * @brief Compute Cuishen-512 using the Octarx256 backend in octarx256.c.
 * @param[in] msg Message bytes, or NULL for the empty message.
 * @param[in] msg_bits Number of message bits, MSB first in each byte.
 * @param[out] digest Caller-owned buffer for 64 bytes in big-endian word order.
 * @param[in] rounds Validated Octarx round count from 1 to 64.
 * @retval 0 Digest written.
 * @note CryptHash() checks the arguments before calling this backend.
 */
int cuishen_octarx256(const unsigned char *msg, unsigned long long msg_bits,
                      unsigned char *digest, int rounds);

/**
 * @brief Compute a long Cuishen digest using Octarx512 in octarx512.c.
 * @param[in] digest_bits Selects the IV and output size, either 768 or 1024.
 * @param[in] msg Message bytes, or NULL for the empty message.
 * @param[in] msg_bits Number of message bits, MSB first in each byte.
 * @param[out] digest Caller-owned buffer for 96 or 128 bytes, respectively.
 * @param[in] rounds Validated Octarx round count from 1 to 64.
 * @retval 0 Digest written in big-endian word order.
 * @note CryptHash() checks the arguments before calling this backend.
 */
int cuishen_octarx512(int digest_bits, const unsigned char *msg,
                      unsigned long long msg_bits, unsigned char *digest, int rounds);

/**
 * @brief Select the Cuishen backend and hash one message.
 *
 * @code{.c}
 * const unsigned char msg[] = {0x61, 0x62, 0x63};
 * unsigned char digest[64];
 * int rc = CryptHash(512, msg, 24, digest, 64);
 * @endcode
 *
 * @param[in] digest_bits Digest size in bits, 512, 768 or 1024.
 * @param[in] msg At least ceil(msg_bits / 8) readable bytes, or NULL for zero bits.
 * @param[in] msg_bits Number of leading bits to hash, MSB first in each byte.
 * @param[out] digest Caller storage for digest_bits / 8 raw bytes.
 * @param[in] rounds Octarx rounds for all stages, 1 to 64 (full count 64).
 * @retval 0 Digest written.
 * @retval -1 Invalid size, round settings or null pointer for a required
 *            buffer. The output is unchanged.
 * @note Both backends write directly to the supplied digest buffer.
 */
int CryptHash(int digest_bits, const unsigned char *msg,
              unsigned long long msg_bits, unsigned char *digest, unsigned rounds)
{
    if (!digest || (!msg && msg_bits) || rounds < 1 || rounds > 64)
        return -1;
    switch (digest_bits) {
    case 512:
        return cuishen_octarx256(msg, msg_bits, digest, (int)rounds);
    case 768:
    case 1024:
        return cuishen_octarx512(digest_bits, msg, msg_bits, digest, (int)rounds);
    default:
        return -1;
    }
}
