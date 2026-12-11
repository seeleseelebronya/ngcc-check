#ifndef CUISHEN_PARAMETERIZED_H
#define CUISHEN_PARAMETERIZED_H

#ifdef __cplusplus
extern "C" {
#endif

/* digest_bits is 512 or 768 or 1024. Allocate digest_bits / 8 bytes.
 * rounds is in [1, 64] for compression and finalization.
 * Returns 0 on success or -1 for invalid arguments.
 */
int CryptHash(int digest_bits, const unsigned char *msg,
              unsigned long long msg_bits, unsigned char *digest, unsigned rounds);

#ifdef __cplusplus
}
#endif

#endif
