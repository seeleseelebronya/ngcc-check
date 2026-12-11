#ifndef XRH_1_PARAMETERIZED_H
#define XRH_1_PARAMETERIZED_H

#ifdef __cplusplus
extern "C" {
#endif

/* digest_bits is 512 or 768 or 1024. Allocate digest_bits / 8 bytes.
 * g_rounds and h_rounds are in [1, 9], and squeeze_rounds is in [1, 18].
 * The h segment starts at round index 9.
 * Returns 0 on success or -1 for invalid arguments.
 */
int CryptHash(int digest_bits, const unsigned char *msg,
              unsigned long long msg_bits, unsigned char *digest, unsigned g_rounds, unsigned h_rounds,
              unsigned squeeze_rounds);

#ifdef __cplusplus
}
#endif

#endif
