#ifndef MEGASCON_PARAMETERIZED_H
#define MEGASCON_PARAMETERIZED_H

#ifdef __cplusplus
extern "C" {
#endif

/* digest_bits is 384 or 512 or 768 or 1024. Allocate digest_bits / 8 bytes.
 * rounds is in [1, 15] for 384/512 and [1, 16] for 768/1024.
 * Returns 0 on success or -1 for invalid arguments.
 */
int CryptHash(int digest_bits, const unsigned char *msg,
              unsigned long long msg_bits, unsigned char *digest, unsigned rounds);

/* instance_bits is 384 or 512. Output holds ceil(output_bits / 8) bytes.
 * A single round count in [1, 15] applies to absorption and squeezing.
 */
int MegaSconXOF(int instance_bits, int output_bits, const unsigned char *msg,
                unsigned long long msg_bits, unsigned char *output, unsigned rounds);

#ifdef __cplusplus
}
#endif

#endif
