#include "CryptHash_AlgorithmInstance.h"

int cuishen_octarx256(const unsigned char *msg, unsigned long long msg_bits,
                      unsigned char *digest, int rounds);
int cuishen_octarx512(int digest_bits, const unsigned char *msg,
                      unsigned long long msg_bits, unsigned char *digest, int rounds);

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
