#include "CryptHash_AlgorithmInstance_fast.cpp"

#include <cstdint>
#include <cstring>

extern "C" {

void megascon_permute(unsigned int rounds, uint8_t *state)
{
    State2048 s;

    std::memcpy(&s, state, sizeof(s));

#if defined(__AVX2__)
    permute2048_avx2(s, rounds);
#elif defined(__SSSE3__)
    permute2048_sse(s, rounds);
#else
    permute2048_scalar(s, rounds);
#endif

    std::memcpy(state, &s, sizeof(s));
}

}