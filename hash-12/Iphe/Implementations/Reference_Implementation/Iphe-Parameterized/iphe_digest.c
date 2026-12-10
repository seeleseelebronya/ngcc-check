#include "CryptHash_AlgorithmInstance.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_number(const char *text, unsigned long long *value)
{
    char *end;
    if (*text < '0' || *text > '9')
        return -1;
    errno = 0;
    *value = strtoull(text, &end, 10);
    return errno == ERANGE || *end != '\0' ? -1 : 0;
}

static int hex_digit(char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

static void print_digest(const unsigned char *digest, size_t length)
{
    for (size_t i = 0; i < length; i++)
        printf("%02X", (unsigned)digest[i]);
    putchar('\n');
}

int main(int argc, char **argv)
{
    unsigned long long digest_bits, rounds, steps, message_bits;
    unsigned char configured[1024 / 8], full[1024 / 8];

    if (argc < 5 || argc > 6 ||
        parse_number(argv[1], &digest_bits) != 0 ||
        (digest_bits != 512 && digest_bits != 768 && digest_bits != 1024) ||
        parse_number(argv[2], &rounds) != 0 || rounds < 1 || rounds > 5 ||
        parse_number(argv[3], &steps) != 0 || steps < 1 || steps > 5) {
        fprintf(stderr, "Usage: %s <512|768|1024> <r:1-5> <i:1-5> <msg_hex> [msg_bits]\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *hex = argv[4];
    size_t hex_length = strlen(hex);
    if (hex_length % 2 != 0) {
        fputs("Message hex must contain two digits per byte.\n", stderr);
        return EXIT_FAILURE;
    }

    size_t message_bytes = hex_length / 2;
    message_bits = 8ULL * message_bytes;
    if (argc == 6 &&
        (parse_number(argv[5], &message_bits) != 0 || message_bits > 8ULL * message_bytes)) {
        fputs("Message bit length must fit in the supplied bytes.\n", stderr);
        return EXIT_FAILURE;
    }

    unsigned char *message = message_bytes ? malloc(message_bytes) : NULL;
    if (message_bytes && !message) {
        fputs("Could not allocate the message buffer.\n", stderr);
        return EXIT_FAILURE;
    }

    for (size_t i = 0; i < message_bytes; i++) {
        int high = hex_digit(hex[2 * i]);
        int low = hex_digit(hex[2 * i + 1]);
        if (high < 0 || low < 0) {
            fputs("Message contains an invalid hex digit.\n", stderr);
            free(message);
            return EXIT_FAILURE;
        }
        message[i] = (unsigned char)(16 * high + low);
    }

    int result = CryptHash((int)digest_bits, message, message_bits, configured,
                           (unsigned)rounds, (unsigned)steps);
    result |= CryptHash((int)digest_bits, message, message_bits, full, 5, 5);
    free(message);
    if (result != 0) {
        fputs("CryptHash failed.\n", stderr);
        return EXIT_FAILURE;
    }

    size_t digest_bytes = (size_t)digest_bits / 8;
    printf("Iphe-%llu, msg_bits=%llu\n", digest_bits, message_bits);
    printf("r=%llu i=%llu  ", rounds, steps);
    print_digest(configured, digest_bytes);
    fputs("full (5,5)  ", stdout);
    print_digest(full, digest_bytes);
    return EXIT_SUCCESS;
}
