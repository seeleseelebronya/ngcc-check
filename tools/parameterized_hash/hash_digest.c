#include "hash_driver.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    int digest_bits;
    unsigned rounds[HASH_ROUND_COUNT], standard[HASH_ROUND_COUNT];
    unsigned long long message_bits;
    unsigned char configured[1024 / 8], full[1024 / 8];
    const int hex_index = 2 + HASH_ROUND_COUNT;

    if (argc < hex_index + 1 || argc > hex_index + 2 ||
        parse_digest_length(argv[1], &digest_bits) != 0) {
        fprintf(stderr, "Usage: %s <%s> <%s> <msg_hex> [msg_bits]\n",
                argv[0], HASH_DIGEST_BITS, HASH_ROUND_LABELS);
        return EXIT_FAILURE;
    }
    full_rounds(digest_bits, standard);
    for (unsigned j = 0; j < HASH_ROUND_COUNT; ++j) {
        unsigned long long count;
        if (parse_number(argv[2 + j], &count) != 0 || count < 1 || count > standard[j]) {
            fprintf(stderr, "Round argument %u must be in [1, %u].\n", j + 1, standard[j]);
            return EXIT_FAILURE;
        }
        rounds[j] = (unsigned)count;
    }

    const char *hex = argv[hex_index];
    size_t hex_length = strlen(hex);
    if (hex_length % 2 != 0) {
        fputs("Message hex must contain two digits per byte.\n", stderr);
        return EXIT_FAILURE;
    }

    size_t message_bytes = hex_length / 2;
    message_bits = 8ULL * message_bytes;
    if (argc == hex_index + 2 &&
        (parse_number(argv[hex_index + 1], &message_bits) != 0 || message_bits > 8ULL * message_bytes)) {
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

    int result = hash_with_rounds(digest_bits, message, message_bits, configured, rounds);
    result |= hash_with_rounds(digest_bits, message, message_bits, full, standard);
    free(message);
    if (result != 0) {
        fputs("CryptHash failed.\n", stderr);
        return EXIT_FAILURE;
    }

    size_t digest_bytes = (size_t)digest_bits / 8;
    printf("%s-%d, msg_bits=%llu\n", HASH_NAME, digest_bits, message_bits);
    fputs("requested  ", stdout);
    print_digest(configured, digest_bytes);
    fputs("full       ", stdout);
    print_digest(full, digest_bytes);
    return EXIT_SUCCESS;
}
