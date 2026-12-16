CC := clang
CFLAGS ?= -O1 -std=c99
TEST_FLAGS ?= -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion \
              -Wshadow -Wstrict-aliasing=2 -fsanitize=address,undefined,leak

DRIVER_DIR := ../../../../../tools/parameterized_hash
DRNG_DIR := ../../../../../api
DRIVER_HEADERS := $(DRIVER_DIR)/hash_driver.h parameters.h CryptHash_AlgorithmInstance.h
PROGRAMS := hash_digest hash_selftest KAT_CryptHash

.PHONY: all test kat kat-short kat-short-test clean
all: $(PROGRAMS)

$(PROGRAMS) KAT_CryptHash_test: $(MAKEFILE_LIST)

hash_digest hash_selftest: %: $(DRIVER_DIR)/%.c $(HASH_SOURCES) $(DRIVER_HEADERS)
	$(CC) -I. $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

# Keep the test flags even when CFLAGS is supplied on the command line.
KAT_CryptHash_test: override CFLAGS += $(TEST_FLAGS)
KAT_CryptHash KAT_CryptHash_test: $(DRIVER_DIR)/KAT_CryptHash.c $(DRNG_DIR)/drng.c \
                                  $(DRNG_DIR)/drng.h $(HASH_SOURCES) $(DRIVER_HEADERS)
	$(CC) -I. -I$(DRNG_DIR) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

test: hash_selftest
	./hash_selftest

kat: KAT_CryptHash
	@set -e; for bits in $(DIGEST_LENGTHS); do ./KAT_CryptHash "$$bits"; done

kat-short: KAT_CryptHash
	@set -e; for bits in $(DIGEST_LENGTHS); do ./KAT_CryptHash --short "$$bits"; done

kat-short-test: export UBSAN_OPTIONS ?= print_stacktrace=1:halt_on_error=1
kat-short-test: KAT_CryptHash_test
	@set -e; for bits in $(DIGEST_LENGTHS); do ./KAT_CryptHash_test --short "$$bits"; done

# Preserve generated KAT results in output/.
clean:
	$(RM) $(PROGRAMS) KAT_CryptHash_test
