CC ?= cc
CFLAGS ?= -O2 -std=c99

DRIVER_DIR := ../../../../../tools/parameterized_hash
DRNG_DIR := ../../../../../api
DRIVER_HEADERS := $(DRIVER_DIR)/hash_driver.h parameters.h CryptHash_AlgorithmInstance.h

.PHONY: all test kat kat-short
all: hash_digest hash_selftest KAT_CryptHash

hash_digest hash_selftest: %: $(DRIVER_DIR)/%.c $(HASH_SOURCES) $(DRIVER_HEADERS)
	$(CC) -I. $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

KAT_CryptHash: $(DRIVER_DIR)/KAT_CryptHash.c $(DRNG_DIR)/drng.c $(DRNG_DIR)/drng.h $(HASH_SOURCES) $(DRIVER_HEADERS)
	$(CC) -I. -I$(DRNG_DIR) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

test: hash_selftest
	./hash_selftest

kat: KAT_CryptHash
	@set -e; for bits in $(DIGEST_LENGTHS); do ./KAT_CryptHash "$$bits"; done

kat-short: KAT_CryptHash
	@set -e; for bits in $(DIGEST_LENGTHS); do ./KAT_CryptHash --short "$$bits"; done
