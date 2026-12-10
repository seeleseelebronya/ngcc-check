CC ?= cc
CFLAGS ?= -O2 -std=c99

.PHONY: all test kat kat-short
all: iphe_selftest KAT_CryptHash iphe_digest

iphe_selftest: iphe_selftest.c CryptHash_AlgorithmInstance.c CryptHash_AlgorithmInstance.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

KAT_CryptHash: KAT_CryptHash.c drng.c drng.h CryptHash_AlgorithmInstance.c CryptHash_AlgorithmInstance.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

test: iphe_selftest
	./iphe_selftest

kat: KAT_CryptHash
	./KAT_CryptHash 512
	./KAT_CryptHash 768
	./KAT_CryptHash 1024

kat-short: KAT_CryptHash
	./KAT_CryptHash --short 512
	./KAT_CryptHash --short 768
	./KAT_CryptHash --short 1024

iphe_digest: iphe_digest.c CryptHash_AlgorithmInstance.c CryptHash_AlgorithmInstance.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)
