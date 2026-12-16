CC = clang
CFLAGS ?= -O1 -std=c99 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion \
          -Wshadow -Wstrict-aliasing=2 -fsanitize=address,undefined,leak

drng: drng.c drng.h
	$(CC) $(CFLAGS) -c drng.c -o drng.o

crypt-hash: CryptHash_AlgorithmInstance.c CryptHash_AlgorithmInstance.h
	$(CC) $(CFLAGS) -c CryptHash_AlgorithmInstance.c -o CryptHash_AlgorithmInstance.o

kat: drng crypt-hash KAT_CryptHash.c
	$(CC) $(CFLAGS) drng.o CryptHash_AlgorithmInstance.o KAT_CryptHash.c -o kat

kat-test: kat
	./kat

iphe_digest: iphe_digest.c CryptHash_AlgorithmInstance.c CryptHash_AlgorithmInstance.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

clean:
	rm kat drng.o CryptHash_AlgorithmInstance.o

.PHONY: clean
