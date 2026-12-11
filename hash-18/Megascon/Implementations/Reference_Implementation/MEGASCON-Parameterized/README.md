# Parameterized MEGASCON reference implementation

Build with `make` and run the full-round smoke tests with `make test`.
The digest CLI prints the requested digest followed by the standard digest for
the same input.

```sh
./hash_digest 768 8 616263
```

The argument order is `<384|512|768|1024> <rounds> <msg_hex> [msg_bits]`.
Use one hex pair per input byte and `''` for the empty message. An optional
`msg_bits` selects that many leading bits, reading each byte from its most
significant bit. Otherwise the entire input is hashed.

The round counts control every permutation. The standard count is 15 for 384/512 and 16 for 768/1024.

MegaScon also exposes `MegaSconXOF` for the 384 and 512 XOF instances. The
digest CLI and Make KAT targets cover the fixed-length instances.

Run `make kat-short` for the standard short and medium KAT suites at every
fixed digest length. Run `make kat` to include the 1 GiB message and
million-iteration suites. Results go to `output/`. For a single digest length,
run `./KAT_CryptHash --short 384`. The generator uses standard round counts.

The C interface is declared in
[CryptHash_AlgorithmInstance.h](CryptHash_AlgorithmInstance.h). Link the sources
listed in `HASH_SOURCES` in the local Makefile.
