# Parameterized Cuishen reference implementation

Build with `make` and run the full-round smoke tests with `make test`.
The digest CLI prints the requested digest followed by the standard digest for
the same input.

```sh
./hash_digest 512 12 616263
```

The argument order is `<512|768|1024> <rounds> <msg_hex> [msg_bits]`.
Use one hex pair per input byte and `''` for the empty message. An optional
`msg_bits` selects that many leading bits, reading each byte from its most
significant bit. Otherwise the entire input is hashed.

## Round parameters

`rounds` accepts any integer from `1` through `64` for each digest length.
Set it to `64` for full rounds. The same count applies to the Octarx key
schedule and encryption in both message compression and finalization. A
reduced setting uses the first `rounds` rounds, starting at index `0`.

## Full-round KATs

Run `make kat-short` for the standard short and medium KAT suites at every
fixed digest length. Run `make kat` to include the 1 GiB message and
million-iteration suites. Results go to `output/`. For a single digest length,
run `./KAT_CryptHash --short 512`. The generator uses standard round counts.

The C interface is declared in
[CryptHash_AlgorithmInstance.h](CryptHash_AlgorithmInstance.h). Link the sources
listed in `HASH_SOURCES` in the local Makefile.
