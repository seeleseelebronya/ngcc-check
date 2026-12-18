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

## Round parameters

| Variant | Legal `rounds` values | Full-round value |
| --- | --- | --- |
| MegaScon-384 and MegaScon-512 | Integers 1–15 | `15` |
| MegaScon-768 and MegaScon-1024 | Integers 1–16 | `16` |
| MegaScon-384-XOF and MegaScon-512-XOF | Integers 1–15 | `15` |

Each permutation starts at round index `0` and executes the requested number
of rounds. For fixed-length variants, the count applies to every absorption
permutation. For XOF, it also applies to permutations between output blocks.
Call `MegaSconXOF` through the C API to select an XOF variant. The digest CLI
and Make KAT targets cover the fixed-length variants.

## Full-round KATs

Run `make kat-short` for the standard short and medium KAT suites at every
fixed digest length. Run `make kat` to include the 1 GiB message and
million-iteration suites. Results go to `output/`. For a single digest length,
run `./KAT_CryptHash --short 384`. The generator uses standard round counts.

The C interface is declared in
[CryptHash_AlgorithmInstance.h](CryptHash_AlgorithmInstance.h). Link the sources
listed in `HASH_SOURCES` in the local Makefile.
