# Parameterized Iphe reference implementation

This implementation supports 512-, 768-, and 1024-bit digests with configurable
permutation loop bounds. It uses the IV defined in §3.1 of the
[updated specification](../../../../spec_updated.pdf). For a digest of
`d` bits, it applies the full permutation to `d` zero bits followed by
`2048 - d` one bits. Each digest length has its own IV.

## Build and run

Run these commands from this directory with Make and a C99 compiler.

```sh
make
make test
```

`make` builds `iphe_digest`, `iphe_selftest`, and `KAT_CryptHash`.
`make test` runs full-round self-tests for all three digest lengths, including
empty messages and messages whose lengths are not multiples of eight bits.

## Compare digests for your own message

```text
./iphe_digest <512|768|1024> <r> <i> <msg_hex> [msg_bits]
```

- `msg_hex` contains two hexadecimal digits per byte. Use `''` for the empty
  message. The optional `msg_bits` selects a prefix of the supplied bits.
  Omitting it uses all supplied bytes.
- The tool prints the digest for the requested settings, followed by the digest
  for the same message and digest length at the standard setting `(5, 5)`.

```sh
./iphe_digest 512 3 5 616263       # ASCII "abc", three rounds of five steps
./iphe_digest 512 3 4 616263       # Same message, four steps per round
./iphe_digest 768 2 4 B680 9      # First nine bits of B6 80
./iphe_digest 1024 5 5 ''         # Empty message at full rounds
```

Input bits are read most significant bit first within each message byte. The
implementation reverses each input byte's bits when packing 64-bit words in
little-endian byte order. Output words are serialized little-endian with their
bits left as-is within each byte. The CLI prints the resulting bytes in order,
so its full-round digest can be compared directly with a KAT's `Dst` field.

## Round parameters

| CLI argument | C API argument | Legal values | Full-round value |
| --- | --- | --- | --- |
| `r` | `rounds` | Integers 1–5 | `5` |
| `i` | `steps_per_round` | Integers 1–5 | `5` |

`r` counts outer rounds and `i` counts inner steps in each outer round. Both
loops start at index `0`, and all 25 pairs of counts are accepted for every
digest length. Each permutation used to absorb a message or padding block
executes `r × i` inner steps. For example, `1 3` runs one outer round with its
first three inner steps. IV derivation always uses `5 5`.

## Generate full-round KAT files

```sh
make kat-short                   # Generate the 2^12- and 2^23-bit suites
make kat                         # Also generate the 2^33-bit and loop suites
./KAT_CryptHash --short 768       # Generate the short suites for one digest length
```

Both Make targets cover all three digest lengths. The generator always uses
`(5, 5)` and writes files to `output/`. The full suite includes 1 GiB messages
and a million-iteration loop test, which can take several minutes. The generator
defaults to 512-bit digests when no digest length is supplied.

KAT generation writes the computed digests. Use reference vectors generated
with the updated IV when verifying them. The original submission vectors use
an all-zero initial state, so their digests differ. For example, on Linux:

```sh
diff --strip-trailing-cr /path/to/updated-vectors/KAT_2_12_Iphe-512.txt \
  output/KAT_2_12_Iphe-512.txt
```

## C API

Include [CryptHash_AlgorithmInstance.h](CryptHash_AlgorithmInstance.h) and compile
[CryptHash_AlgorithmInstance.c](CryptHash_AlgorithmInstance.c) with your caller.

```c
int CryptHash(int digest_bit_length, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *digest,
              unsigned rounds, unsigned steps_per_round);
```

Pass the message length in bits and allocate at least `digest_bit_length / 8`
bytes for the digest. The function returns `0` on success and `-1` for invalid
arguments.
