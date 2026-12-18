# Parameterized XRH-1 reference implementation

Build with `make` and run the full-round smoke tests with `make test`.
The digest CLI prints the requested digest followed by the standard digest for
the same input.

```sh
./hash_digest 1024 4 5 10 616263
```

The argument order is `<512|768|1024> <g> <h> <squeeze> <msg_hex> [msg_bits]`.
Use one hex pair per input byte and `''` for the empty message. An optional
`msg_bits` selects that many leading bits, reading each byte from its most
significant bit. Otherwise the entire input is hashed.

## Round parameters

| CLI argument | C API argument | Legal values | Full-round value | First round index |
| --- | --- | --- | --- | --- |
| `g` | `g_rounds` | Integers 1–9 | `9` | `0` |
| `h` | `h_rounds` | Integers 1–9 | `9` | `9` |
| `squeeze` | `squeeze_rounds` | Integers 1–18 | `18` | `0` |

The three counts are independently selectable for every digest length. In
absorption, `g` executes before the capacity feed-forward and `h` executes
after it. The `h` round indices always start at `9`, even when `g` is reduced.
The `squeeze` count applies to each permutation between output blocks. XRH-1-512
fits its digest in the first output block, so its digest is independent of the
`squeeze` count. The argument still needs to be in range.

## Inspect a raw XRH-p state

Use Python 3 and a C99 compiler on Linux to apply rounds directly to a 160-byte
state. The script runs round indices `0` through `rounds - 1` and prints the full
160-byte result in hexadecimal, with each state word serialized little-endian.

```sh
python3 xrh_permute.py 3 "$STATE_HEX"
python3 xrh_permute.py --message-87 4 "$MSG_HEX"
```

`--message-87` takes an 87-byte message and constructs the initial state by
appending `0x81` and 72 zero bytes. The script compiles a temporary wrapper
around `XRH1280` and accepts `--cc` to select the compiler.

## Full-round KATs

Run `make kat-short` for the standard short and medium KAT suites at every
fixed digest length. Run `make kat` to include the 1 GiB message and
million-iteration suites. Results go to `output/`. For a single digest length,
run `./KAT_CryptHash --short 512`. The generator uses standard round counts.

The C interface is declared in
[CryptHash_AlgorithmInstance.h](CryptHash_AlgorithmInstance.h). Link the sources
listed in `HASH_SOURCES` in the local Makefile.
