# NGCC hash research

This fork of [ngcc-dev/ngcc-harness](https://github.com/ngcc-dev/ngcc-harness)
supports experiments on four NGCC hash candidates: **Cuishen**, **Iphe**,
**MegaScon**, and **XRH-1**. The parameterized reference implementations let
researchers vary round counts at runtime and compare the resulting digests
with full-round outputs for the same message. The project also aims to check
reference behavior against the corresponding version of each specification.

## Project structure

The table lists the research code added by this fork. The candidate IDs match
the upstream submission directories.

| Candidate | Research directory | Supported parameters |
| --- | --- | --- |
| `hash-06` Cuishen | [Cuishen-Parameterized](hash-06/Cuishen/Implementations/Reference_Implementation/Cuishen-Parameterized/README.md) | 512-, 768-, and 1024-bit digests; Octarx round count |
| `hash-12` Iphe | [Iphe-Parameterized](hash-12/Iphe/Implementations/Reference_Implementation/Iphe-Parameterized/README.md) | 512-, 768-, and 1024-bit digests; outer rounds and inner steps for absorption |
| `hash-18` MegaScon | [MEGASCON-Parameterized](hash-18/Megascon/Implementations/Reference_Implementation/MEGASCON-Parameterized/README.md) | 384-, 512-, 768-, and 1024-bit digests; permutation round count; two XOF variants through the C API |
| `hash-28` XRH-1 | [XRH-1-Parameterized](hash-28/XRH-1/Implementations/Reference_Implementation/XRH-1-Parameterized/README.md) | 512-, 768-, and 1024-bit digests; separate round counts for `g`, `h`, and squeezing |

[tools/parameterized_hash/](tools/parameterized_hash/) contains the shared
build rules, digest CLI, self-test, and KAT driver for Cuishen, MegaScon,
and XRH-1. Iphe has its own tools in its parameterized directory.

## Run an experiment

From any parameterized directory, use Make and a C99 compiler to build the
tools and run the full-round smoke tests.

```sh
make
make test
```

Round counts are integers and all ranges below are inclusive. Each count is
validated independently, with a minimum of `1`.

| Algorithm and variant | Legal round arguments in CLI order | Full-round arguments |
| --- | --- | --- |
| Cuishen, all digest lengths | `rounds` 1–64 | `64` |
| Iphe, all digest lengths | `r` 1–5, `i` 1–5 | `5 5` |
| MegaScon-384 and MegaScon-512 | `rounds` 1–15 | `15` |
| MegaScon-768 and MegaScon-1024 | `rounds` 1–16 | `16` |
| MegaScon-384-XOF and MegaScon-512-XOF (C API) | `rounds` 1–15 | `15` |
| XRH-1, all digest lengths | `g` 1–9, `h` 1–9, `squeeze` 1–18 | `9 9 18` |

Run the digest tool from the directory for the corresponding algorithm.
These examples all use the message `616263` (ASCII `abc`).

```sh
./hash_digest 512 12 616263        # Cuishen
./iphe_digest 512 1 3 616263       # Iphe
./hash_digest 768 8 616263         # MegaScon
./hash_digest 1024 4 5 10 616263   # XRH-1
```

Each command prints the requested digest and the full-round digest. An
optional final argument gives the message length in bits. For example,
`./iphe_digest 512 1 3 B680 9` hashes the first nine bits of `B680`.
See each implementation's README for the exact round semantics and C API.

## Full-round checks and specification versions

Run `make kat-short` in a parameterized directory to generate the
`2^12` and `2^23` known-answer test (KAT) suites for its fixed-length variants.
The files are written to `output/`. Run `make kat` to also generate the
1 GiB message and million-iteration loop suites. To verify the results,
compare the generated files with vectors for the same specification revision.

The parameterized Iphe implementation follows the revised initialization rule
in §3.1 of the updated specification. Its digest-specific IV is derived using
all 25 small rounds, including in reduced-round experiments.
The original submission vectors use an all-zero initial state and produce
different digests.

Cuishen, MegaScon, and XRH-1 short full-round KAT outputs were checked against
the upstream `kat.sha256` manifests. Those checks establish agreement with
the submitted vectors for the tested suites. Specification-to-code
equivalence across inputs is a separate research goal.

For the original harness, submission archives, and upstream reproduction
workflows, see the [upstream README](https://github.com/ngcc-dev/ngcc-harness#readme).
