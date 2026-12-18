#!/usr/bin/env python3
"""Run a prefix of the XRH-p permutation on one state."""

import argparse
import ctypes
from pathlib import Path
import struct
import subprocess
import tempfile


STATE_LAYOUT = struct.Struct("<20Q")
STATE_WORDS = ctypes.c_uint64 * 20

WRAPPER = """\
#include "CryptHash_AlgorithmInstance.c"

void xrh_permute(int rounds, uint64_t state[STATE_LANES])
{
    XRH1280(0, rounds, state);
}
"""


def permute(state_bytes: bytes, rounds: int, compiler: str) -> bytes:
    source_dir = Path(__file__).resolve().parent
    state = STATE_WORDS(*STATE_LAYOUT.unpack(state_bytes))
    with tempfile.TemporaryDirectory(prefix="xrh-permute-") as work:
        wrapper = Path(work) / "wrapper.c"
        wrapper.write_text(WRAPPER, encoding="utf-8")
        library = Path(work) / "xrh_permute.so"
        subprocess.run(
            [compiler, "-std=c99", "-O2", "-shared", "-fPIC", "-I", str(source_dir),
             str(wrapper), "-o", str(library)],
            check=True,
        )
        xrh_permute = ctypes.CDLL(str(library)).xrh_permute
        xrh_permute.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint64)]
        xrh_permute.restype = None
        xrh_permute(rounds, state)
    return STATE_LAYOUT.pack(*state)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rounds", type=int, metavar="ROUNDS", help="round count from 1 through 18")
    parser.add_argument("input_hex", help="160-byte state in hexadecimal")
    parser.add_argument("--message-87", action="store_true",
                        help="treat input as an 87-byte message and build its padded state")
    parser.add_argument("--cc", default="cc", help="C compiler executable (default: cc)")
    args = parser.parse_args()
    if not 1 <= args.rounds <= 18:
        parser.error("rounds must be in [1, 18]")

    try:
        state = bytes.fromhex(args.input_hex)
    except ValueError:
        parser.error("input must contain two hexadecimal digits per byte")

    if args.message_87:
        if len(state) != 87:
            parser.error("--message-87 requires exactly 87 input bytes")
        state = (state + b"\x81").ljust(STATE_LAYOUT.size, b"\0")
    elif len(state) != STATE_LAYOUT.size:
        parser.error("a raw state requires exactly 160 input bytes")

    try:
        output = permute(state, args.rounds, args.cc)
    except (OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Could not build or load the C wrapper: {error}\n")
    print(output.hex())


if __name__ == "__main__":
    main()
