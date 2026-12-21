#!/usr/bin/env python3
"""Run a prefix of the megascon permutation on one state."""

import argparse
import ctypes
from pathlib import Path
import struct
import subprocess
import tempfile


STATE_LAYOUT = struct.Struct("<32Q")

WRAPPER = """\
#include "CryptHash_AlgorithmInstance_fast.cpp"

void megascon_permute(unsigned int rounds, State2048 &s)
{
    permute2048_scalar(s, rounds);
}
"""

SSSE3_WRAPPER = """\
#include "CryptHash_AlgorithmInstance_fast.cpp"

void megascon_permute(unsigned int rounds, State2048 &s)
{
    permute2048_sse(s, rounds);
}
"""

AVX2_WRAPPER = """\
#include "CryptHash_AlgorithmInstance_fast.cpp"

void megascon_permute(unsigned int rounds, State2048 &s)
{
    permute2048_avx2(s, rounds);
}
"""

WRAPPERS = {
    "SCALAR": WRAPPER,
    "SSSE3": SSSE3_WRAPPER,
    "AVX2": AVX2_WRAPPER,
}

class State2048(ctypes.Structure):
    _fields_ = [
        ("w", (ctypes.c_uint64 * 4) * 8)
    ]
    _align_ = 64


def permute(
    state_bytes: bytes, rounds: int, compiler: str, instruction_set: str
) -> bytes:
    instruction_set_arg = "-m" + instruction_set
    wrapper_source = WRAPPERS[instruction_set.upper()]

    source_dir = Path(__file__).resolve().parent
    state = ctypes.create_string_buffer(state_bytes, len(state_bytes))

    with tempfile.TemporaryDirectory(prefix="megascon-permute-") as work:
        wrapper = Path(work) / "wrapper.cpp"
        wrapper.write_text(wrapper_source, encoding="utf-8")
        library = Path(work) / "megascon_permute.so"
        subprocess.run(
            [
                compiler, "-std=c++17", "-O2", "-shared", "-fPIC",
                instruction_set_arg, "-I", str(source_dir),
                str(wrapper), "-o", str(library)
            ],
            check=True,
        )
        megascon_permute = ctypes.CDLL(str(library)).megascon_permute
        megascon_permute.argtypes = [
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint8)
        ]
        megascon_permute.restype = None
        megascon_permute(rounds, state)
    return state.raw


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rounds", type=int, metavar="ROUNDS", help="round count from 1 through 15")
    parser.add_argument("input_hex", help="256-byte state in hexadecimal")
    parser.add_argument("--cc", default="c++", help="C compiler executable (default: c++)")
    parser.add_argument(
        "--instruction_set",
        choices=["scaler", "avx2", "ssse3"],
        default="scaler",
        type=str.lower,
        help="Instruction set implementation (default: scaler)"
    )
    args = parser.parse_args()

    if not 1 <= args.rounds <= 15:
        parser.error("rounds must be in [1, 15]")

    try:
        state = bytes.fromhex(args.input_hex)
    except ValueError:
        parser.error("input must contain two hexadecimal digits per byte")

    if len(state) != STATE_LAYOUT.size:
        parser.error("a raw state requires exactly 256 input bytes")

    try:
        output = permute(state, args.rounds, args.cc, args.instruction_set)
    except (OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Could not build or load the C++ wrapper: {error}\n")
    print(output.hex())


if __name__ == "__main__":
    main()
