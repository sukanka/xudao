"""Match a Linux daemon's ELF header to the declared Debian architecture."""

import sys

# ELF class and e_machine. All supported Debian targets are little-endian.
TARGETS = {
    "amd64": (2, 62),
    "arm64": (2, 183),
    "armhf": (1, 40),
    "i386": (1, 3),
    "riscv64": (2, 243),
}

arch, path = sys.argv[1:]
if arch not in TARGETS:
    sys.exit(f"unsupported Debian architecture: {arch}")
elf_class, machine = TARGETS[arch]
with open(path, "rb") as binary:
    header = binary.read(64)
if (
    len(header) < (64 if elf_class == 2 else 52)
    or header[:4] != b"\x7fELF"
    or header[4] != elf_class
    or header[5] != 1
    or int.from_bytes(header[18:20], "little") != machine
):
    sys.exit(f"daemon ELF architecture does not match {arch}")
