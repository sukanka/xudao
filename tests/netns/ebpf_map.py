"""Read the XUDAO eBPF maps from `bpftool -j map dump` JSON.

`bpftool` exposes a named `formatted` view when the map carries BTF (it does for
the objects xudao builds). Fall back to decoding raw little-endian bytes so the
harness also works with older bpftool releases that only print hex bytes.

Usage:
    ebpf_map.py stats INDEX < stats.json
    ebpf_map.py state < state.json
"""

import json
import sys

def decode_little_endian(value):
    if isinstance(value, int):
        return value
    return int.from_bytes(bytes(int(byte, 16) for byte in value), "little")


def raw_key(entry):
    key = entry["key"]
    if isinstance(key, dict):
        key = key["value"]
    return decode_little_endian(key)


def stats_total(entries, index):
    for entry in entries:
        formatted = entry.get("formatted")
        if formatted is not None:
            if formatted.get("key") == index:
                return sum(item.get("value", 0) for item in formatted.get("values", []))
            continue
        if raw_key(entry) == index:
            return sum(decode_little_endian(item["value"]) for item in entry["values"])
    raise SystemExit(f"stats index {index} is missing")


def state_generation(entries):
    entry = entries[0]
    formatted = entry.get("formatted", {}).get("value")
    if isinstance(formatted, int):
        return formatted
    return decode_little_endian(entry["value"])


def main():
    command = sys.argv[1]
    entries = json.load(sys.stdin)
    if command == "stats":
        print(stats_total(entries, int(sys.argv[2])))
    elif command == "state":
        print(state_generation(entries))
    else:
        raise SystemExit(f"unknown command {command}")


if __name__ == "__main__":
    main()
