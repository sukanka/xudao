"""Read the XUDAO eBPF maps from `bpftool -j map dump` JSON.

`bpftool` exposes a named `formatted` view when the map carries BTF (it does for
the objects xudao builds). Fall back to decoding raw little-endian bytes so the
harness also works with older bpftool releases that only print hex bytes.

Usage:
    ebpf_map.py stats INDEX < stats.json
    ebpf_map.py state FIELD < state.json
"""

import json
import sys

STATE_OFFSETS = {
    "abi_version": 0,
    "enabled": 4,
    "active_gen": 8,
    "flags": 12,
}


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


def state_field(entries, field):
    if field not in STATE_OFFSETS:
        raise SystemExit(f"unknown state field {field}")
    entry = entries[0]
    formatted = entry.get("formatted")
    if formatted is not None and isinstance(formatted.get("value"), dict):
        return formatted["value"][field]
    raw = entry["value"]
    offset = STATE_OFFSETS[field]
    return decode_little_endian(raw[offset : offset + 4])


def main():
    command = sys.argv[1]
    entries = json.load(sys.stdin)
    if command == "stats":
        print(stats_total(entries, int(sys.argv[2])))
    elif command == "state":
        print(state_field(entries, sys.argv[2]))
    else:
        raise SystemExit(f"unknown command {command}")


if __name__ == "__main__":
    main()
