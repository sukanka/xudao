"""Locate and decode the fixture's own XUDAO eBPF maps from bpftool JSON.

BPF map and program names are global to the kernel, not scoped to a network
namespace. When two netns fixtures run at once (the ignored Rust tests do),
each creates a map named ``XUDAO_STATS``. Looking a map up with
``bpftool map dump name`` can therefore read the other fixture's map or emit no
JSON at all, which surfaces as a parse error. Always resolve the exact
classifier attached to this fixture's ingress, then keep only the map IDs that
program references. Other programs and their maps are never inspected.

``bpftool`` exposes a BTF-formatted view when the map carries BTF (the objects
xudao builds do). Fall back to decoding raw little-endian bytes so the harness
also works with older bpftool releases.

Usage:
    ebpf_map.py scope-abi3 INTERFACE GENERATION
    ebpf_map.py stats INDEX < stats.json
    ebpf_map.py state < state.json
"""

import json
import subprocess
import sys

PROGRAM_NAME = "xudao_classify"
STATE_MAP = "XUDAO_STATE"
STATS_MAP = "XUDAO_STATS"

# ABI 3 layouts as bpftool reports them. These are fixture invariants: the ABI 3
# harness must not silently read an older map that happens to share the name.
STATE_LAYOUT = ("array", 4, 4, 1)
STATS_LAYOUT = ("percpu_array", 4, 8, 19)
LAYOUT_FIELDS = ("type", "bytes_key", "bytes_value", "max_entries")


class ScopeError(Exception):
    """The fixture's own classifier or a map it owns could not be identified."""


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


def one_record(data, what):
    if isinstance(data, dict):
        return data
    if isinstance(data, list) and len(data) == 1:
        return data[0]
    raise ScopeError(f"expected one {what} record, got {data!r}")


def ingress_program_id(filters):
    """Return the single BPF classifier attached to the fixture's ingress."""
    if not isinstance(filters, list):
        raise ScopeError(f"expected a TC filter array, got {filters!r}")
    attached = []
    for item in filters:
        if not isinstance(item, dict):
            raise ScopeError(f"unexpected TC filter record {item!r}")
        options = item.get("options")
        if item.get("kind") != "bpf" or not options:
            continue  # tc can emit a filter header before the actual instance.
        older = options.get("id")
        newer = (options.get("prog") or {}).get("id")
        program_id = newer if newer is not None else older
        if (not isinstance(program_id, int) or program_id <= 0
                or (older is not None and newer is not None and older != newer)):
            raise ScopeError(f"cannot identify the ingress program from {item!r}")
        attached.append(program_id)
    if len(attached) != 1:
        raise ScopeError(f"expected one ingress BPF program, found {attached}")
    return attached[0]


def program_map_ids(program):
    """Return only the map IDs owned by the fixture's own classifier."""
    if program.get("name") != PROGRAM_NAME:
        raise ScopeError(f"unexpected ingress program {program.get('name')!r}")
    ids = program.get("map_ids")
    if not isinstance(ids, list) or not ids:
        raise ScopeError("ingress program reports no map IDs")
    if any(not isinstance(map_id, int) or map_id <= 0 for map_id in ids):
        raise ScopeError(f"ingress program has invalid map IDs {ids!r}")
    return ids


def named_map(records, name):
    """Pick the unique map named ``name`` from one program's owned records."""
    matches = [record for record in records if record.get("name") == name]
    if len(matches) != 1:
        raise ScopeError(f"expected one {name} map, found {len(matches)}")
    return matches[0]


def check_layout(record):
    expected = STATE_LAYOUT if record.get("name") == STATE_MAP else STATS_LAYOUT
    if tuple(record.get(field) for field in LAYOUT_FIELDS) != expected:
        raise ScopeError(f"unexpected {record.get('name')} layout {record!r}")


def run_json(*command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise ScopeError(f"{' '.join(command)}: {result.stderr.strip()}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ScopeError(f"{' '.join(command)} did not return JSON: {error}") from None


def scoped_ids(interface, generation, read_json=run_json):
    """Resolve (program, state, stats) IDs for the interface's own classifier.

    Re-resolving on every call keeps the answer correct across reloads and
    concurrent fixtures; no lookup ever uses a bare map or program name.
    """
    filters = read_json("tc", "-j", "filter", "show", "dev", interface, "ingress")
    program_id = ingress_program_id(filters)
    program = one_record(
        read_json("bpftool", "-j", "prog", "show", "id", str(program_id)), "program")
    records = [
        one_record(read_json("bpftool", "-j", "map", "show", "id", str(map_id)), "map")
        for map_id in program_map_ids(program)
    ]
    state = named_map(records, STATE_MAP)
    stats = named_map(records, STATS_MAP)
    check_layout(state)
    check_layout(stats)
    entries = read_json("bpftool", "-j", "map", "dump", "id", str(state["id"]))
    if not isinstance(entries, list) or not entries:
        raise ScopeError(f"{STATE_MAP} dump is empty")
    active = state_generation(entries)
    if active != generation:
        raise ScopeError(f"active generation {active} is not the requested {generation}")
    return program_id, state["id"], stats["id"]


def main():
    command = sys.argv[1]
    if command == "scope-abi3":
        try:
            ids = scoped_ids(sys.argv[2], int(sys.argv[3]))
        except (ScopeError, ValueError) as error:
            raise SystemExit(
                f"cannot scope ABI 3 on {sys.argv[2]} ingress: {error}") from None
        print(*ids)
        return
    entries = json.load(sys.stdin)
    if command == "stats":
        print(stats_total(entries, int(sys.argv[2])))
    elif command == "state":
        print(state_generation(entries))
    else:
        raise SystemExit(f"unknown command {command}")


if __name__ == "__main__":
    main()
