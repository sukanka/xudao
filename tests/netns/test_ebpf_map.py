"""Offline checks for the fixture map resolver. No netns, bpftool, or BTF.

Map names are global in the kernel, so these tests model two fixtures that both
own ``XUDAO_STATE``/``XUDAO_STATS`` and assert that resolution only ever uses
the program attached to the fixture interface.
"""

import sys
sys.dont_write_bytecode = True

import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ebpf_map


def record(map_id, name, layout):
    kind, key, value, entries = layout
    return {
        "id": map_id,
        "name": name,
        "type": kind,
        "bytes_key": key,
        "bytes_value": value,
        "max_entries": entries,
    }


class FakeCommands:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, *command):
        self.calls.append(command)
        if command not in self.responses:
            raise AssertionError(f"unexpected command {command}")
        return self.responses[command]


def responses_for(program_id, state_id, stats_id, generation, interface="veth-s"):
    return {
        ("tc", "-j", "filter", "show", "dev", interface, "ingress"): [
            {"kind": "bpf", "options": {"prog": {"id": program_id}}},
        ],
        ("bpftool", "-j", "prog", "show", "id", str(program_id)): {
            "name": "xudao_classify",
            "map_ids": [state_id, stats_id],
        },
        ("bpftool", "-j", "map", "show", "id", str(state_id)):
            record(state_id, "XUDAO_STATE", ebpf_map.STATE_LAYOUT),
        ("bpftool", "-j", "map", "show", "id", str(stats_id)):
            record(stats_id, "XUDAO_STATS", ebpf_map.STATS_LAYOUT),
        ("bpftool", "-j", "map", "dump", "id", str(state_id)):
            [{"formatted": {"value": generation}}],
    }


class ScopedIdsTest(unittest.TestCase):
    def test_uses_only_the_attached_program_maps(self):
        # A second fixture owns maps 91/92 with identical names; because we
        # fetch IDs through the program, their records are never requested.
        fake = FakeCommands(responses_for(40, 41, 42, 1))
        self.assertEqual(ebpf_map.scoped_ids("veth-s", 1, fake), (40, 41, 42))
        self.assertFalse(any("name" in call for call in fake.calls))

    def test_rereads_ids_after_reload(self):
        first = FakeCommands(responses_for(40, 41, 42, 1))
        second = FakeCommands(responses_for(50, 51, 52, 2))
        self.assertEqual(ebpf_map.scoped_ids("veth-s", 1, first), (40, 41, 42))
        # A reload re-resolves instead of trusting the IDs captured earlier.
        self.assertEqual(ebpf_map.scoped_ids("veth-s", 2, second), (50, 51, 52))

    def test_rejects_generation_mismatch(self):
        fake = FakeCommands(responses_for(40, 41, 42, 1))
        with self.assertRaisesRegex(ebpf_map.ScopeError, "not the requested 2"):
            ebpf_map.scoped_ids("veth-s", 2, fake)

    def test_rejects_program_without_required_map(self):
        responses = responses_for(40, 41, 42, 1)
        responses[("bpftool", "-j", "prog", "show", "id", "40")] = {
            "name": "xudao_classify",
            "map_ids": [41],
        }
        with self.assertRaisesRegex(ebpf_map.ScopeError, "XUDAO_STATS"):
            ebpf_map.scoped_ids("veth-s", 1, FakeCommands(responses))

    def test_rejects_unexpected_layout(self):
        responses = responses_for(40, 41, 42, 1)
        responses[("bpftool", "-j", "map", "show", "id", "42")] = {
            **record(42, "XUDAO_STATS", ebpf_map.STATS_LAYOUT),
            "max_entries": 16,
        }
        with self.assertRaisesRegex(ebpf_map.ScopeError, "unexpected XUDAO_STATS"):
            ebpf_map.scoped_ids("veth-s", 1, FakeCommands(responses))


class IngressProgramTest(unittest.TestCase):
    def test_accepts_modern_program_id(self):
        filters = [{"kind": "bpf", "options": {"prog": {"id": 7}}}]
        self.assertEqual(ebpf_map.ingress_program_id(filters), 7)

    def test_accepts_legacy_program_id(self):
        filters = [{"kind": "bpf", "options": {"id": 7}}]
        self.assertEqual(ebpf_map.ingress_program_id(filters), 7)

    def test_accepts_matching_modern_and_legacy_ids(self):
        filters = [{"kind": "bpf", "options": {"id": 7, "prog": {"id": 7}}}]
        self.assertEqual(ebpf_map.ingress_program_id(filters), 7)

    def test_ignores_non_bpf_filters(self):
        filters = [
            {"kind": "matchall"},
            {"kind": "bpf", "options": {"prog": {"id": 7}}},
        ]
        self.assertEqual(ebpf_map.ingress_program_id(filters), 7)

    def test_rejects_mismatched_ids(self):
        filters = [{"kind": "bpf", "options": {"id": 7, "prog": {"id": 8}}}]
        with self.assertRaises(ebpf_map.ScopeError):
            ebpf_map.ingress_program_id(filters)

    def test_rejects_missing_or_multiple_programs(self):
        with self.assertRaisesRegex(ebpf_map.ScopeError, r"found \[\]"):
            ebpf_map.ingress_program_id([{"kind": "matchall"}])
        filters = [
            {"kind": "bpf", "options": {"prog": {"id": 7}}},
            {"kind": "bpf", "options": {"prog": {"id": 8}}},
        ]
        with self.assertRaisesRegex(ebpf_map.ScopeError, "found \\[7, 8\\]"):
            ebpf_map.ingress_program_id(filters)

    def test_rejects_invalid_program_id(self):
        for options in ({"prog": {"id": 0}}, {"prog": {"id": "7"}}, {}):
            with self.assertRaises(ebpf_map.ScopeError):
                ebpf_map.ingress_program_id([{"kind": "bpf", "options": options}])


class ProgramMapIdsTest(unittest.TestCase):
    def test_returns_owned_ids(self):
        program = {"name": "xudao_classify", "map_ids": [41, 42]}
        self.assertEqual(ebpf_map.program_map_ids(program), [41, 42])

    def test_rejects_foreign_program(self):
        with self.assertRaisesRegex(ebpf_map.ScopeError, "unexpected ingress program"):
            ebpf_map.program_map_ids({"name": "other", "map_ids": [1]})

    def test_rejects_missing_or_invalid_ids(self):
        for program in (
            {"name": "xudao_classify"},
            {"name": "xudao_classify", "map_ids": []},
            {"name": "xudao_classify", "map_ids": [1, "2"]},
            {"name": "xudao_classify", "map_ids": [0]},
        ):
            with self.assertRaises(ebpf_map.ScopeError):
                ebpf_map.program_map_ids(program)


class NamedMapTest(unittest.TestCase):
    def test_picks_unique_owned_map(self):
        records = [
            record(41, "XUDAO_STATE", ebpf_map.STATE_LAYOUT),
            record(42, "XUDAO_STATS", ebpf_map.STATS_LAYOUT),
        ]
        self.assertEqual(ebpf_map.named_map(records, "XUDAO_STATS")["id"], 42)

    def test_rejects_missing_map(self):
        records = [record(41, "XUDAO_STATE", ebpf_map.STATE_LAYOUT)]
        with self.assertRaisesRegex(ebpf_map.ScopeError, "found 0"):
            ebpf_map.named_map(records, "XUDAO_STATS")

    def test_rejects_duplicate_names(self):
        records = [
            record(41, "XUDAO_STATS", ebpf_map.STATS_LAYOUT),
            record(42, "XUDAO_STATS", ebpf_map.STATS_LAYOUT),
        ]
        with self.assertRaisesRegex(ebpf_map.ScopeError, "found 2"):
            ebpf_map.named_map(records, "XUDAO_STATS")


class MapDumpTest(unittest.TestCase):
    def test_stats_sum_formatted_percpu_values(self):
        entries = [
            {"formatted": {"key": index, "values": [{"value": 1}, {"value": 2}]}}
            for index in range(3)
        ]
        self.assertEqual(ebpf_map.stats_total(entries, 1), 3)

    def test_stats_sum_raw_little_endian_values(self):
        entries = [{
            "key": ["01", "00", "00", "00"],
            "values": [{"value": ["02", "00", "00", "00", "00", "00", "00", "00"]}],
        }]
        self.assertEqual(ebpf_map.stats_total(entries, 1), 2)

    def test_state_generation_formatted_and_raw(self):
        self.assertEqual(
            ebpf_map.state_generation([{"formatted": {"value": 3}}]), 3)
        self.assertEqual(
            ebpf_map.state_generation([{"value": ["03", "00", "00", "00"]}]), 3)


if __name__ == "__main__":
    unittest.main()
