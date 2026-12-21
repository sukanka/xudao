#!/usr/bin/env python3
"""Validate the JSONL benchmark output before CI accepts a run.

The check recomputes the expected sample sequence from ``metadata.cases`` and
``metadata.trial_order`` so a truncated or padded file cannot pass on its first
and last records alone.
"""

import json
import sys


class ValidationError(Exception):
    """The JSONL does not describe a complete benchmark run."""


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def records_from(path):
    records = []
    with open(path, encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValidationError(f"line {number} is not JSON: {error}") from None
            require(isinstance(record, dict), f"line {number} is not a JSON object")
            records.append(record)
    return records


def expected_plan(metadata):
    cases = metadata.get("cases")
    require(
        isinstance(cases, list) and cases, "metadata.cases must be a non-empty list"
    )
    names = []
    for case in cases:
        require(isinstance(case, dict), "metadata.cases entries must be objects")
        name = case.get("name")
        require(isinstance(name, str) and name, "metadata.cases entries need a name")
        names.append(name)
    require(len(set(names)) == len(names), "metadata.cases names must be unique")

    orders = metadata.get("trial_order")
    require(
        isinstance(orders, list) and orders,
        "metadata.trial_order must be a non-empty list",
    )
    binaries = metadata.get("binaries")
    require(
        isinstance(binaries, dict) and binaries,
        "metadata.binaries must be a non-empty object",
    )
    trials = []
    for iteration, order in enumerate(orders, 1):
        require(
            isinstance(order, list) and order,
            f"metadata.trial_order[{iteration - 1}] must be a non-empty list",
        )
        require(
            len(set(order)) == len(order),
            f"metadata.trial_order[{iteration - 1}] repeats a mode",
        )
        for mode in order:
            require(
                isinstance(mode, str) and mode,
                "metadata.trial_order entries must be mode names",
            )
            require(
                mode in binaries, f"metadata.trial_order names unknown mode {mode!r}"
            )
            abi = binaries[mode].get("abi")
            require(
                isinstance(abi, int), f"metadata.binaries[{mode!r}] has no integer abi"
            )
            trials.append((iteration, mode, abi))
    return names, trials


def validate(records):
    require(records, "the JSONL is empty")
    require(
        records[0].get("record") == "metadata",
        "the JSONL must start with a metadata record",
    )
    require(
        records[-1].get("record") == "complete",
        "the JSONL must end with a complete record",
    )
    require(
        sum(record.get("record") == "metadata" for record in records) == 1,
        "the JSONL must contain exactly one metadata record",
    )
    require(
        sum(record.get("record") == "complete" for record in records) == 1,
        "the JSONL must contain exactly one complete record",
    )

    names, trials = expected_plan(records[0])
    expected = [
        (iteration, mode, abi, name)
        for iteration, mode, abi in trials
        for name in names
    ]
    samples = [
        (
            record.get("iteration"),
            record.get("mode"),
            record.get("abi"),
            record.get("case"),
        )
        for record in records
        if record.get("record") == "sample"
    ]
    for position, (actual, wanted) in enumerate(zip(samples, expected), 1):
        require(actual == wanted, f"sample {position} is {actual}, expected {wanted}")
    require(
        len(samples) == len(expected),
        f"found {len(samples)} samples but metadata implies {len(expected)}",
    )
    require(
        records[-1].get("samples") == len(samples),
        f"complete.samples is {records[-1].get('samples')!r}, "
        f"but the JSONL has {len(samples)} samples",
    )

    topology = [
        (record.get("iteration"), record.get("mode"), record.get("abi"))
        for record in records
        if record.get("record") == "topology"
    ]
    require(
        topology == trials,
        f"topology records do not match the {len(trials)} planned trials",
    )

    summaries = {
        (record.get("case"), record.get("mode"))
        for record in records
        if record.get("record") == "summary"
    }
    wanted_summaries = {(name, mode) for _, mode, _ in trials for name in names}
    require(
        summaries == wanted_summaries,
        "summary records do not cover every planned mode and case",
    )
    return {"samples": len(samples), "trials": len(trials), "cases": len(names)}


def main(argv):
    if len(argv) != 2:
        print("usage: ebpf_bench_ci.py EBPF-BENCHMARK.jsonl", file=sys.stderr)
        return 2
    try:
        result = validate(records_from(argv[1]))
    except (OSError, ValidationError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(
        f"validated {result['samples']} samples across {result['trials']} trials "
        f"and {result['cases']} cases"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
