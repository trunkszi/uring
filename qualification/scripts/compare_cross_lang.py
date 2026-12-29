"""Compares the ledgers of the C++ and Rust runtimes measured on the same host."""

import argparse
import json
import sys
from pathlib import Path

from ledger import ContractError, load_matrix, reconcile, validate_record

SIDES = {"rust": "liburing-rs", "cpp": "uring"}
LATENCIES = ("p50_ns", "p99_ns", "p999_ns", "p9999_ns", "max_ns")


def read_ledger(path):
    records = [json.loads(line) for line in Path(path).read_text().splitlines() if line]
    if not records:
        raise ContractError(f"{path}: no records")
    for record in records:
        validate_record(record)
    return records


def _shared(ledgers, key):
    values = {json.dumps(record[key], sort_keys=True) for records in ledgers.values() for record in records}
    if len(values) != 1:
        raise ContractError(f"the ledgers disagree on {key}: {', '.join(sorted(values))}")
    return json.loads(values.pop())


def compare(ledgers):
    """Returns the report and the problems that keep either ledger from being complete."""
    mode, host = _shared(ledgers, "mode"), _shared(ledgers, "host")
    # The report exists for the latency suite, so its absence is a problem even if both ledgers lack it.
    suites = [suite for suite in load_matrix() if suite == "paced" or
              any(record["suite"] == suite for records in ledgers.values() for record in records)]
    problems = [f"{side}: {problem}" for side, own in SIDES.items()
                for problem in reconcile(ledgers[side], suites, mode, strict=True, own=own)]
    found = {(side, record["case_id"], record["engine"]): record
             for side, records in ledgers.items() for record in records}
    lines = ["# Cross-language qualification comparison", "",
             f"Mode `{mode}` on {host['cpu']}, kernel {host['kernel']}, {host['numa_nodes']} NUMA node(s).", ""]
    if problems:
        lines += ["## Incomplete", "", *(f"- {problem}" for problem in problems), ""]
    lines += ["## Cases", "", "| Case | liburing-rs | uring |", "| :--- | :--- | :--- |"]
    cases = [(suite, case["case_id"]) for suite in suites for case in load_matrix()[suite]]
    for _, case_id in cases:
        states = [found.get((side, case_id, own), {}).get("status", "no record") for side, own in SIDES.items()]
        lines.append(f"| `{case_id}` | {' | '.join(states)} |")
    for suite, case_id in cases:
        rows = [(side, engine, record) for (side, name, engine), record in found.items()
                if name == case_id and suite == "paced" and record["status"] == "PASS"]
        if rows:
            lines += ["", f"## `{case_id}`", "",
                      "| Engine (ledger) | P50 ns | P99 ns | P99.9 ns | P99.99 ns | Max ns | ops/s |",
                      "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |"]
        for side, engine, record in sorted(rows, key=lambda row: (row[1] not in SIDES.values(), row[1], row[0])):
            metrics = record["metrics"]
            lines.append(f"| {engine} ({side}) | " + " | ".join(f"{metrics[key]:,}" for key in LATENCIES)
                         + f" | {metrics['throughput_ops_s']:,.0f} |")
    return "\n".join(lines) + "\n", problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--rust", type=Path, required=True, help="results.jsonl of liburing-rs")
    parser.add_argument("--cpp", type=Path, required=True, help="results.jsonl of uring")
    parser.add_argument("--out", type=Path, required=True, help="Markdown report to write")
    args = parser.parse_args(argv)
    try:
        report, problems = compare({side: read_ledger(getattr(args, side)) for side in SIDES})
        args.out.write_text(report)
    except (OSError, ValueError) as error:
        print(f"comparison failed: {error}", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"INCOMPLETE {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
