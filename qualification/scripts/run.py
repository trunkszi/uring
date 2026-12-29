"""Runs one suite or all of them and reconciles the records with the case matrix."""

import importlib
import json
import sys

import prepare_host
from ledger import load_matrix, qualify, start_run, suite_arguments


def main(argv=None):
    suites = list(load_matrix())
    parser = suite_arguments("Runs qualification suites. Exits with 0 only if every declared case is accounted for.")
    parser.add_argument("--suite", choices=["all", *suites], required=True)
    parser.add_argument("--prepare", action="store_true", help="probe the host first and save host.json")
    args = parser.parse_args(argv)
    selected = suites if args.suite == "all" else [args.suite]
    with start_run(args.mode, args.out_dir, args.strict_tools) as ctx:
        if args.prepare:
            report = prepare_host.probe_host()
            (ctx.out_dir / "host.json").write_text(json.dumps(report, indent=2) + "\n")
            print(prepare_host.summary(report))
            if args.strict_tools and not report["ok"]:
                print("a required tool is missing", file=sys.stderr)
                return 2
        return qualify({name: importlib.import_module(f"run_{name}").run_suite for name in selected}, ctx)


if __name__ == "__main__":
    sys.exit(main())
