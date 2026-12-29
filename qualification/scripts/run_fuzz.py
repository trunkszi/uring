"""Entry point of the ABI oracle and fuzzing suite."""

import sys

from ledger import RunContext, suite_main

SUITE_NAME = "fuzz"


def run_suite(ctx: RunContext) -> list[dict]:
    return ctx.unavailable(SUITE_NAME, "this suite has no implementation yet")


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
