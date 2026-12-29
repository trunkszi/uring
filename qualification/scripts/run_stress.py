"""Entry point of the stress and fault-injection suite."""

import sys

from ledger import RunContext, suite_main

SUITE_NAME = "stress"


def run_suite(ctx: RunContext) -> list[dict]:
    return ctx.unavailable(SUITE_NAME, "this suite has no implementation yet")


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
