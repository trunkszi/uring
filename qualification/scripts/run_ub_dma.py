"""Entry point of the undefined-behavior and DMA lifetime suite."""

import sys

from ledger import RunContext, suite_main

SUITE_NAME = "ub_dma"


def run_suite(ctx: RunContext) -> list[dict]:
    return ctx.unavailable(SUITE_NAME, "this suite has no implementation yet")


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
