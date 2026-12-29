"""Parametric gem5 O3 models for uring_verify; the CPU names are inspirations, not vendor equivalents."""

import argparse
import sys

import m5
from m5 import objects as obj

# Width, ROB, IQ, LQ, SQ and L1D geometry follow public Zen 5 and Zen 4 figures.
PROFILES = {
    "o3-w8-rob448": {
        "width": 8,
        "rob": 448,
        "iq": 192,
        "lq": 96,
        "sq": 72,
        "l1d": ("48kB", 12),
    },
    "o3-w6-rob320": {
        "width": 6,
        "rob": 320,
        "iq": 160,
        "lq": 72,
        "sq": 64,
        "l1d": ("32kB", 8),
    },
}
STAGES = ("fetch", "decode", "rename", "dispatch", "issue", "wb", "commit", "squash")
PHYSICAL_REGISTERS = {
    "numPhysIntRegs": 768,
    "numPhysFloatRegs": 768,
    "numPhysVecRegs": 768,
    "numPhysCCRegs": 768,
}
FLOAT_ADD = ("FloatAdd", "FloatCmp", "FloatCvt")
FLOAT_OTHER = ("FloatMult", "FloatMultAcc", "FloatMisc", "FloatDiv", "FloatSqrt")
LOADS = ("MemRead", "FloatMemRead")
STORES = ("MemWrite", "FloatMemWrite")


def unit(count, operations, latency=1, pipelined=True):
    return obj.FUDesc(
        count=count,
        opList=[
            obj.OpDesc(opClass=name, opLat=latency, pipelined=pipelined)
            for name in operations
        ],
    )


def functional_units(width):
    # The build decides which vector classes exist, so take them from the simulator itself.
    simd = [name for name in obj.OpClass.vals if name.startswith("Simd")]
    return obj.FUPool(
        FUList=[
            unit(width, ("IntAlu",)),
            unit(2, ("IntMult",), latency=3),
            unit(1, ("IntDiv",), latency=12, pipelined=False),
            unit(4, FLOAT_ADD, latency=2),
            unit(2, FLOAT_OTHER, latency=4),
            unit(4, simd),
            unit(2, LOADS),
            unit(2, STORES),
            unit(4, LOADS + STORES),
            unit(1, ("System",), latency=3, pipelined=False),
        ]
    )


def cache(size, assoc, tag, data, response, mshrs):
    return obj.Cache(
        size=size,
        assoc=assoc,
        tag_latency=tag,
        data_latency=data,
        response_latency=response,
        mshrs=mshrs,
        tgts_per_mshr=16,
    )


def build_cpu(settings):
    cpu = obj.X86O3CPU()
    for stage in STAGES:
        setattr(cpu, f"{stage}Width", settings["width"])
    cpu.numROBEntries = settings["rob"]
    cpu.LQEntries = settings["lq"]
    cpu.SQEntries = settings["sq"]
    for name, count in PHYSICAL_REGISTERS.items():
        setattr(cpu, name, count)
    pool = functional_units(settings["width"])
    # Newer gem5 releases moved the issue queue and conditional predictor into their own objects.
    if hasattr(obj, "IQUnit"):
        cpu.instQueues = [obj.IQUnit(numEntries=settings["iq"], fuPool=pool)]
    else:
        cpu.numIQEntries = settings["iq"]
        cpu.fuPool = pool
    predictor = obj.TournamentBP()
    if "conditionalBranchPred" in obj.BranchPredictor._params:
        cpu.branchPred = obj.BranchPredictor(conditionalBranchPred=predictor)
    else:
        cpu.branchPred = predictor
    return cpu


def build_system(settings, command):
    system = obj.System(mem_mode="timing", cache_line_size=64)
    system.clk_domain = obj.SrcClockDomain(
        clock="2GHz", voltage_domain=obj.VoltageDomain()
    )
    system.mem_ranges = [obj.AddrRange("512MiB")]
    system.cpu = build_cpu(settings)
    system.membus = obj.SystemXBar()
    system.l2bus = obj.L2XBar()
    system.cpu.icache = cache("32kB", 8, 2, 2, 1, 16)
    system.cpu.dcache = cache(*settings["l1d"], 2, 2, 1, 16)
    system.cpu.icache_port = system.cpu.icache.cpu_side
    system.cpu.dcache_port = system.cpu.dcache.cpu_side
    system.cpu.icache.mem_side = system.l2bus.cpu_side_ports
    system.cpu.dcache.mem_side = system.l2bus.cpu_side_ports
    system.l2 = cache("1MB", 16, 2, 8, 2, 32)
    system.l2.cpu_side = system.l2bus.mem_side_ports
    system.l2.mem_side = system.membus.cpu_side_ports
    system.cpu.createInterruptController()
    system.cpu.interrupts[0].pio = system.membus.mem_side_ports
    system.cpu.interrupts[0].int_requestor = system.membus.cpu_side_ports
    system.cpu.interrupts[0].int_responder = system.membus.mem_side_ports
    system.memory = obj.SimpleMemory(
        range=system.mem_ranges[0], latency="50ns", bandwidth="64GB/s"
    )
    system.memory.port = system.membus.mem_side_ports
    system.system_port = system.membus.cpu_side_ports
    system.workload = obj.SEWorkload.init_compatible(command[0])
    process = obj.Process(cmd=command, release="6.8.0")
    # The simulated kernel does not implement restartable sequences.
    process.env = ["GLIBC_TUNABLES=glibc.pthread.rseq=0"]
    system.cpu.workload = process
    system.cpu.createThreads()
    return system


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpu", choices=PROFILES, required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--iterations", required=True)
    args = parser.parse_args()
    guest = [args.binary, "gem5-gate", "--guest-probe", args.probe, args.iterations]
    root = obj.Root(full_system=False, system=build_system(PROFILES[args.cpu], guest))
    m5.disableAllListeners()
    m5.instantiate()
    event = m5.simulate(20_000_000_000)
    finished = event.getCause() == "exiting with last active thread context"
    if not finished or event.getCode() != 0:
        print(
            f"guest failed: {event.getCause()} code={event.getCode()}", file=sys.stderr
        )
        sys.exit(2)
    return root


if __name__ == "__m5_main__":
    main()
