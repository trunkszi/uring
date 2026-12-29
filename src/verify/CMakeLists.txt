# Tier 2 runner: the audited probe objects are linked unchanged and driven by calibrated loops.
add_executable(uring_verify main.cc workloads.cc gem5_gate.cc pmu_gate.cc $<TARGET_OBJECTS:uring_probes>)
uring_configure_internal(uring_verify NO_SANITIZERS)
target_link_libraries(uring_verify PRIVATE uarch::uarch)
set_target_properties(uring_verify PROPERTIES INTERPROCEDURAL_OPTIMIZATION FALSE POSITION_INDEPENDENT_CODE OFF)
# Loop overhead must match across build types, and gem5 system-call emulation needs no loader or libc lookup.
target_compile_options(uring_verify PRIVATE -O3 -fno-lto)
# The shared runtime helper names a loader, which a static image must not carry as its interpreter.
target_link_options(uring_verify PRIVATE -static "LINKER:--no-dynamic-linker")
# The runner resolves the simulator script next to its own executable.
configure_file(o3_sim.py "${CMAKE_CURRENT_BINARY_DIR}/o3_sim.py" COPYONLY)
