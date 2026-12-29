/** @file @brief Native C-linkage leaves expose dispatch and encoding for binary audits. */
#pragma once
#include <uring/core/deferred_queue.hpp>
#include <uring/core/dispatcher.hpp>
#include <uring/core/op_header.hpp>
#include <uring/core/operation_slab.hpp>
#include <uring/core/route_dispatcher.hpp>
#include <uring/resources/fixed_buffer_pool.hpp>
#include <uring/resources/provided_buffer_ring.hpp>
#include <uring/ring/completion_queue.hpp>
#include <uring/ring/submission_queue.hpp>

namespace uring::probes {
// Concrete instantiations keep the audited symbols and the workloads that drive them on one layout.
using ProbeSlab = OperationSlab<std::uint64_t, 6>;
using ProbeQueue = DeferredQueue<64>;
enum class ProbeRoute : std::uint8_t { kAccept = 1, kReceive = 2, kSend = 3, kClose = 4 };
struct ProbeRouteSink {
  void operator()(ProbeRoute route, std::uint64_t& __restrict sum, const Delivery& __restrict delivery) const noexcept {
    sum += static_cast<std::uint64_t>(route) * static_cast<std::uint32_t>(delivery.completion.result);
  }
};
using ProbeRouter = RouteDispatcher<ProbeRoute, std::uint64_t, ProbeRouteSink>;
}  // namespace uring::probes

extern "C" {
std::uint64_t proactor_token_pack_probe(std::uint32_t slot, std::uint8_t subsystem, std::uint32_t generation) noexcept;
std::uint64_t proactor_fsm_step_probe(std::uint64_t header, std::uint32_t flags) noexcept;
void proactor_sqe_encode_probe(uring::abi::FlatSqe* __restrict destination, std::int32_t fd, std::uint64_t address,
                               std::uint32_t length) noexcept;
std::size_t proactor_cq_reap_probe(uring::ring::CqCursor* __restrict cursor, uring::Completion* __restrict output,
                                   std::size_t size) noexcept;
std::uint64_t proactor_static_dispatch_probe(const uring::Delivery* __restrict deliveries, std::size_t size) noexcept;
bool proactor_dynamic_dispatch_probe(uring::DynamicDispatcher* __restrict dispatcher,
                                     const uring::Delivery* __restrict deliveries, std::size_t count) noexcept;
// Returns the raw token, or zero when the slab is exhausted or the kind is out of range.
std::uint64_t operation_slab_allocate_probe(uring::probes::ProbeSlab* __restrict slab, std::uint8_t kind) noexcept;
bool operation_slab_complete_probe(uring::probes::ProbeSlab* __restrict slab, std::uint64_t token,
                                   std::uint32_t flags) noexcept;
bool deferred_queue_enqueue_probe(uring::probes::ProbeQueue* __restrict queue, std::uint32_t slot) noexcept;
std::uint32_t deferred_queue_pop_probe(uring::probes::ProbeQueue* __restrict queue) noexcept;
// Returns null when the submission ring is full.
uring::abi::FlatSqe* sq_cursor_reserve_probe(uring::ring::SqCursor* __restrict cursor) noexcept;
// Acquires and releases one lease; returns the buffer ID above bit 32 and the leased byte count below it.
std::uint64_t buffer_ring_lease_probe(uring::resources::ProvidedBufferRing* __restrict ring, std::int32_t result,
                                      std::uint32_t flags) noexcept;
bool route_dispatch_probe(uring::probes::ProbeRouter* __restrict router, const uring::Delivery* __restrict delivery) noexcept;
bool fixed_buffer_acquire_probe(uring::resources::FixedBufferPool* __restrict pool,
                                uring::resources::BufferHandle* __restrict output) noexcept;
bool fixed_buffer_recycle_probe(uring::resources::FixedBufferPool* __restrict pool,
                                const uring::resources::BufferHandle* __restrict buffer) noexcept;
}
