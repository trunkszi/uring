#include <uring/ops/fs.hpp>
#include <uring/probes/probes.hpp>
namespace {
template <std::uint8_t Id>
struct ProbeSink {
  static constexpr std::uint8_t kSubsystemId = Id;
  std::uint64_t* sum;
  [[nodiscard]] static consteval uring::caps::RequiredCaps RequiredCaps() noexcept { return {}; }
  void OnCompletions(std::span<const uring::Delivery> deliveries) noexcept {
    for (const auto& delivery : deliveries) *sum += static_cast<std::uint32_t>(delivery.completion.result);
  }
};
}  // namespace
extern "C" std::uint64_t proactor_token_pack_probe(std::uint32_t slot, std::uint8_t subsystem,
                                                   std::uint32_t generation) noexcept {
  return uring::MakeToken(slot, 0, subsystem, generation).raw();
}
extern "C" std::uint64_t proactor_fsm_step_probe(std::uint64_t header, std::uint32_t flags) noexcept {
  return uring::Advance(uring::OpHeader::from_raw(header), uring::ClassifyCqe(flags)).raw();
}
extern "C" void proactor_sqe_encode_probe(uring::abi::FlatSqe* __restrict destination, std::int32_t fd, std::uint64_t address,
                                          std::uint32_t length) noexcept {
  uring::ops::PrepareRead(fd, address, length).Encode(*destination);
}
extern "C" std::size_t proactor_cq_reap_probe(uring::ring::CqCursor* __restrict cursor, uring::Completion* __restrict output,
                                              std::size_t size) noexcept {
  return cursor->ReapBatch(std::span<uring::Completion>{output, size});
}
extern "C" std::uint64_t proactor_static_dispatch_probe(const uring::Delivery* __restrict deliveries,
                                                        std::size_t size) noexcept {
  std::uint64_t sum = 0;
  ProbeSink<1> a{&sum};
  ProbeSink<2> b{&sum};
  uring::StaticDispatcher dispatcher{a, b};
  auto result = dispatcher.DispatchBatch(std::span<const uring::Delivery>{deliveries, size});
  return result ? sum : 0;
}

extern "C" bool proactor_dynamic_dispatch_probe(uring::DynamicDispatcher* __restrict dispatcher,
                                                const uring::Delivery* __restrict deliveries, std::size_t count) noexcept {
  return dispatcher->DispatchBatch({deliveries, count}).has_value();
}

extern "C" std::uint64_t operation_slab_allocate_probe(uring::probes::ProbeSlab* __restrict slab, std::uint8_t kind) noexcept {
  const auto token = slab->TryAllocate(static_cast<uring::OpKind>(kind));
  return token ? token->raw() : 0;
}
extern "C" bool operation_slab_complete_probe(uring::probes::ProbeSlab* __restrict slab, std::uint64_t token,
                                              std::uint32_t flags) noexcept {
  return slab->Complete(uring::UserDataToken::from_raw(token), uring::ClassifyCqe(flags));
}
extern "C" bool deferred_queue_enqueue_probe(uring::probes::ProbeQueue* __restrict queue, std::uint32_t slot) noexcept {
  return queue->TryEnqueue(slot);
}
extern "C" std::uint32_t deferred_queue_pop_probe(uring::probes::ProbeQueue* __restrict queue) noexcept {
  return queue->PopFront();
}
extern "C" uring::abi::FlatSqe* sq_cursor_reserve_probe(uring::ring::SqCursor* __restrict cursor) noexcept {
  const auto slot = cursor->TryReserve64();
  return slot ? *slot : nullptr;
}
extern "C" std::uint64_t buffer_ring_lease_probe(uring::resources::ProvidedBufferRing* __restrict ring, std::int32_t result,
                                                 std::uint32_t flags) noexcept {
  const auto lease = ring->AcquireLease(result, flags);
  return lease ? (static_cast<std::uint64_t>(lease->Bid()) << 32) | lease->TotalBytes() : 0;
}
extern "C" bool route_dispatch_probe(uring::probes::ProbeRouter* __restrict router,
                                     const uring::Delivery* __restrict delivery) noexcept {
  return router->DispatchBatch(std::span<const uring::Delivery>{delivery, 1}).has_value();
}
extern "C" bool fixed_buffer_acquire_probe(uring::resources::FixedBufferPool* __restrict pool,
                                           uring::resources::BufferHandle* __restrict output) noexcept {
  const auto buffer = pool->Checkout();
  if (!buffer) return false;
  *output = *buffer;
  return true;
}
extern "C" bool fixed_buffer_recycle_probe(uring::resources::FixedBufferPool* __restrict pool,
                                           const uring::resources::BufferHandle* __restrict buffer) noexcept {
  return pool->ReleaseCheckout(*buffer).has_value();
}
