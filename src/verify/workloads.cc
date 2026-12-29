#include <array>
#include <uring/probes/probes.hpp>

#include "verify.hpp"

namespace uring::verify {
namespace {
constexpr std::uint64_t kSlotUnit = 1;
constexpr std::uint64_t kSubsystemUnit = 16'777'216;
constexpr std::uint64_t kHighWordUnit = 4'294'967'296;
constexpr std::uint32_t kEntries = 64;
constexpr std::uint32_t kGenerationMix = 0x5A5A5A5AU;
constexpr std::uint8_t kSlabSubsystem = 7;

constexpr std::uint64_t Combine(std::uint64_t checksum, std::uint64_t index, std::uint64_t value) noexcept {
  return checksum * 0x9E3779B97F4A7C15ULL + (value ^ ((index + 1) * 0xBF58476D1CE4E5B9ULL));
}

template <class Step>
[[gnu::always_inline]] inline std::uint64_t Fold(std::uint64_t iterations, Step&& step) noexcept {
  std::uint64_t checksum = 0;
  for (std::uint64_t index = 0; index < iterations; ++index) checksum = Combine(checksum, index, step(index));
  return checksum;
}

constexpr std::int32_t Result(std::uint64_t index) noexcept { return static_cast<std::int32_t>(index & 1023U); }

constexpr Delivery MakeDelivery(std::uint8_t subsystem, std::int32_t result) noexcept {
  const auto token = MakeToken(1, 0, subsystem, 1);
  return {.key = {.token = token, .ring_instance = 1}, .completion = {.token = token, .result = result, .flags = 0}};
}

std::uint64_t RunTokenPack(std::uint64_t iterations) noexcept {
  return Fold(iterations, [](std::uint64_t index) noexcept {
    const auto value = static_cast<std::uint32_t>(index);
    return proactor_token_pack_probe(value & 1023U, static_cast<std::uint8_t>(value), value ^ kGenerationMix);
  });
}
std::uint64_t ExpectTokenPack(std::uint64_t index) noexcept {
  return index % 1024 * kSlotUnit + index % 256 * kSubsystemUnit +
         (static_cast<std::uint32_t>(index) ^ kGenerationMix) * kHighWordUnit;
}

std::uint64_t RunFsmStep(std::uint64_t iterations) noexcept {
  return Fold(iterations, [](std::uint64_t index) noexcept {
    const auto header = MakeHeader(OpKind::kMultishot, static_cast<std::uint32_t>(index));
    const std::uint32_t flags = (index & 1U) != 0 ? kCqeFlagMore : 0U;
    const auto next = OpHeader::from_raw(proactor_fsm_step_probe(header.raw(), flags));
    return std::uint64_t{Generation(next)} * 8 + static_cast<std::uint64_t>(State(next));
  });
}
std::uint64_t ExpectFsmStep(std::uint64_t index) noexcept {
  // A MORE completion keeps the operation armed (3); a terminal one releases the slot (0).
  return index * 8 + (index % 2 != 0 ? 3 : 0);
}

constexpr std::uint64_t kConsumerLag = kEntries / 2;
std::uint64_t RunSqeEncode(std::uint64_t iterations) noexcept {
  // The consumer trails the producer as on a live ring, so no load races the store that feeds it.
  std::array<abi::FlatSqe, kEntries> entries{};
  return Fold(iterations, [&entries](std::uint64_t index) noexcept {
    proactor_sqe_encode_probe(&entries[index & (kEntries - 1)], Result(index), 4096 + index * 64,
                              static_cast<std::uint32_t>(index & 4095U));
    const auto& sqe = entries[(index - kConsumerLag) & (kEntries - 1)];
    return sqe.opcode + static_cast<std::uint32_t>(sqe.fd) + sqe.address + sqe.len + sqe.offset;
  });
}
std::uint64_t ExpectSqeEncode(std::uint64_t index) noexcept {
  constexpr std::uint64_t kReadOpcode = 22;
  if (index < kConsumerLag) return 0;
  const auto encoded = index - kConsumerLag;
  return kReadOpcode + encoded % 1024 + 4096 + encoded * 64 + encoded % 4096;
}

std::uint64_t RunCqReap(std::uint64_t iterations) noexcept {
  std::array<abi::FlatCqe, kEntries> entries{};
  std::array<Completion, 8> output{};
  std::uint32_t head = 0;
  std::uint32_t tail = 0;
  ring::CqCursor cursor{&head, &tail, kEntries - 1, kEntries, nullptr, nullptr, entries.data()};
  return Fold(iterations, [&](std::uint64_t index) noexcept {
    for (std::uint32_t offset = 0; offset < 4; ++offset)
      entries[(tail + offset) & (kEntries - 1)] = {.user_data = 1, .res = Result(index) + static_cast<std::int32_t>(offset)};
    __atomic_store_n(&tail, tail + 4, __ATOMIC_RELEASE);
    const auto count = proactor_cq_reap_probe(&cursor, output.data(), output.size());
    std::uint64_t value = count;
    for (std::size_t slot = 0; slot < 4; ++slot) value += static_cast<std::uint32_t>(output[slot].result);
    return value;
  });
}
std::uint64_t ExpectCqReap(std::uint64_t index) noexcept { return 4 + 4 * (index % 1024) + 0 + 1 + 2 + 3; }

std::uint64_t RunStaticDispatch(std::uint64_t iterations) noexcept {
  std::array batch{MakeDelivery(1, 0), MakeDelivery(1, 2), MakeDelivery(2, 3), MakeDelivery(2, 4)};
  return Fold(iterations, [&batch](std::uint64_t index) noexcept {
    batch[0].completion.result = Result(index);
    return proactor_static_dispatch_probe(batch.data(), batch.size());
  });
}
std::uint64_t ExpectStaticDispatch(std::uint64_t index) noexcept { return index % 1024 + 2 + 3 + 4; }

std::uint64_t RunDynamicDispatch(std::uint64_t iterations) noexcept {
  std::uint64_t sum = 0;
  DynamicDispatcher dispatcher;
  const auto accumulate = CompletionDelegate::from_raw(
      [](void* context, std::span<const Delivery> deliveries) noexcept {
        for (const auto& delivery : deliveries)
          *static_cast<std::uint64_t*>(context) += static_cast<std::uint32_t>(delivery.completion.result);
      },
      &sum);
  for (std::uint8_t subsystem = 1; subsystem <= 2; ++subsystem)
    if (!dispatcher.Register({.subsystem_id = subsystem, .completion = accumulate})) return 0;
  std::array batch{MakeDelivery(1, 0), MakeDelivery(1, 2), MakeDelivery(2, 3), MakeDelivery(2, 4)};
  return Fold(iterations, [&](std::uint64_t index) noexcept {
    batch[0].completion.result = Result(index);
    sum = 0;
    const bool routed = proactor_dynamic_dispatch_probe(&dispatcher, batch.data(), batch.size());
    return sum + static_cast<std::uint64_t>(routed);
  });
}
std::uint64_t ExpectDynamicDispatch(std::uint64_t index) noexcept { return index % 1024 + 2 + 3 + 4 + 1; }

std::uint64_t RunSlabCycle(std::uint64_t iterations) noexcept {
  probes::ProbeSlab slab{kSlabSubsystem};
  return Fold(iterations, [&slab](std::uint64_t) noexcept -> std::uint64_t {
    const auto token = operation_slab_allocate_probe(&slab, static_cast<std::uint8_t>(OpKind::kOneShot));
    const auto handle = UserDataToken::from_raw(token);
    if (!slab.Arm(handle) || !operation_slab_complete_probe(&slab, token, 0) || !slab.FinishDispatch(handle)) return 0;
    return token;
  });
}
std::uint64_t ExpectSlabCycle(std::uint64_t index) noexcept {
  // The free list is LIFO, so one slot is reused and only its generation advances.
  return kSlotUnit + kSlabSubsystem * kSubsystemUnit + (index + 1) * kHighWordUnit;
}

constexpr std::uint32_t QueueSlot(std::uint64_t index) noexcept { return 1 + static_cast<std::uint32_t>(index & 31U); }
std::uint64_t RunQueueCycle(std::uint64_t iterations) noexcept {
  constexpr std::uint64_t kDepth = 4;
  probes::ProbeQueue queue;
  for (std::uint64_t index = 0; index < kDepth; ++index)
    if (!queue.TryEnqueue(QueueSlot(index))) return 0;
  return Fold(iterations, [&queue](std::uint64_t index) noexcept {
    const bool queued = deferred_queue_enqueue_probe(&queue, QueueSlot(index + kDepth));
    return std::uint64_t{deferred_queue_pop_probe(&queue)} * 2 + static_cast<std::uint64_t>(queued);
  });
}
std::uint64_t ExpectQueueCycle(std::uint64_t index) noexcept { return (1 + index % 32) * 2 + 1; }

std::uint64_t RunSqReserve(std::uint64_t iterations) noexcept {
  std::array<abi::FlatSqe, kEntries> entries{};
  std::uint32_t head = 0;
  std::uint32_t tail = 0;
  ring::SqCursor cursor{&head, &tail, kEntries - 1, kEntries, nullptr, nullptr, entries.data()};
  return Fold(iterations, [&](std::uint64_t index) noexcept -> std::uint64_t {
    const auto* slot = sq_cursor_reserve_probe(&cursor);
    if (slot == nullptr) return kEntries;
    __atomic_store_n(&head, static_cast<std::uint32_t>(index + 1), __ATOMIC_RELEASE);
    return static_cast<std::uint64_t>(slot - entries.data());
  });
}
std::uint64_t ExpectSqReserve(std::uint64_t index) noexcept { return index % kEntries; }

std::uint64_t RunBufferLease(std::uint64_t iterations) noexcept {
  constexpr std::uint32_t kStride = 64;
  std::array<abi::IoUringBuf, kEntries> descriptors{};
  std::array<std::byte, std::size_t{kEntries} * kStride> storage{};
  auto ring = resources::ProvidedBufferRing::CreateInMemory(descriptors, storage, kStride, 1);
  if (!ring) return 0;
  return Fold(iterations, [&ring](std::uint64_t index) noexcept {
    const auto buffer = static_cast<std::uint32_t>(index & (kEntries - 1));
    return buffer_ring_lease_probe(&*ring, 1 + static_cast<std::int32_t>(index & 31U),
                                   abi::kCqeBuffer | (buffer << abi::kCqeBufferShift));
  });
}
std::uint64_t ExpectBufferLease(std::uint64_t index) noexcept { return index % kEntries * kHighWordUnit + 1 + index % 32; }

std::uint64_t RunRouteDispatch(std::uint64_t iterations) noexcept {
  std::uint64_t sum = 0;
  probes::ProbeRouter router{sum, probes::ProbeRouteSink{}};
  std::array deliveries{MakeDelivery(1, 0), MakeDelivery(2, 0), MakeDelivery(3, 0), MakeDelivery(4, 0)};
  return Fold(iterations, [&](std::uint64_t index) noexcept {
    auto& delivery = deliveries[index & 3U];
    delivery.completion.result = Result(index);
    sum = 0;
    const bool routed = route_dispatch_probe(&router, &delivery);
    return sum + static_cast<std::uint64_t>(routed);
  });
}
std::uint64_t ExpectRouteDispatch(std::uint64_t index) noexcept { return (1 + index % 4) * (index % 1024) + 1; }

std::uint64_t RunFixedBufferCycle(std::uint64_t iterations) noexcept {
  auto pool = resources::FixedBufferPool::CreateOffline(4, 256, 64);
  if (!pool) return 0;
  resources::BufferHandle handle;
  return Fold(iterations, [&](std::uint64_t) noexcept -> std::uint64_t {
    if (!fixed_buffer_acquire_probe(&*pool, &handle)) return 0;
    const auto value = std::uint64_t{handle.Generation()} * kHighWordUnit + handle.Capacity();
    return fixed_buffer_recycle_probe(&*pool, &handle) ? value : 0;
  });
}
std::uint64_t ExpectFixedBufferCycle(std::uint64_t index) noexcept { return (index + 1) * kHighWordUnit + 256; }

constexpr std::array kWorkloads{
    Workload{"proactor_token_pack_probe", {}, RunTokenPack, ExpectTokenPack},
    Workload{"proactor_fsm_step_probe", {}, RunFsmStep, ExpectFsmStep},
    Workload{"proactor_sqe_encode_probe", {}, RunSqeEncode, ExpectSqeEncode},
    Workload{"proactor_cq_reap_probe", {}, RunCqReap, ExpectCqReap},
    Workload{"proactor_static_dispatch_probe", {}, RunStaticDispatch, ExpectStaticDispatch},
    Workload{"proactor_dynamic_dispatch_probe", {}, RunDynamicDispatch, ExpectDynamicDispatch},
    Workload{"operation_slab_allocate_probe", "operation_slab_complete_probe", RunSlabCycle, ExpectSlabCycle},
    Workload{"deferred_queue_enqueue_probe", "deferred_queue_pop_probe", RunQueueCycle, ExpectQueueCycle},
    Workload{"sq_cursor_reserve_probe", {}, RunSqReserve, ExpectSqReserve},
    Workload{"buffer_ring_lease_probe", {}, RunBufferLease, ExpectBufferLease},
    Workload{"route_dispatch_probe", {}, RunRouteDispatch, ExpectRouteDispatch},
    Workload{"fixed_buffer_acquire_probe", "fixed_buffer_recycle_probe", RunFixedBufferCycle, ExpectFixedBufferCycle},
};
}  // namespace

std::span<const Workload> Workloads() noexcept { return kWorkloads; }

const Workload* FindWorkload(std::string_view probe) noexcept {
  if (probe.empty()) return nullptr;
  for (const auto& workload : kWorkloads)
    if (workload.probe == probe || workload.companion == probe) return &workload;
  return nullptr;
}

std::uint64_t ExpectedChecksum(const Workload& workload, std::uint64_t iterations) noexcept {
  return Fold(iterations, workload.expected);
}
}  // namespace uring::verify
