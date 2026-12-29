#include <fcntl.h>

#include <array>
#include <cstring>
#include <uring/abi/proofs.hpp>
#include <uring/ops/fs.hpp>
#include <uring/resources/fixed_buffer_table.hpp>
#include <uring/resources/fixed_file_table.hpp>
#include <uring/resources/provided_buffer_ring.hpp>
#include <uring/resources/zcrx_ifq.hpp>
#include <uring/ring/ring.hpp>
using namespace uring;
#define REQUIRE(condition)             \
  do {                                 \
    if (!(condition)) return __LINE__; \
  } while (false)
int ZcrxStride() {
  struct KernelRqe {
    std::uint64_t off;
    std::uint32_t len;
    std::uint32_t pad;
  };
  std::array<abi::IoUringZcrxRqe, 4> storage{};
  std::uint32_t head = 0, tail = 0;
  ZcrxRefillQueue queue{&head, &tail, storage};
  ZcrxRefillQueue invalid{&head, &tail, std::span{storage}.first(3)};
  REQUIRE(invalid.FreeSlots() == 0 && !invalid.EnqueueAreaOffset(1, 0, 4));
  REQUIRE(!queue.EnqueueAreaOffset(1, 1ULL << 48, 1) && queue.FreeSlots() == 4);
  REQUIRE(!queue.MakeAreaToken(1, UINT64_MAX));
  REQUIRE(queue.EnqueueAreaOffset(3, 4096, 123));
  REQUIRE(queue.EnqueueAreaOffset(7, 8192, 456));
  REQUIRE(queue.FlushTail() == 2 && tail == 2);
  std::array<KernelRqe, 4> view{};
  std::memcpy(view.data(), storage.data(), sizeof(view));
  REQUIRE(view[0].off == ((3ULL << 48) | 4096) && view[0].len == 123 && view[0].pad == 0);
  REQUIRE(view[1].off == ((7ULL << 48) | 8192) && view[1].len == 456 && view[1].pad == 0);
  head = 2;
  for (unsigned i = 0; i < 4; ++i) REQUIRE(queue.EnqueueAreaOffset(9, 16384 + i, 100 + i));
  REQUIRE(!queue.EnqueueAreaOffset(9, 0, 1) && queue.FlushTail() == 4 && tail == 6);
  std::memcpy(view.data(), storage.data(), sizeof(view));
  REQUIRE(view[0].off == ((9ULL << 48) | 16386) && view[0].len == 102 && view[0].pad == 0);
  return 0;
}
int LeaseLifetime() {
  std::array<abi::IoUringBuf, 4> descriptors{};
  std::array<std::byte, 256> backing{};
  ScriptedRing scripted;
  auto mapped = ProvidedBufferRing::CreateKernelMapped(scripted, 4, 64, 1, backing);
  REQUIRE(!mapped && mapped.error() == UringErrorCode::kNotSupported && scripted.LastRegisterOpcode() == 0);
  auto ring = ProvidedBufferRing::CreateInMemory(descriptors, backing, 64, 1, true);
  REQUIRE(ring);
  REQUIRE(ring->BufferSpan(0, 2, 63).empty());
  REQUIRE(ring->BufferSpan(0, 1, UINT32_MAX).empty());
  auto first = ring->AcquireLease(24, abi::kCqeBuffer | abi::kCqeBufMore);
  auto final = ring->AcquireLease(40, abi::kCqeBuffer);
  REQUIRE(first && final && final->Bytes().data() == backing.data() + 24);
  auto duplicate = ring->AcquireLease(0, abi::kCqeBuffer);
  REQUIRE(!duplicate && duplicate.error() == UringErrorCode::kBusy);
  final->Release();
  REQUIRE(ring->SharedTail() == 4 && first->IsActive());
  auto busy = ring->Unregister();
  REQUIRE(!busy && busy.error() == UringErrorCode::kBusy);
  first->Release();
  REQUIRE(ring->SharedTail() == 5);
  auto full = ring->AcquireLease(64, abi::kCqeBuffer);
  REQUIRE(full && full->Bytes().data() == backing.data());
  REQUIRE(!ring->AcquireBundleLease(128, abi::kCqeBuffer));
  full->Release();
  REQUIRE(!ring->AcquireBundleLease(128, abi::kCqeBuffer | (1U << abi::kCqeBufferShift)));
  ring = ProvidedBufferRing::CreateInMemory(descriptors, backing, 64, 1);
  REQUIRE(ring);
  auto bundle = ring->AcquireBundleLease(128, abi::kCqeBuffer | (1U << abi::kCqeBufferShift));
  REQUIRE(bundle && bundle->BufferCount() == 2);
  REQUIRE(!ring->AcquireLease(1, abi::kCqeBuffer | (2U << abi::kCqeBufferShift)));
  REQUIRE(!ring->AcquireBundleLease(64, abi::kCqeBuffer | (1U << abi::kCqeBufferShift)));
  const auto before = ring->SharedTail();
  bundle->Release();
  REQUIRE(ring->SharedTail() == before + 2);
  for (unsigned i = 0; i < 2; ++i) {
    REQUIRE(ring->AcquireLease(1, abi::kCqeBuffer | (3U << abi::kCqeBufferShift)));
  }
  REQUIRE(!ring->AcquireBundleLease(64, abi::kCqeBuffer));
  REQUIRE(ring->AcquireLease(1, abi::kCqeBuffer | (3U << abi::kCqeBufferShift)));
  REQUIRE(!ring->AcquireBundleLease(64, abi::kCqeBuffer));
  REQUIRE(ring->ActiveSliceCount() == 0);
  REQUIRE(ring->Unregister() && ring->Unregister());
  REQUIRE(!ring->AcquireLease(1, abi::kCqeBuffer) && ring->BufferSpan(0, 1).empty());
  return 0;
}
int BundleHistoryWrap() {
  std::array<abi::IoUringBuf, 4> descriptors{};
  std::array<std::byte, 256> backing{};
  auto ring = ProvidedBufferRing::CreateInMemory(descriptors, backing, 64, 1);
  REQUIRE(ring);
  constexpr auto recycled = abi::kCqeBuffer | (3U << abi::kCqeBufferShift);
  auto reject = [&](std::int32_t bytes, std::uint32_t flags) {
    const auto tail = ring->SharedTail();
    auto result = ring->AcquireBundleLease(bytes, flags);
    return !result && result.error() == UringErrorCode::kInvalid && ring->SharedTail() == tail && ring->ActiveSliceCount() == 0;
  };
  REQUIRE(reject(128, recycled));
  for (unsigned i = 0; i < ring->RingEntries(); ++i) REQUIRE(ring->AcquireLease(1, recycled));
  REQUIRE(ring->SharedTail() == 2U * ring->RingEntries() && ring->SlotBidAt(0, 0) == 0);
  REQUIRE(reject(64, abi::kCqeBuffer));
  // After the 16-bit tail wraps, age alone makes the stale slot look recent.
  for (unsigned i = ring->SharedTail(); i < 65538U; ++i) REQUIRE(ring->AcquireLease(1, recycled));
  REQUIRE(ring->SharedTail() == 2 && ring->SlotBidAt(0, 0) == 3);
  REQUIRE(reject(64, abi::kCqeBuffer));
  REQUIRE(ring->AcquireBundleLease(64, recycled));
  REQUIRE(ring->SharedTail() == 3 && ring->ActiveSliceCount() == 0);
  return 0;
}
int RegistrationRollback() {
  struct RejectRange {
    std::array<std::uint32_t, 3> calls{};
    unsigned count{};
    Result<std::int64_t> Register(std::uint32_t opcode, const void* arg, std::uint32_t nr) noexcept {
      if (count >= calls.size()) return std::unexpected(UringErrorCode::kInvalid);
      calls[count++] = opcode;
      if (opcode == abi::kRegisterFileAllocRange) {
        const auto* range = static_cast<const abi::IoUringFileIndexRange*>(arg);
        if (range && !range->off && !range->len && !range->resv && !nr) return std::unexpected(UringErrorCode::kNotSupported);
      }
      return 0;
    }
  };
  const std::array<std::int32_t, 2> fds{7, -1};
  for (unsigned i = 0; i < 3; ++i) {
    RejectRange ring;
    FixedFileTable<> files{{0, 2}};
    auto result = i == 0   ? files.RegisterFiles(ring, fds)
                  : i == 1 ? files.RegisterFiles2(ring, fds)
                           : files.RegisterSparseFiles(ring, 2);
    REQUIRE(!result && result.error() == UringErrorCode::kNotSupported);
    REQUIRE(ring.count == 3 && ring.calls[0] == (i == 0 ? abi::kRegisterFiles : abi::kRegisterFiles2));
    REQUIRE(ring.calls[1] == abi::kRegisterFileAllocRange && ring.calls[2] == abi::kUnregisterFiles);
    REQUIRE(files.FreeCount() == 2 && !files.ConfigureKernelAllocRange(ring, {0, 1}));
  }
  return 0;
}
int FixedRanges() {
  REQUIRE(!FixedBufferTable<>::Create({65535, 2}));
  REQUIRE(!FixedFileTable<>::Create({0xffffffffU, 2}));
  REQUIRE(!FixedBufferTable<>::Create({0, 65}));
  FixedBufferTable<> invalid_buffer{{65535, 2}};
  FixedFileTable<> invalid_file{{0xffffffffU, 2}};
  REQUIRE(!invalid_buffer.AllocateSlot() && !invalid_file.AllocateSlot());
  auto buffer = FixedBufferTable<>::Create({65535, 1});
  REQUIRE(buffer && *buffer->AllocateSlot() == 65535 && !buffer->AllocateSlot());
  ScriptedRing ring{8, 16};
  FixedFileTable<> files{{0, 4}};
  auto occupied = files.AllocateSlot();
  REQUIRE(occupied && !files.ConfigureKernelAllocRange(ring, {0, 2}));
  REQUIRE(files.RegisterSparseFiles(ring, 4));
  REQUIRE(ring.LastRegisterOpcode() == abi::kRegisterFileAllocRange);
  REQUIRE(!files.ConfigureKernelAllocRange(ring, {0, 0}));
  const std::array<int, 2> update{1, 2};
  REQUIRE(!files.UpdateFiles(ring, 3, update));
  REQUIRE(!files.UpdateFiles2(ring, UINT32_MAX, update));
  REQUIRE(files.UpdateFiles(ring, 2, update));
  REQUIRE(files.ConfigureKernelAllocRange(ring, {2, 2}));
  REQUIRE(files.KernelAllocRange().offset == 2 && files.KernelAllocRange().count == 2);
  REQUIRE(!files.ConfigureKernelAllocRange(ring, {3, 2}));
  REQUIRE(!files.ReleaseSlot(2));
  auto local = files.AllocateSlot();
  REQUIRE(local && *local == 1 && !files.AllocateSlot());
  REQUIRE(files.ReleaseSlot(*occupied) && files.ReleaseSlot(*local));
  REQUIRE(files.ConfigureKernelAllocRange(ring, {0, 2}));
  REQUIRE(*files.AllocateSlot() == 2);
  FixedFileTable<> populated{{0, 4}};
  const std::array<std::int32_t, 4> preset{-1, 5, -1, -1};
  REQUIRE(populated.RegisterFiles(ring, preset));
  auto overlap = populated.ConfigureKernelAllocRange(ring, {0, 2});
  REQUIRE(!overlap && overlap.error() == UringErrorCode::kBusy);
  REQUIRE(populated.ConfigureKernelAllocRange(ring, {2, 2}));
  auto first = populated.AllocateSlot();
  REQUIRE(first && *first == 0 && !populated.AllocateSlot());
  FixedBufferTable<> buffers{{0, 4}};
  const std::array<IoVec, 2> short_iov{};
  REQUIRE(!buffers.RegisterBuffers(ring, short_iov));
  REQUIRE(!buffers.RegisterBuffers2(ring, short_iov));
  REQUIRE(!buffers.RegisterSparseBuffers(ring, 2));
  IoVec one{};
  const std::span<const IoVec> huge{&one, static_cast<std::size_t>(UINT32_MAX) + 1U};
  REQUIRE(!buffers.RegisterBuffers(ring, huge));
  const std::array<IoVec, 4> covered{};
  REQUIRE(buffers.RegisterBuffers(ring, covered));
  REQUIRE(!buffers.UpdateBuffers(ring, 3, short_iov));
  REQUIRE(!buffers.UpdateBuffers(ring, UINT32_MAX, short_iov));
  REQUIRE(buffers.UpdateBuffers(ring, 2, short_iov));
  struct CaptureRing {
    std::uint64_t flags{1};
    std::uint32_t nr_args{1};
    Result<std::int64_t> Register(std::uint32_t opcode, const void* arg, std::uint32_t count) noexcept {
      nr_args = count;
      if (opcode == abi::kRegisterMemRegion && arg != nullptr) {
        flags = static_cast<const abi::IoUringMemRegionReg*>(arg)->flags;
      }
      return 0;
    }
  } capture;
  abi::IoUringRegionDesc region{};
  int ctrl = 0;
  REQUIRE(RegisterMemRegion(capture, region) && capture.flags == 0U);
  REQUIRE(RegisterZcrxCtrl(capture, &ctrl) && capture.nr_args == 0U);
  ResourceRegistry registry{6, 0};
  auto a_range = registry.AllocateFileRange(2);
  auto b_range = registry.AllocateFileRange(2);
  REQUIRE(a_range && b_range && b_range->offset == 2);
  FixedFileTable<> a{*a_range};
  REQUIRE(a.RegisterSparseFiles(ring, 6));
  REQUIRE(!a.ConfigureKernelAllocRange(ring, *b_range));
  FixedFileTable<> b{*b_range};
  REQUIRE(!b.UpdateFiles(ring, 1, update) && b.UpdateFiles2(ring, 2, update));
  FixedBufferTable<> high{{2, 2}};
  REQUIRE(!high.UpdateBuffers(ring, 1, short_iov) && high.UpdateBuffers(ring, 2, short_iov));
  auto kernel_range = registry.ConfigureKernelFileAllocRange(ring, 2);
  REQUIRE(kernel_range && kernel_range->offset == 4 && kernel_range->count == 2 && registry.RemainingFiles() == 0);
  return 0;
}
int RegistryResize() {
  ResourceRegistry registry;
  ScriptedRing scripted{8, 16};
  abi::IoUringParams params{};
  params.sq_entries = 16;
  params.cq_entries = 32;
  REQUIRE(registry.ResizeRings(scripted, params));
  REQUIRE(scripted.Sq().RingEntries() == 16 && scripted.Cq().RingEntries() == 32);
  auto kernel = KernelRing::Create(8);
  REQUIRE(kernel);
  auto resized = registry.ResizeRings(*kernel, params);
  REQUIRE(!resized && resized.error() == UringErrorCode::kNotSupported && kernel->Sq().RingEntries() == 8);
  return 0;
}
int ErrorNames() {
  for (unsigned i = 1; i <= 133; ++i) {
    const auto name = ErrorName(static_cast<UringErrorCode>(i));
    REQUIRE(!name.empty() && name != "unknown uring error");
  }
  REQUIRE(ErrorName(static_cast<UringErrorCode>(98)) == "EADDRINUSE");
  return 0;
}
int KernelPartition() {
  auto ring = KernelRing::Create(8);
  REQUIRE(ring);
  FixedFileTable<> files{{0, 4}};
  REQUIRE(!files.RegisterSparseFiles(*ring, 3));
  REQUIRE(files.RegisterSparseFiles(*ring, 4));
  auto submit = [&](auto op) noexcept -> std::int32_t {
    auto sqe = ring->Sq().TryReserve64();
    if (!sqe) return -999;
    op.Encode(**sqe);
    if (!ring->SubmitAndWait(1)) return -998;
    std::array<Completion, 1> completion{};
    if (ring->Cq().ReapBatch(completion) != 1) return -997;
    return completion[0].result;
  };
  REQUIRE(submit(ops::PrepareOpenatDirect(AT_FDCWD, "/dev/null", O_RDONLY, 0, abi::kFileIndexAlloc)) < 0);
  REQUIRE(!files.ConfigureKernelAllocRange(*ring, {3, 2}));
  REQUIRE(files.ConfigureKernelAllocRange(*ring, {2, 2}));
  const auto automatic = submit(ops::PrepareOpenatDirect(AT_FDCWD, "/dev/null", O_RDONLY, 0, abi::kFileIndexAlloc));
  REQUIRE(automatic >= 2 && automatic < 4);
  auto local = files.AllocateSlot();
  REQUIRE(local && *local < 2);
  REQUIRE(submit(ops::PrepareOpenatDirect(AT_FDCWD, "/dev/zero", O_RDONLY, 0, *local)) == 0);
  REQUIRE(files.UnregisterFiles(*ring));
  return 0;
}
int main() {
  if (auto result = ZcrxStride()) return result;
  if (auto result = BundleHistoryWrap()) return result;
  if (auto result = LeaseLifetime()) return result;
  if (auto result = RegistrationRollback()) return result;
  if (auto result = FixedRanges()) return result;
  if (auto result = RegistryResize()) return result;
  if (auto result = ErrorNames()) return result;
  return KernelPartition();
}
