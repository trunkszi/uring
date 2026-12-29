#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <uring/io/direct_file.hpp>
#include <uring/ring/ring.hpp>

namespace {
using namespace uring;
constexpr unsigned kPage = 4096;
constexpr auto kRead = MakeToken(1, 0, 1, 1);
constexpr auto kCancel = MakeToken(2, 0, 1, 1);

template <class Op>
bool Queue(KernelRing& ring, const Op& op, UserDataToken token) {
  auto slot = ring.Sq().TryReserve64();
  if (!slot) return false;
  op.Encode(**slot);
  (*slot)->user_data = token.raw();
  return true;
}

template <std::size_t N>
bool Wait(KernelRing& ring, std::array<Completion, N>& events) {
  if (!ring.SubmitAndWait(N) || ring.Cq().ReapBatch(events) != N) return false;
  for (const auto& event : events) {
    if (event.flags & (kCqeFlagMore | kCqeFlagNotif)) return false;
  }
  return true;
}

struct ScopedUnregisterBuffers {
  KernelRing* ring{};
  bool Release() noexcept {
    if (!ring) return true;
    auto* target = ring;
    ring = nullptr;
    return static_cast<bool>(target->Register(abi::kUnregisterBuffers, nullptr, 0));
  }
  ~ScopedUnregisterBuffers() noexcept {
    if (ring) static_cast<void>(ring->Register(abi::kUnregisterBuffers, nullptr, 0));
  }
};

bool CancelWait(KernelRing& ring, int reader, int writer, std::uint8_t* page) {
  if (!Queue(ring, ops::PrepareRead(reader, page, 1), kRead) || !ring.Submit() ||
      !Queue(ring, ops::PrepareAsyncCancel(kRead), kCancel)) {
    return false;
  }
  std::array<Completion, 2> events{};
  if (!Wait(ring, events)) return false;
  if (events[0].token == kCancel) std::swap(events[0], events[1]);
  if (events[0].token != kRead || events[0].result != -ECANCELED || events[1].token != kCancel || events[1].result != 0) {
    return false;
  }
  // Only after the target operation's terminal CQE arrived is it safe to poison the page.
  if (mprotect(page, kPage, PROT_NONE) != 0) return false;
  constexpr std::uint8_t probe = 0x42;
  return write(writer, &probe, 1) == 1 && ring.Cq().Available() == 0;
}

bool EarlyRelease(KernelRing& ring, int reader, int writer, std::uint8_t* page, bool fixed) {
  constexpr std::uint8_t marker = 0x5a;
  std::memset(page, 0xa5, kPage);
  iovec vector{page, kPage};
  ScopedUnregisterBuffers guard{};
  if (fixed) {
    if (!ring.Register(abi::kRegisterBuffers, &vector, 1)) return false;
    guard.ring = &ring;
  }
  // Publish both SQEs together with cancellation first. Its ENOENT is deterministic:
  // the read is still outstanding when the caller mistakes this CQE for permission to reuse the page.
  if (!Queue(ring, ops::PrepareAsyncCancel(kRead), kCancel)) return false;
  if (fixed ? !Queue(ring, ops::PrepareReadFixed(reader, page, 1, 0, 0), kRead)
            : !Queue(ring, ops::PrepareRead(reader, page, 1), kRead)) {
    return false;
  }
  std::array<Completion, 1> event{};
  if (!Wait(ring, event) || event[0].token != kCancel || event[0].result != -ENOENT || ring.Cq().Available() != 0 ||
      mprotect(page, kPage, PROT_NONE) != 0 || write(writer, &marker, 1) != 1 || !Wait(ring, event) ||
      event[0].token != kRead) {
    return false;
  }
  if (!fixed) return event[0].result == -EFAULT;
  if (event[0].result != 1 || mprotect(page, kPage, PROT_READ) != 0) return false;
  const bool corrupted = page[0] == marker && page[1] == 0xa5;
  return guard.Release() && corrupted;
}

bool PipeRead(KernelRing& ring, bool negative, bool fixed) {
  int fds[2];
  if (pipe2(fds, O_CLOEXEC) != 0) return false;
  auto reader = sys::UniqueFd::Adopt(fds[0]);
  auto writer = sys::UniqueFd::Adopt(fds[1]);
  auto mapping = sys::MmapRegion::Map(nullptr, kPage, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (!reader || !writer || !mapping) return false;
  auto* page = reinterpret_cast<std::uint8_t*>(mapping->bytes().data());
  return negative ? EarlyRelease(ring, reader->get(), writer->get(), page, fixed)
                  : CancelWait(ring, reader->get(), writer->get(), page);
}

bool FixedReads(KernelRing& ring, unsigned iterations) {
  char path[] = "handoff-XXXXXX";
  auto seed = sys::UniqueFd::Adopt(mkstemp(path));
  if (!seed) return false;
  auto file = io::DirectFile::Open(path, io::DirectAccess::kReadOnly);
  if (unlink(path) != 0 || !file) return false;
  std::array<std::array<std::uint8_t, kPage>, 2> expected{};
  for (unsigned i = 0; i < expected.size(); ++i) {
    for (unsigned j = 0; j < kPage; ++j) expected[i][j] = static_cast<std::uint8_t>(j + 37 * i);
    if (write(seed->get(), expected[i].data(), kPage) != kPage) return false;
  }
  if (fsync(seed->get()) != 0) return false;
  auto pool = resources::FixedBufferPool::Create(ring, 2, kPage);
  if (!pool) return false;
  for (unsigned round = 0; round < iterations; ++round) {
    std::array<resources::BufferHandle, 2> buffers{};
    std::array<Completion, 2> events{};
    for (unsigned i = 0; i < buffers.size(); ++i) {
      auto handle = pool->Checkout();
      if (!handle) return false;
      buffers[i] = *handle;
      std::memset(handle->Data(), 0xcc, kPage);
      const auto offset = kPage * ((i + round) & 1U);
      // Discard a prepared request before publication, then reuse that checkout.
      if (!file->PrepareReadFixed(*pool, *handle, kPage, offset) || !pool->CancelInFlight(*handle)) return false;
      auto read = file->PrepareReadFixed(*pool, *handle, kPage, offset);
      if (!read || !Queue(ring, *read, MakeToken(i, 0, 1, round + 1))) return false;
    }
    if (!pool->HasPendingDma() || pool->Available() != 0 || !Wait(ring, events)) return false;
    for (const auto& event : events) {
      const auto i = Slot(event.token);
      if (i >= buffers.size() || event.token != MakeToken(i, 0, 1, round + 1) || event.result != static_cast<int>(kPage) ||
          std::memcmp(buffers[i].Data(), expected[(i + round) & 1U].data(), kPage) != 0 ||
          !pool->CompleteInFlight(buffers[i])) {
        return false;
      }
    }
    if (pool->HasPendingDma() || pool->Available() != 2) return false;
  }
  return true;
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 3) return 2;
  const std::string_view name = argv[1];
  const auto end = argv[2] + std::strlen(argv[2]);
  unsigned count{};
  auto parsed = std::from_chars(argv[2], end, count);
  if (parsed.ec != std::errc{} || parsed.ptr != end || !count) return 2;
  auto kernel = uring::KernelRing::Create(8);
  if (!kernel) return 1;
  unsigned efault = 0, canary = 0;
  if (name == "poisoned_dma_fixed_read_handoff") {
    if (!FixedReads(*kernel, count)) return 1;
  } else if (name == "poisoned_dma_cancel_wait") {
    for (unsigned i = 0; i < count; ++i) {
      if (!PipeRead(*kernel, false, false)) return 1;
    }
  } else if (name == "neg_early_release_on_cancel") {
    for (unsigned i = 0; i < count; ++i) {
      if (!PipeRead(*kernel, true, false)) return 1;
      ++efault;
      if (!PipeRead(*kernel, true, true)) return 1;
      ++canary;
    }
  } else {
    return 2;
  }
  std::printf("case=%s iterations=%u", argv[1], count);
  if (efault) std::printf(" efault=%u canary=%u", efault, canary);
  std::puts("");
}
