#include <poll.h>
#include <sys/eventfd.h>

#include <uring/core/proactor.hpp>
#include <uring/ops/net.hpp>

#include "../../support/host_kernel.hpp"
using namespace uring;
struct Sink {
  static constexpr std::uint8_t kSubsystemId = 1;
  std::size_t count{};
  bool canceled{true};
  [[nodiscard]] static consteval caps::RequiredCaps RequiredCaps() noexcept {
    return caps::RequiredCaps::For<abi::kOpTimeout, abi::kOpAsyncCancel>();
  }
  void OnCompletions(std::span<const Delivery> deliveries) noexcept {
    for (const auto& delivery : deliveries) {
      ++count;
      canceled &= delivery.completion.result == -static_cast<int>(UringErrorCode::kCanceled);
    }
  }
};
bool SqPollSubmitCount() {
  auto engine = Proactor::Builder().Entries(4).Mode(ProactorMode::SqPoll()).Build();
  if (!engine || !engine->Arm(1, ops::PrepareNop())) return false;
  auto submitted = engine->Submit();
  auto again = engine->Submit();
  return engine->Shutdown() && submitted && *submitted == 1 && again && *again == 0;
}
bool FullSubmitCount() {
  auto file = sys::UniqueFd::Adopt(eventfd(0, EFD_CLOEXEC));
  auto engine = Proactor::Builder().Entries(4).Build();
  if (!engine || !file) return false;
  UserDataToken first{};
  for (unsigned i = 0; i < 4; ++i) {
    auto op = engine->Arm(1, ops::PreparePollAdd(file->get(), POLLIN));
    if (!op) return false;
    if (i == 0) first = *op;
  }
  if (!engine->Cancel(first)) return false;
  auto submitted = engine->Submit();
  return engine->Shutdown() && submitted && *submitted == 4;
}
bool SqPollShutdown(unsigned count) {
  auto file = sys::UniqueFd::Adopt(eventfd(0, EFD_CLOEXEC));
  auto engine = Proactor::Builder().Entries(4).Mode(ProactorMode::SqPoll()).Build();
  if (!engine || !file) return false;
  for (unsigned i = 0; i < count; ++i)
    if (!engine->Arm(1, ops::PreparePollAdd(file->get(), POLLIN))) return false;
  auto closed = engine->Shutdown();
  if (!closed) {
    std::fprintf(stderr, "shutdown with %u polls failed %u\n", count, static_cast<unsigned>(closed.error()));
    static_cast<void>(engine->Shutdown());
    return false;
  }
  return engine->Stage() == DrainStage::kClosed;
}
struct FirstCancelMiss {
  KernelRing& ring;
  bool missed{};
  auto& Sq() const noexcept { return ring.Sq(); }
  auto& Cq() const noexcept { return ring.Cq(); }
  auto Submit() noexcept { return ring.Submit(); }
  auto SubmitAndWait(std::uint32_t minimum) noexcept { return ring.SubmitAndWait(minimum); }
  auto EnterRegisteredOrRaw(std::uint32_t count, std::uint32_t minimum, std::uint32_t flags, const void* arg,
                            std::size_t size) noexcept {
    return ring.EnterRegisteredOrRaw(count, minimum, flags, arg, size);
  }
  Result<std::int64_t> Register(std::uint32_t op, const void* arg, std::uint32_t count) noexcept {
    // Model cancellation before SQPOLL consumes the published tail, independent of thread scheduling.
    if (op == abi::kRegisterSyncCancel && !missed) {
      missed = true;
      return std::unexpected(UringErrorCode::kNoEntry);
    }
    return ring.Register(op, arg, count);
  }
};
bool SqPollDrainBlocking() {
  using Engine = BasicProactor<FirstCancelMiss>;
  const ProactorConfig config{.entries = 4, .mode = ProactorMode::SqPoll()};
  auto file = sys::UniqueFd::Adopt(eventfd(0, EFD_CLOEXEC));
  auto ring = detail::OpenConfiguredRing(config);
  auto arena = Engine::ArenaStorage::Create();
  if (!file || !ring || !arena) return false;
  Engine engine{FirstCancelMiss{*ring}, std::move(*arena), config};
  for (unsigned i = 0; i < config.entries; ++i)
    if (!engine.Arm(1, ops::PreparePollAdd(file->get(), POLLIN))) return false;
  Sink sink;
  SingleDispatcher dispatcher{sink};
  auto drained = engine.DrainBlocking(dispatcher, 100000);
  if (!drained) {
    std::fprintf(stderr, "SQPOLL blocking drain failed %u\n", static_cast<unsigned>(drained.error()));
    static_cast<void>(engine.Shutdown());
    return false;
  }
  return engine.Backend().missed && engine.Stage() == DrainStage::kClosed && engine.InFlight() == 0 &&
         sink.count == config.entries && sink.canceled;
}
int main() {
  if (const int gate = test_support::SkipBelowKernel(6, 16); gate >= 0) return gate;
  if (!SqPollDrainBlocking()) return 12;
  const bool sq_count = SqPollSubmitCount();
  const bool full_count = FullSubmitCount();
  if (!sq_count || !full_count) {
    std::fprintf(stderr, "SQPOLL count ok=%d, full SQ count ok=%d\n", sq_count, full_count);
    return 10;
  }
  if (!SqPollShutdown(4) || !SqPollShutdown(3)) return 11;
  auto created = Proactor::Create(2, RingMode::kStandard64_16, Sink::RequiredCaps());
  if (!created) return 1;
  auto& engine = *created;
  abi::KernelTimespec timeout{60, 0};
  if (!engine.ArmOneShot(1, ops::PrepareTimeout(&timeout, 0)) || !engine.ArmOneShot(1, ops::PrepareTimeout(&timeout, 0)))
    return 2;
  if (!engine.BeginDrain()) return 3;
  if (engine.ArmOneShot(1, ops::PrepareNop()).error() != UringErrorCode::kShuttingDown) return 4;
  Sink sink;
  SingleDispatcher dispatcher{sink};
  for (std::size_t step = 0; engine.Stage() != DrainStage::kQuiescent && step < 100000; ++step)
    if (!engine.Drive(DriveMode::kPoll, dispatcher)) return 5;
  if (engine.InFlight() != 0 || sink.count != 2 || !sink.canceled || engine.Stage() != DrainStage::kQuiescent) return 6;
  const auto fd = engine.Backend().Fd();
  ControlCommand resize{{kNullToken, engine.Instance()}, 4, ControlKind::kResize, 0};
  if (!engine.EnqueueControl(31, resize)) return 8;
  auto resized = engine.Drive(DriveMode::kPoll, dispatcher);
  if (resized || resized.error() != UringErrorCode::kNotSupported || engine.Backend().Fd() != fd) return 9;
  return engine.Close() ? 0 : 7;
}
