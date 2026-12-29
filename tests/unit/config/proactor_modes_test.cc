#include <cstdio>
#include <thread>
#include <uring/caps/kernel_caps.hpp>
#include <uring/config/proactor_config.hpp>
#include <uring/core/proactor.hpp>
#include <uring/core/route_dispatcher.hpp>
#include <uring/ops/fs.hpp>
#include <uring/ops/futex.hpp>
#include <uring/ops/net.hpp>

#include "../../support/host_kernel.hpp"
using namespace uring;
int BasicModes() {
  auto defaults = Proactor::Builder().BuildScripted();
  if (!defaults || defaults->Config().entries > 64 || Proactor::Builder().Entries(0x80000000U).BuildScripted()) return 111;
  ProactorConfig config;
  config.setup_flags = abi::kSetupSqPoll;
  if (config.Validate()) return 1;
  config.setup_flags = 0;
  config.mode = ProactorMode::IoPoll();
  config.enable_optimizations = false;
  if (config.Validate()) return 2;
  config.enable_optimizations = true;
  config.cq_entries = 1;
  if (config.Validate()) return 3;
  for (auto mode :
       {ProactorMode::EventDriven(), ProactorMode::SqPoll(), ProactorMode::IoPoll(), ProactorMode::SqPollIoPoll()}) {
    auto engine = Proactor::Builder().Entries(8).Mode(mode).BuildScripted();
    if (!engine) return 4;
    auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
    if (!engine->Tick(sink) || engine->Backend().Sq().Tail() != 0) return 5;
    if (mode.IsBusyPoll()) {
      auto wait = engine->WaitCompletions(1, std::nullopt, sink);
      if (wait || wait.error() != UringErrorCode::kBusy) return 6;
    }
    if (!engine->WaitCompletions(0, std::nullopt, sink)) return 7;
    auto rejected = engine->Arm(1, ops::PrepareRecv(-1, nullptr, 0));
    if (mode.UsesIoPoll() ? rejected.has_value() : !rejected.has_value()) return 8;
    if (rejected) {
      engine->Backend().ScriptCqe(*rejected, 0);
      if (!engine->Tick(sink)) return 9;
    }
    if (mode.UsesIoPoll()) {
      abi::KernelTimespec time{};
      std::uint32_t word = 0;
      if (engine->Arm(1, ops::PrepareTimeout(&time, 0)) || engine->Arm(1, ops::PrepareFutexWait(&word, 0)) ||
          engine->Arm(1, ops::PrepareAsyncCancel(kNullToken)) ||
          engine->ArmChain(1, ops::PrepareNop(), ops::PrepareRecv(-1, nullptr, 0)) || engine->InFlight() != 0)
        return 12;
    }
    if (!engine->Arm(1, ops::PrepareNop()) || !engine->Tick(sink) || !engine->ShutdownWith(sink)) return 10;
  }
  if (const int skip = test_support::SkipBelowKernel(6, 16); skip >= 0) return skip;
  auto kernel = Proactor::Builder().Entries(8).Build();
  if (!kernel || !kernel->Shutdown()) return 11;
  return 0;
}

struct CountingRing {
  ScriptedRing ring{8, 16};
  unsigned enters{};
  UringErrorCode fail{UringErrorCode::kInvalid};
  bool reject{};
  std::uint32_t last_flags{};
  unsigned sync_cancels{};
  unsigned fail_at{};
  std::array<UserDataToken, 8> sync_targets{};
  std::uint32_t last_minimum{};
  bool bounded_cancel{true};
  unsigned private_waits{};
  bool valid_wait_slice{true};
  [[nodiscard]] Result<std::uint32_t> PollKernelCompletions(std::uint32_t minimum, std::uint32_t flags, const void* arg,
                                                            std::size_t size) noexcept {
    ++private_waits;
    if (minimum != 1 || flags != (abi::kEnterGetevents | abi::kEnterExtArg) || size != sizeof(abi::IoUringGeteventsArg) ||
        !arg) {
      valid_wait_slice = false;
      return 0U;
    }
    const auto* wait = static_cast<const abi::IoUringGeteventsArg*>(arg);
    const auto* time = reinterpret_cast<const abi::KernelTimespec*>(static_cast<std::uintptr_t>(wait->ts));
    valid_wait_slice &= time && time->tv_sec == 0 && time->tv_nsec > 0 && time->tv_nsec <= 10000000;
    if (time) std::this_thread::sleep_for(std::chrono::nanoseconds(time->tv_nsec));
    return std::unexpected(UringErrorCode::kTimerExpired);
  }
  [[nodiscard]] auto& Sq() noexcept { return ring.Sq(); }
  [[nodiscard]] const auto& Sq() const noexcept { return ring.Sq(); }
  [[nodiscard]] auto& Cq() noexcept { return ring.Cq(); }
  [[nodiscard]] auto CqMode() const noexcept { return ring.CqMode(); }
  [[nodiscard]] const auto& Params() const noexcept { return ring.Params(); }
  [[nodiscard]] Result<std::uint32_t> SubmitAndWait(std::uint32_t minimum, std::uint32_t flags = 0, const void* arg = nullptr,
                                                    std::size_t size = 0) noexcept {
    ++enters;
    last_minimum = minimum;
    last_flags = flags;
    if (reject) return std::unexpected(fail);
    return ring.SubmitAndWait(minimum, flags, arg, size);
  }
  [[nodiscard]] auto Submit() noexcept { return SubmitAndWait(0); }
  [[nodiscard]] auto Register(std::uint32_t opcode, const void* arg, std::uint32_t size) noexcept {
    if (opcode == abi::kRegisterSyncCancel) {
      const auto* cancel = static_cast<const abi::IoUringSyncCancelReg*>(arg);
      if (sync_cancels < sync_targets.size()) sync_targets[sync_cancels] = UserDataToken::from_raw(cancel->addr);
      ++sync_cancels;
      if (sync_cancels == fail_at) return Result<std::int64_t>{std::unexpected(UringErrorCode::kAgain)};
      bounded_cancel &= cancel->timeout.tv_sec == 0 && cancel->timeout.tv_nsec == 0;
    }
    return ring.Register(opcode, arg, size);
  }
};
int IdleAndPublication() {
  BasicProactor<CountingRing> engine{std::in_place};
  unsigned count = 0;
  auto sink = MakeFnDispatcher([&](const Delivery&) noexcept { ++count; });
  for (int i = 0; i < 32; ++i)
    if (!engine.Tick(sink)) return 20;
  if (engine.Backend().enters != 0 || engine.Backend().Sq().SharedTail() != 0) return 21;
  if (!engine.Arm(1, ops::PrepareNop())) return 22;
  auto submitted = engine.Submit();
  if (!submitted || *submitted != 1 || engine.Backend().enters != 1) return 23;
  if (!engine.PollCompletions(sink) || engine.Backend().enters != 1 || count != 1) return 24;
  auto token = engine.Arm(1, ops::PrepareNop());
  if (!token) return 25;
  engine.Backend().reject = true;
  engine.Backend().fail = UringErrorCode::kAgain;
  submitted = engine.Submit();
  if (!submitted || *submitted != 0 || engine.Backend().Sq().UnflushedCount() != 0) return 26;
  submitted = engine.Submit();
  if (!submitted || *submitted != 0) return 29;
  engine.Backend().reject = false;
  if (!engine.Tick(sink) || engine.InFlight() != 0 || count != 2) return 27;
  engine.Backend().ring.ScriptCqe(kNullToken, 0);
  auto ignored = engine.PollCompletions(sink);
  if (!ignored || *ignored != 1 || count != 2) return 73;
  return engine.Shutdown() ? 0 : 28;
}
int ShutdownAndWait() {
  auto engine = Proactor::Builder().Entries(8).Mode(ProactorMode::IoPoll()).BuildScripted();
  if (!engine) return 30;
  engine->Backend().SetAutoCompleteNops(false);
  auto token = engine->Arm(1, ops::PrepareRead(-1, 0, 0));
  if (!token) return 31;
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  const auto unpublished = engine->Backend().Sq().UnflushedCount();
  auto wait = engine->WaitCompletions(1, std::chrono::milliseconds(1), sink);
  if (wait || wait.error() != UringErrorCode::kBusy || engine->Backend().Sq().UnflushedCount() != unpublished) return 32;
  auto stalled = engine->ShutdownWith(sink, std::chrono::nanoseconds(0));
  if (stalled || stalled.error() != UringErrorCode::kTimedOut || !engine->Contains(*token)) return 33;
  engine->Backend().ScriptCqe(*token, 0);
  if (!engine->ShutdownWith(sink)) return 34;
  if (const int skip = test_support::SkipBelowKernel(6, 16); skip >= 0) return skip;
  auto kernel = Proactor::Builder().Entries(8).EnableOptimizations(false).Build();
  if (!kernel) return 35;
  auto timed = kernel->WaitCompletions(1, std::chrono::milliseconds(1), sink);
  if (timed || timed.error() != UringErrorCode::kTimedOut) return 36;
  return kernel->Shutdown() ? 0 : 37;
}
int BoundedFallback() {
  BasicProactor<CountingRing> engine{std::in_place};
  engine.Backend().ring.SetAutoCompleteNops(false);
  engine.Backend().ring.SetConsumeSqOnSubmit(false);
  std::array<UserDataToken, 8> tokens{};
  for (auto& token : tokens) {
    auto armed = engine.Arm(1, ops::PrepareNop());
    if (!armed) return 70;
    token = *armed;
  }
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  auto result = engine.ShutdownWith(sink, std::chrono::nanoseconds(0));
  if (result || result.error() != UringErrorCode::kTimedOut || !engine.Backend().bounded_cancel ||
      engine.Backend().sync_cancels != 8)
    return 71;
  engine.Backend().ring.AdvanceSqHead(8);
  for (auto token : tokens) engine.Backend().ring.ScriptCqe(token, -125);
  return engine.ShutdownWith(sink) ? 0 : 72;
}
int AffinityAndKernelModes() {
  if (const int skip = test_support::SkipBelowKernel(6, 16); skip >= 0) return skip;
  cpu_set_t original;
  if (sched_getaffinity(0, sizeof(original), &original) != 0) return 40;
  struct Restore {
    cpu_set_t mask;
    ~Restore() { static_cast<void>(sched_setaffinity(0, sizeof(mask), &mask)); }
  } restore{original};
  unsigned first = 0;
  while (first < CPU_SETSIZE && !CPU_ISSET(first, &original)) ++first;
  if (first == CPU_SETSIZE) return 41;
  cpu_set_t sole;
  CPU_ZERO(&sole);
  CPU_SET(first, &sole);
  if (sched_setaffinity(0, sizeof(sole), &sole) != 0) return 42;
  auto rejected = Proactor::Builder().Entries(8).Mode(ProactorMode::SqPoll({1000, first})).Build();
  if (rejected || rejected.error() != UringErrorCode::kInvalid) return 43;
  if (sched_setaffinity(0, sizeof(original), &original) != 0) return 44;
  ProactorConfig config;
  config.mode = ProactorMode::SqPoll({1000, first});
  if (CPU_COUNT(&original) > 1 && !config.ValidateAffinity()) return 45;
  const auto sq_mode = CPU_COUNT(&original) > 1 ? ProactorMode::SqPoll(SqPollConfig{1000, first}) : ProactorMode::SqPoll();
  for (auto mode : {sq_mode, ProactorMode::IoPoll(), ProactorMode::SqPollIoPoll()}) {
    auto engine = Proactor::Builder().Entries(8).Mode(mode).Build();
    if (!engine) return 46;
    const auto flags = engine->Backend().Params().flags;
    if (mode.UsesSqPoll() != ((flags & abi::kSetupSqPoll) != 0) || mode.UsesIoPoll() != ((flags & abi::kSetupIoPoll) != 0))
      return 47;
    auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
    if (!engine->Arm(1, ops::PrepareNop())) return 48;
    for (unsigned spin = 0; engine->InFlight() != 0 && spin < 100000; ++spin)
      if (!engine->Tick(sink)) return 49;
    if (!engine->Shutdown()) return 50;
  }
  return 0;
}
int Negotiation() {
  ProactorConfig config;
  std::array<std::uint32_t, 8> seen{};
  unsigned count = 0;
  auto result = detail::NegotiateSetup(config, [&](abi::IoUringParams params) noexcept -> Result<std::uint32_t> {
    seen[count++] = params.flags;
    if (count == 8) return params.flags;
    return std::unexpected(UringErrorCode::kInvalid);
  });
  if (!result || *result != 0 || count != 8) return 60;
  const auto optimal = abi::kSetupSingleIssuer | abi::kSetupCoopTaskrun | abi::kSetupDeferTaskrun | abi::kSetupTaskrunFlag;
  if (seen[0] != (optimal | abi::kSetupSubmitAll | abi::kSetupNoSqArray) || seen[1] != optimal ||
      seen[3] != (abi::kSetupSingleIssuer | abi::kSetupCoopTaskrun | abi::kSetupTaskrunFlag) ||
      seen[5] != (abi::kSetupCoopTaskrun | abi::kSetupTaskrunFlag) || seen[7] != 0)
    return 61;
  count = 0;
  result = detail::NegotiateSetup(config, [&](abi::IoUringParams) noexcept -> Result<std::uint32_t> {
    ++count;
    return std::unexpected(UringErrorCode::kPermissionDenied);
  });
  if (result || count != 1) return 62;
  config.mode = ProactorMode::IoPoll();
  count = 0;
  result = detail::NegotiateSetup(config, [&](abi::IoUringParams params) noexcept -> Result<std::uint32_t> {
    ++count;
    if ((params.flags & abi::kSetupIoPoll) == 0) return std::unexpected(UringErrorCode::kIo);
    if (count == 6) return params.flags;
    return std::unexpected(UringErrorCode::kInvalid);
  });
  return result && *result == abi::kSetupIoPoll && count == 6 ? 0 : 63;
}
int CheckFlaggedPoll(Proactor& engine) {
  unsigned seen = 0;
  auto sink = MakeFnDispatcher([&](const Delivery&) noexcept { ++seen; });
  abi::KernelTimespec time{0, 1000000};
  if (!engine.Arm(1, ops::PrepareTimeout(&time, 0)) || !engine.Submit()) return 81;
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  if (!engine.Arm(1, ops::PrepareNop())) return 82;
  const auto tail = engine.Backend().Sq().SharedTail();
  for (int i = 0; i < 20 && seen == 0; ++i) {
    if (!engine.PollCompletions(sink)) return 83;
    if (seen == 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const bool poll_ok = seen == 1 && engine.Backend().Sq().UnflushedCount() == 1 && engine.Backend().Sq().SharedTail() == tail;
  if (!engine.Tick(sink) || !engine.ShutdownWith(sink)) return 84;
  return poll_ok && seen == 2 ? 0 : 85;
}
int FlaggedPoll() {
  if (const int skip = test_support::SkipBelowKernel(6, 16); skip >= 0) return skip;
  auto engine = Proactor::Builder().Entries(8).Build();
  if (!engine) return 80;
  return CheckFlaggedPoll(*engine);
}
int RegisteredFlaggedPoll() {
  auto backend = KernelRing::CreateNoMmap(8, RingMode::kStandard64_16, abi::kSetupRegisteredFdOnly | abi::kSetupTaskrunFlag);
  if (!backend) return 86;
  auto created = Proactor::CreateFromBackend(std::move(*backend));
  if (!created) return 86;
  auto& engine = *created;
  if (engine.Backend().Fd() != -1 || !engine.Backend().HasRegisteredFd()) return 87;
  return CheckFlaggedPoll(engine);
}
struct FlagRing {
  std::uint32_t head{}, tail{}, flags{}, dropped{};
  std::array<abi::FlatSqe, 8> sqes{};
  ring::SqCursor sq{&head, &tail, 7, 8, &flags, &dropped, sqes.data(), RingMode::kStandard64_16};
  ScriptedRing completions{8, 16};
  UserDataToken pending{};
  unsigned submits{}, polls{};
  bool interrupt{};
  [[nodiscard]] auto& Sq() noexcept { return sq; }
  [[nodiscard]] const auto& Sq() const noexcept { return sq; }
  [[nodiscard]] auto& Cq() noexcept { return completions.Cq(); }
  [[nodiscard]] auto CqMode() const noexcept { return completions.CqMode(); }
  [[nodiscard]] const auto& Params() const noexcept { return completions.Params(); }
  [[nodiscard]] Result<std::uint32_t> SubmitAndWait(std::uint32_t, std::uint32_t = 0, const void* = nullptr,
                                                    std::size_t = 0) noexcept {
    ++submits;
    const auto count = sq.ConsumePendingSubmitCount();
    head = tail;
    return count;
  }
  [[nodiscard]] auto Submit() noexcept { return SubmitAndWait(0); }
  [[nodiscard]] auto Register(std::uint32_t op, const void* arg, std::uint32_t count) noexcept {
    return completions.Register(op, arg, count);
  }
  [[nodiscard]] Result<std::uint32_t> PollKernelCompletions(std::uint32_t minimum, std::uint32_t enter_flags, const void*,
                                                            std::size_t) noexcept {
    ++polls;
    if (minimum != 0 || enter_flags != abi::kEnterGetevents) return std::unexpected(UringErrorCode::kInvalid);
    if (interrupt) return std::unexpected(UringErrorCode::kInterrupted);
    flags = 0;
    completions.ScriptCqe(pending, 0);
    return 0U;
  }
};
int PollFlagsAndBounds() {
  for (auto flag : {abi::kSqTaskrun, abi::kSqCqOverflow}) {
    BasicProactor<FlagRing> engine{std::in_place};
    auto first = engine.Arm(1, ops::PrepareNop());
    if (!first || !engine.Submit()) return 90;
    auto second = engine.Arm(1, ops::PrepareNop());
    if (!second) return 91;
    engine.Backend().flags = flag;
    engine.Backend().pending = *first;
    engine.Backend().interrupt = true;
    unsigned seen = 0;
    auto sink = MakeFnDispatcher([&](const Delivery&) noexcept { ++seen; });
    auto interrupted = engine.PollCompletions(sink);
    if (!interrupted || *interrupted != 0 || engine.Backend().submits != 1 || engine.Backend().Sq().SharedTail() != 1)
      return 92;
    engine.Backend().interrupt = false;
    auto delivered = engine.PollCompletions(sink);
    if (!delivered || *delivered != 1 || seen != 1 || engine.Backend().submits != 1 ||
        engine.Backend().Sq().UnflushedCount() != 1)
      return 93;
    auto oversized = engine.WaitCompletions(17, std::chrono::nanoseconds(0), sink);
    if (oversized || oversized.error() != UringErrorCode::kInvalid || engine.Backend().submits != 1) return 94;
    if (!engine.Submit()) return 95;
    engine.Backend().completions.ScriptCqe(*second, 0);
    if (!engine.PollCompletions(sink) || !engine.Shutdown()) return 96;
  }
  auto small = Proactor::Builder().Entries(2).CqEntries(4).BuildScripted();
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  if (!small) return 97;
  auto oversized = small->WaitCompletions(5, std::chrono::nanoseconds(0), sink);
  if (oversized || oversized.error() != UringErrorCode::kInvalid || !small->Shutdown()) return 97;
  BasicProactor<CountingRing> stalled{std::in_place};
  auto token = stalled.Arm(1, ops::PrepareRead(-1, 0, 0));
  if (!token) return 98;
  auto shutdown = stalled.ShutdownWith(sink, std::chrono::milliseconds(35));
  if (shutdown || shutdown.error() != UringErrorCode::kTimedOut || stalled.Backend().private_waits == 0 ||
      !stalled.Backend().valid_wait_slice)
    return 99;
  stalled.Backend().ring.ScriptCqe(*token, -125);
  stalled.Backend().ring.ScriptCqe(stalled.InternalCancelToken(), 0);
  return stalled.ShutdownWith(sink) ? 0 : 100;
}
int IdleWaitAndSyncChain() {
  BasicProactor<CountingRing> engine{std::in_place};
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  auto idle = engine.WaitCompletions(1, std::nullopt, sink);
  if (!idle || *idle != 0 || engine.Backend().last_minimum != 0) return 101;
  ControlCommand detach{{kNullToken, engine.Instance()}, 7, ControlKind::kDetach, 0};
  if (!engine.EnqueueControl(1, detach) || !engine.WaitCompletions(1, std::nullopt, sink) || engine.Backend().last_minimum != 0)
    return 102;
  engine.Backend().ring.SetAutoCompleteNops(false);
  auto chain = engine.ArmChain(1, ops::PrepareNop(), ops::PrepareNop(), ops::PrepareNop());
  if (!chain) return 103;
  ControlCommand cancel{{*chain, engine.Instance()}, 0, ControlKind::kSyncCancel, 0};
  if (!engine.EnqueueControl(2, cancel) || !engine.Tick(sink)) return 104;
  const bool all_cancelled = engine.Backend().sync_cancels == 3 &&
                             engine.Backend().sync_targets[0] == ring::WithChainMember(*chain, 0) &&
                             engine.Backend().sync_targets[1] == ring::WithChainMember(*chain, 1) &&
                             engine.Backend().sync_targets[2] == ring::WithChainMember(*chain, 2);
  for (std::uint8_t member = 0; member < 3; ++member)
    engine.Backend().ring.ScriptCqe(ring::WithChainMember(*chain, member), -125);
  if (!engine.Tick(sink) || !engine.Shutdown()) return 105;
  if (!all_cancelled) return 106;
  if (const int skip = test_support::SkipBelowKernel(6, 16); skip >= 0) return skip;
  auto kernel = Proactor::Create(8);
  if (!kernel || kernel->Config().entries != 8 || kernel->Config().geometry != RingMode::kStandard64_16) return 107;
  return kernel->Shutdown() ? 0 : 108;
}

struct DelayedCancel {
  ScriptedRing& ring;
  unsigned attempts{};
  auto& Sq() const noexcept { return ring.Sq(); }
  auto& Cq() const noexcept { return ring.Cq(); }
  auto Submit() noexcept { return ring.Submit(); }
  auto SubmitAndWait(std::uint32_t minimum) noexcept { return ring.SubmitAndWait(minimum); }
  Result<std::int64_t> Register(std::uint32_t op, const void*, std::uint32_t) noexcept {
    if (op != abi::kRegisterSyncCancel) return std::unexpected(UringErrorCode::kInvalid);
    ++attempts;
    return std::unexpected(UringErrorCode::kNoEntry);
  }
};
int SqPollCancelRace() {
  using Engine = BasicProactor<DelayedCancel>;
  auto arena = Engine::ArenaStorage::Create();
  if (!arena) return 128;
  ScriptedRing ring;
  ring.SetAutoCompleteNops(false);
  Engine engine{DelayedCancel{ring}, std::move(*arena), ProactorConfig{.mode = ProactorMode::SqPoll()}};
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  auto token = engine.Arm(1, ops::PrepareNop());
  if (!token || !engine.EnqueueControl(1, {{*token, engine.Instance()}, 0, ControlKind::kSyncCancel, 0})) return 129;
  auto first = engine.Tick(sink);
  auto retry = engine.Tick(sink);
  ring.ScriptCqe(*token, 0);
  auto finished = engine.Tick(sink);
  if (first || first.error() != UringErrorCode::kAgain || retry || retry.error() != UringErrorCode::kAgain) return 130;
  if (!finished || engine.Backend().attempts != 2 || engine.InFlight() != 0 || !engine.Shutdown()) return 131;
  return 0;
}
int RetryStillPublishes() {
  using Engine = BasicProactor<DelayedCancel>;
  auto arena = Engine::ArenaStorage::Create();
  if (!arena) return 136;
  ScriptedRing ring{1, 8};
  ring.SetAutoCompleteNops(false);
  Engine engine{DelayedCancel{ring}, std::move(*arena), ProactorConfig{.mode = ProactorMode::SqPoll()}};
  auto target = engine.Arm(1, ops::PrepareNop());
  auto queued = engine.Arm(1, ops::PrepareNop());
  if (!target || !queued || !engine.Cancel(*target)) return 137;
  auto result = engine.Submit();
  const bool published = engine.DeferredCount() == 0 && ring.Sq().SharedTail() == 2;
  ring.ScriptCqe(*target, 0);
  ring.ScriptCqe(*queued, 0);
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  if (!engine.DrainBlocking(sink, 2) || result || result.error() != UringErrorCode::kAgain || !published) return 138;
  return 0;
}
int AwaitNotification() {
  using Engine = BasicProactor<DelayedCancel>;
  auto arena = Engine::ArenaStorage::Create();
  if (!arena) return 132;
  ScriptedRing ring;
  Engine engine{DelayedCancel{ring}, std::move(*arena), ProactorConfig{.mode = ProactorMode::SqPoll()}};
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  auto token = engine.Arm(1, ops::PrepareSendZc(-1, nullptr, 0));
  if (!token) return 133;
  ring.ScriptCqe(*token, 0, abi::kCqeMore);
  if (!engine.Tick(sink) || !engine.EnqueueControl(1, {{*token, engine.Instance()}, 0, ControlKind::kSyncCancel, 0}))
    return 134;
  auto wait = engine.Tick(sink);
  bool retained = engine.Contains(*token);
  ring.ScriptCqe(*token, 0, abi::kCqeNotif);
  auto finished = engine.Tick(sink);
  if (!wait || !retained || !finished || engine.InFlight() != 0 || engine.Backend().attempts != 0) return 135;
  return 0;
}
int RetryChain() {
  BasicProactor<CountingRing> engine{std::in_place};
  auto& backend = engine.Backend();
  backend.ring.SetAutoCompleteNops(false);
  backend.fail_at = 2;
  auto chain = engine.ArmChain(1, ops::PrepareNop(), ops::PrepareNop(), ops::PrepareNop());
  if (!chain || !engine.EnqueueControl(1, {{*chain, engine.Instance()}, 0, ControlKind::kSyncCancel, 0})) return 120;
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  auto failed = engine.Tick(sink);
  if (failed || failed.error() != UringErrorCode::kAgain || !engine.Tick(sink)) return 121;
  for (std::uint8_t member = 0; member < 3; ++member) backend.ring.ScriptCqe(ring::WithChainMember(*chain, member), -125);
  if (!engine.Tick(sink) || backend.sync_cancels != 4 || Member(backend.sync_targets[2]) != 1 ||
      Member(backend.sync_targets[3]) != 2)
    return 122;
  return 0;
}
struct WakeRing : FlagRing {
  std::uint32_t observed{};
  abi::IoUringParams params{.features = abi::kFeatMinTimeout};
  const auto& Params() const noexcept { return params; }
  Result<std::uint32_t> EnterRegisteredOrRaw(std::uint32_t count, std::uint32_t, std::uint32_t options, const void*,
                                             std::size_t) noexcept {
    observed = options;
    if (interrupt || count != 0) return std::unexpected(UringErrorCode::kIo);
    return 0U;
  }
};
int WakeAndWait() {
  WakeRing ring;
  ProactorConfig config{.mode = ProactorMode::SqPoll()};
  config.mode.event_driven.batch_wait_usec = 1;
  if (!ring.Sq().TryReserve64()) return 123;
  static_cast<void>(ring.Sq().FlushTail());
  ring.flags = abi::kSqNeedWakeup;
  auto enter = [&] { return detail::EnterConfigured(ring, config, 0, std::nullopt); };
  if (!enter() || ring.observed != abi::kEnterSqWakeup) return 124;
  for (auto flag : {abi::kSqCqOverflow, abi::kSqTaskrun}) {
    ring.flags = flag;
    if (!enter() || ring.observed != (abi::kEnterGetevents | abi::kEnterExtArg)) return 125;
  }
  ring.interrupt = true;
  auto failed = enter();
  if (failed || failed.error() != UringErrorCode::kIo) return 126;
  struct Clock {
    std::chrono::nanoseconds now() const noexcept { return {}; }
  };
  ScriptedProactor engine{std::in_place};
  auto sink = MakeFnDispatcher([](const Delivery&) noexcept {});
  auto result = engine.ShutdownWith(sink, std::nullopt, 0, Clock{});
  if (result || result.error() != UringErrorCode::kTimedOut || !engine.ShutdownWith(sink, std::nullopt, 1, Clock{})) return 127;
  return 0;
}
static_assert(!std::is_constructible_v<Proactor, KernelRing&&> && !std::is_constructible_v<Proactor, std::in_place_t>);
int main() {
  if (auto result = RetryStillPublishes()) return result;
  if (auto result = AwaitNotification()) return result;
  if (auto result = SqPollCancelRace()) return result;
  if (auto result = RetryChain()) return result;
  if (auto result = WakeAndWait()) return result;
  if (auto result = IdleWaitAndSyncChain()) return result;
  if (auto result = PollFlagsAndBounds()) return result;
  if (auto result = FlaggedPoll()) return result;
  if (auto result = RegisteredFlaggedPoll()) return result;
  if (auto result = BasicModes()) return result;
  if (auto result = IdleAndPublication()) return result;
  if (auto result = ShutdownAndWait()) return result;
  if (auto result = BoundedFallback()) return result;
  if (auto result = AffinityAndKernelModes()) return result;
  return Negotiation();
}

static_assert(std::is_same_v<decltype(Proactor::Builder().BuildScripted()), Result<ScriptedProactor>>);
