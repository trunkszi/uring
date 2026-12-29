// libFuzzer target: stateful OperationSlab + DeferredQueue + ScriptedProactor fuzzing
// checked step-by-step against an independent reference model oracle.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <uring/core/deferred_queue.hpp>
#include <uring/core/op_header.hpp>
#include <uring/core/operation_slab.hpp>
#include <uring/core/proactor.hpp>
#include <uring/ops/core.hpp>

namespace {

[[noreturn]] void Fail(const char* msg) noexcept {
  std::fprintf(stderr, "fuzz_slab_stateful invariant violated: %s\n", msg);
  std::abort();
}

constexpr unsigned kSlabLog = 5;  // 32 slots (1..31 usable)
constexpr std::size_t kCap = 1uz << kSlabLog;
constexpr std::uint8_t kSubsys = 7;

struct RefSlot {
  uring::OpState state{uring::OpState::kFree};
  uring::OpKind kind{uring::OpKind::kOneShot};
  std::uint32_t generation{0};
  std::uint8_t members{0};
  std::uint8_t pending{0};
  std::uint8_t pins{0};
  std::uint8_t term_mask{0};
  std::uint8_t more_mask{0};
  std::uint8_t notif_mask{0};
  bool primary_done{false};
  bool notif_expected{false};
  bool notif_done{false};
  bool cancel_requested{false};
};

class SlabOracle {
 public:
  explicit SlabOracle(std::uint32_t seed) noexcept {
    const bool exhausted = seed == std::numeric_limits<std::uint32_t>::max();
    for (std::size_t i = 1; i < kCap; ++i) {
      slots_[i].generation = seed;
      slots_[i].state = exhausted ? uring::OpState::kExhausted : uring::OpState::kFree;
    }
    free_count_ = exhausted ? 0U : (kCap - 1U);
  }

  [[nodiscard]] bool Contains(uring::UserDataToken tok) const noexcept {
    const auto s = uring::Slot(tok);
    if (s == 0 || s >= kCap || uring::Subsystem(tok) != kSubsys) return false;
    const auto& r = slots_[s];
    return r.generation == uring::Generation(tok) && r.state != uring::OpState::kFree &&
           r.state != uring::OpState::kExhausted && uring::Member(tok) < r.members;
  }

  [[nodiscard]] bool CanAllocate(uring::OpKind kind, std::uint8_t members) const noexcept {
    return free_count_ > 0 && static_cast<unsigned>(kind) <= 3 && members >= 1 && members <= 4 &&
           (kind == uring::OpKind::kChain || members == 1);
  }

  void RecordAllocate(uring::UserDataToken tok, uring::OpKind kind, std::uint8_t members) noexcept {
    const auto s = uring::Slot(tok);
    if (s == 0 || s >= kCap) Fail("allocated slot out of bounds");
    auto& r = slots_[s];
    if (r.state != uring::OpState::kFree) Fail("allocated non-free slot");
    const auto expected_gen = r.generation + 1U;
    if (uring::Generation(tok) != expected_gen || uring::Subsystem(tok) != kSubsys || uring::Member(tok) != 0) {
      Fail("allocated token metadata mismatch");
    }
    r = RefSlot{
        .state = uring::OpState::kReserved,
        .kind = kind,
        .generation = expected_gen,
        .members = members,
        .pending = members,
    };
    --free_count_;
  }

  [[nodiscard]] bool Defer(uring::UserDataToken tok) noexcept {
    if (!Contains(tok)) return false;
    auto& r = slots_[uring::Slot(tok)];
    if (r.state != uring::OpState::kReserved) return false;
    r.state = uring::OpState::kDeferred;
    return true;
  }

  [[nodiscard]] bool Arm(uring::UserDataToken tok) noexcept {
    if (!Contains(tok)) return false;
    auto& r = slots_[uring::Slot(tok)];
    if (r.state != uring::OpState::kReserved && r.state != uring::OpState::kDeferred) return false;
    r.state = uring::OpState::kArmed;
    return true;
  }

  [[nodiscard]] bool RequestCancel(uring::UserDataToken tok) noexcept {
    if (!Contains(tok)) return false;
    slots_[uring::Slot(tok)].cancel_requested = true;
    return true;
  }

  [[nodiscard]] bool CancelUnsubmitted(uring::UserDataToken tok) noexcept {
    if (!Contains(tok)) return false;
    auto& r = slots_[uring::Slot(tok)];
    if (r.state != uring::OpState::kReserved && r.state != uring::OpState::kDeferred) return false;
    r.state = (r.generation == std::numeric_limits<std::uint32_t>::max()) ? uring::OpState::kExhausted : uring::OpState::kFree;
    if (r.state == uring::OpState::kFree) ++free_count_;
    return true;
  }

  [[nodiscard]] bool Complete(uring::UserDataToken tok, uring::CqeClass ev) noexcept {
    if (!Contains(tok) || static_cast<unsigned>(ev) > 2) return false;
    auto& r = slots_[uring::Slot(tok)];
    if ((r.state != uring::OpState::kArmed && r.state != uring::OpState::kAwaitNotif) || r.pins == uring::kMaxDispatchPins) {
      return false;
    }
    if (ev == uring::CqeClass::kNotification && r.kind != uring::OpKind::kZeroCopy && r.kind != uring::OpKind::kChain) {
      return false;
    }
    if (r.kind == uring::OpKind::kOneShot && ev != uring::CqeClass::kTerminal) return false;
    if (r.kind == uring::OpKind::kZeroCopy && (ev == uring::CqeClass::kNotification ? r.notif_done : r.primary_done)) {
      return false;
    }
    const auto m = uring::Member(tok);
    if (r.kind == uring::OpKind::kChain) {
      const auto bit = static_cast<std::uint8_t>(1U << m);
      if ((r.term_mask & bit) != 0 || ((ev == uring::CqeClass::kNotification ? r.notif_mask : r.more_mask) & bit) != 0) {
        return false;
      }
      if (ev == uring::CqeClass::kMore) r.more_mask = static_cast<std::uint8_t>(r.more_mask | bit);
      if (ev == uring::CqeClass::kNotification) r.notif_mask = static_cast<std::uint8_t>(r.notif_mask | bit);
      const bool became_term = (ev == uring::CqeClass::kTerminal) || ((r.more_mask & r.notif_mask & bit) != 0);
      const auto prev = r.term_mask;
      if (became_term) r.term_mask = static_cast<std::uint8_t>(r.term_mask | bit);
      if (r.term_mask != prev) --r.pending;
      const bool owed = (r.more_mask & ~r.notif_mask) != 0;
      r.notif_expected = (r.more_mask | r.notif_mask) != 0;
      r.notif_done = r.notif_expected && !owed;
      r.state = r.pending != 0 ? uring::OpState::kArmed : (owed ? uring::OpState::kAwaitNotif : uring::OpState::kRetiring);
    } else if (r.kind == uring::OpKind::kZeroCopy) {
      if (ev == uring::CqeClass::kNotification)
        r.notif_done = true;
      else
        r.primary_done = true;
      if (ev != uring::CqeClass::kTerminal) r.notif_expected = true;
      const bool done = r.primary_done && (r.notif_expected == r.notif_done);
      r.state = done ? uring::OpState::kRetiring : uring::OpState::kAwaitNotif;
    } else {
      r.state = (ev == uring::CqeClass::kTerminal) ? uring::OpState::kRetiring : uring::OpState::kArmed;
    }
    ++r.pins;
    return true;
  }

  [[nodiscard]] bool FinishDispatch(uring::UserDataToken tok) noexcept {
    if (!Contains(tok)) return false;
    auto& r = slots_[uring::Slot(tok)];
    if (r.pins == 0) return false;
    --r.pins;
    if (r.state == uring::OpState::kRetiring && r.pins == 0) {
      r.state =
          (r.generation == std::numeric_limits<std::uint32_t>::max()) ? uring::OpState::kExhausted : uring::OpState::kFree;
      if (r.state == uring::OpState::kFree) ++free_count_;
    }
    return true;
  }

  void VerifyHeader(const uring::OperationSlab<std::uint64_t, kSlabLog>& slab, uring::UserDataToken tok) const noexcept {
    const bool ref_in = Contains(tok);
    if (slab.Contains(tok) != ref_in) Fail("Contains() diverged from oracle");
    const auto* h = slab.Header(tok);
    if (ref_in) {
      if (h == nullptr) Fail("Header() null for live token");
      const auto& r = slots_[uring::Slot(tok)];
      if (uring::State(*h) != r.state) Fail("OpState diverged from oracle");
      if (uring::DispatchPins(*h) != r.pins) Fail("DispatchPins diverged from oracle");
      if (uring::Generation(*h) != r.generation) Fail("Generation diverged from oracle");
      if (h->get<^^uring::OpHeaderSpec::cancel_requested>() != r.cancel_requested) Fail("cancel_requested diverged");
    } else if (h != nullptr) {
      Fail("Header() non-null for absent token");
    }
  }

 private:
  std::array<RefSlot, kCap> slots_{};
  std::size_t free_count_{0};
};

void FuzzSlabWithSeed(const std::uint8_t* data, std::size_t size, std::uint32_t seed) noexcept {
  uring::OperationSlab<std::uint64_t, kSlabLog> slab(kSubsys, seed);
  SlabOracle oracle(seed);
  uring::DeferredQueue<kCap> queue;
  std::array<bool, kCap> in_queue{};

  std::array<uring::UserDataToken, 64> history{};
  std::size_t hist_count = 0;

  for (std::size_t i = 0; i + 2 < size; i += 3) {
    const std::uint8_t op = data[i] % 10U;
    const std::uint8_t arg1 = data[i + 1];
    const std::uint8_t arg2 = data[i + 2];

    const auto pick_token = [&](std::uint8_t selector, std::uint8_t member_ov) noexcept {
      if (hist_count == 0) return uring::MakeToken(selector & 31U, member_ov & 3U, kSubsys, seed + 1U);
      auto tok = history[selector % hist_count];
      if ((member_ov & 0x80U) != 0U) {
        tok = uring::MakeToken(uring::Slot(tok), member_ov & 3U, uring::Subsystem(tok), uring::Generation(tok));
      }
      return tok;
    };

    switch (op) {
      case 0: {  // TryAllocate
        const auto kind = static_cast<uring::OpKind>(arg1 % 5U);
        const auto members = static_cast<std::uint8_t>(arg2 % 6U);
        const bool exp = oracle.CanAllocate(kind, members);
        const auto got = slab.TryAllocate(kind, members);
        if (got.has_value() != exp) Fail("TryAllocate availability mismatch");
        if (got) {
          oracle.RecordAllocate(*got, kind, members);
          if (auto* payload = slab.Get(*got)) *payload = static_cast<std::uint64_t>(i);
          history[hist_count < history.size() ? hist_count++ : (arg1 % history.size())] = *got;
          oracle.VerifyHeader(slab, *got);
        }
        break;
      }
      case 1: {  // Defer
        const auto tok = pick_token(arg1, arg2);
        if (slab.Defer(tok) != oracle.Defer(tok)) Fail("Defer mismatch");
        oracle.VerifyHeader(slab, tok);
        break;
      }
      case 2: {  // Arm
        const auto tok = pick_token(arg1, arg2);
        if (slab.Arm(tok) != oracle.Arm(tok)) Fail("Arm mismatch");
        oracle.VerifyHeader(slab, tok);
        break;
      }
      case 3:
      case 4: {  // Complete (higher weight to exercise state machine deeply)
        const auto tok = pick_token(arg1, arg2);
        const auto ev = static_cast<uring::CqeClass>((arg2 >> 2U) % 4U);
        if (slab.Complete(tok, ev) != oracle.Complete(tok, ev)) Fail("Complete mismatch");
        oracle.VerifyHeader(slab, tok);
        break;
      }
      case 5:
      case 6: {  // FinishDispatch
        const auto tok = pick_token(arg1, arg2);
        if (slab.FinishDispatch(tok) != oracle.FinishDispatch(tok)) Fail("FinishDispatch mismatch");
        oracle.VerifyHeader(slab, tok);
        break;
      }
      case 7: {  // RequestCancel
        const auto tok = pick_token(arg1, arg2);
        if (slab.RequestCancel(tok) != oracle.RequestCancel(tok)) Fail("RequestCancel mismatch");
        oracle.VerifyHeader(slab, tok);
        break;
      }
      case 8: {  // CancelUnsubmitted
        const auto tok = pick_token(arg1, arg2);
        if (slab.CancelUnsubmitted(tok) != oracle.CancelUnsubmitted(tok)) Fail("CancelUnsubmitted mismatch");
        oracle.VerifyHeader(slab, tok);
        break;
      }
      case 9: {  // DeferredQueue + stale token mutation probe
        const auto slot = static_cast<std::uint32_t>(arg1 % (kCap + 2U));
        if ((arg2 & 1U) == 0U) {
          const bool exp = slot != 0 && slot < kCap && !in_queue[slot];
          if (queue.TryEnqueue(slot) != exp) Fail("DeferredQueue::TryEnqueue mismatch");
          if (exp) in_queue[slot] = true;
        } else if ((arg2 & 2U) == 0U) {
          const bool exp = slot != 0 && slot < kCap && in_queue[slot];
          if (queue.Remove(slot) != exp) Fail("DeferredQueue::Remove mismatch");
          if (exp) in_queue[slot] = false;
        } else {
          const auto popped = queue.PopFront();
          if (popped != 0) {
            if (popped >= kCap || !in_queue[popped]) Fail("DeferredQueue::PopFront invalid slot");
            in_queue[popped] = false;
          }
        }
        // Mutated token probe.
        if (hist_count > 0) {
          const auto mutated =
              uring::UserDataToken::from_raw(history[arg1 % hist_count].raw() ^ (std::uint64_t{1} << (arg2 & 63U)));
          oracle.VerifyHeader(slab, mutated);
        }
        break;
      }
    }
  }
}

void FuzzScriptedProactor(const std::uint8_t* data, std::size_t size) noexcept {
  if (size < 4) return;
  const std::uint32_t entries = (data[0] & 1U) != 0U ? 8U : 4U;
  auto proactor = uring::Proactor::Builder()
                      .Entries(entries)
                      .CqEntries(entries * 2U)
                      .BuildScripted<uring::BasicProactor<uring::ScriptedRing, 6, 5>>();
  if (!proactor) Fail("valid ScriptedProactor BuildScripted failed");
  std::size_t delivered = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery&) noexcept { ++delivered; });
  std::array<uring::UserDataToken, 16> tokens{};
  std::size_t count = 0;
  const std::size_t steps = size < 48 ? size : 48;
  for (std::size_t i = 1; i < steps; ++i) {
    const std::uint8_t cmd = data[i] % 5U;
    if (cmd == 0) {
      if (auto tok = proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop()); tok) {
        if (count < tokens.size()) tokens[count++] = *tok;
      }
    } else if (cmd == 1) {
      if (auto tok = proactor->ArmChain(std::uint8_t{1}, uring::ops::PrepareNop(), uring::ops::PrepareNop()); tok) {
        if (count < tokens.size()) tokens[count++] = *tok;
      }
    } else if (cmd == 2 && count > 0) {
      static_cast<void>(proactor->Cancel(tokens[data[i] % count]));
    } else if (cmd == 3) {
      static_cast<void>(proactor->Drive(uring::DriveMode::kPoll, disp));
    } else {
      static_cast<void>(proactor->Tick(disp));
    }
  }
  static_cast<void>(proactor->DrainBlocking(disp, 512));
  if (proactor->InFlight() != 0) Fail("ScriptedProactor failed to drain cleanly");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size < 3) return 0;
  const bool near_exhaust = (data[0] & 0x80U) != 0U;
  const std::uint32_t seed = near_exhaust ? (std::numeric_limits<std::uint32_t>::max() - 2U) : 0U;
  FuzzSlabWithSeed(data + 1, size - 1, seed);
  FuzzScriptedProactor(data, size);
  return 0;
}
