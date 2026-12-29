#pragma once
#include <concepts>
#include <cstdint>
#include <uring/uring.hpp>

#include "failure.hpp"

namespace uring::qual::paced {
/** The words two threads watch. Each has one writer and its own cache lines. */
struct HandoffWords {
  futex2::IsolatedFutexWord32 request, answer;
};

/** Wakes the thread that sleeps on wake, unless that is null, then returns once wait differs from seen. */
template <class S>
concept HandoffSignal = requires(S& signal, futex2::FutexWord32* wake, futex2::FutexWord32& wait, std::uint32_t seen) {
  { signal.Turn(wake, wait, seen) } noexcept -> std::same_as<Outcome<void>>;
};

/** Tells the responder to answer once more and leave. */
inline constexpr std::uint32_t kHandoffStop = UINT32_MAX;

/** The paced side. One operation is one request and its answer. */
template <HandoffSignal S>
class Requester {
 public:
  Requester(S& signal, HandoffWords& words) noexcept : signal_(signal), words_(words) {}

  // A run is far too short to reach the stop value.
  [[nodiscard]] Outcome<void> Perform(std::uint64_t) noexcept { return Request(last_ + 1); }
  [[nodiscard]] Outcome<void> Stop() noexcept { return Request(kHandoffStop); }

 private:
  [[nodiscard]] Outcome<void> Request(std::uint32_t value) noexcept {
    futex2::StoreRelease(*words_.request, value);
    if (auto turned = signal_.Turn(&*words_.request, *words_.answer, last_); !turned) return turned;
    if (futex2::LoadAcquire(*words_.answer) != value) return Fail("match the answer to its request", EPROTO);
    last_ = value;
    return {};
  }

  S& signal_;
  HandoffWords& words_;
  std::uint32_t last_ = 0;
};

/** Answers requests until Requester::Stop. */
template <HandoffSignal S>
[[nodiscard]] Outcome<void> Respond(S& signal, HandoffWords& words) noexcept {
  futex2::FutexWord32* wake = nullptr;
  std::uint32_t seen = 0;
  while (true) {
    if (auto turned = signal.Turn(wake, *words.request, seen); !turned) return turned;
    const auto request = futex2::LoadAcquire(*words.request);
    futex2::StoreRelease(*words.answer, request);
    wake = &*words.answer;
    // The request already differs from seen, so this last turn only wakes the requester.
    if (request == kHandoffStop) return signal.Turn(wake, *words.request, seen);
    seen = request;
  }
}

/** The futex2 system calls without a ring. */
class Futex2Signal {
 public:
  [[nodiscard]] Outcome<void> Turn(futex2::FutexWord32* wake, futex2::FutexWord32& wait, std::uint32_t seen) noexcept {
    constexpr auto kScope = futex2::FutexScope::kProcessPrivate;
    if (wake != nullptr) {
      const auto target = futex2::MakeRef(*wake, kScope);
      if (!target) return Fail("name a futex word", target.error());
      if (auto woken = futex2::Wake(*target); !woken) return Fail("wake with futex2", woken.error());
    }
    const auto target = futex2::MakeRef(wait, kScope);
    if (!target) return Fail("name a futex word", target.error());
    while (futex2::LoadAcquire(wait) == seen) {
      if (auto slept = futex2::Wait(*target, seen); !slept) return Fail("wait with futex2", slept.error());
    }
    return {};
  }
};
}  // namespace uring::qual::paced
