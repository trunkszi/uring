#pragma once
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <type_traits>
#include <uring_qual/affinity.hpp>
#include <utility>

#include "failure.hpp"

/** Error handling and pinned threads of the measuring programs. */
namespace uring::qual::paced {
/** A failed thread would leave its partner waiting forever, so the whole process ends. */
[[noreturn]] inline void Die(const Failure& failure) {
  std::fprintf(stderr, "%s: cannot %s\n", program_invocation_short_name, failure.Describe().c_str());
  std::_Exit(EXIT_FAILURE);
}
template <class T>
T OrDie(Outcome<T> outcome) {
  if (!outcome) Die(outcome.error());
  if constexpr (!std::is_void_v<T>) return std::move(*outcome);
}
template <class T>
T& OrDie(Result<T>& result, const char* action) {
  if (!result) Die({action, static_cast<int>(result.error())});
  return *result;
}

inline void PinOrDie(unsigned cpu) {
  if (auto pinned = PinThread(cpu); !pinned) Die({"pin a thread", static_cast<int>(pinned.error())});
}

template <class Body>
[[nodiscard]] std::thread Companion(unsigned cpu, Body body) {
  return std::thread([cpu, body = std::move(body)] {
    PinOrDie(cpu);
    body();
  });
}
}  // namespace uring::qual::paced
