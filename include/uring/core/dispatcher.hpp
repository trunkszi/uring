/** @file @brief Dispatch preserves arrival order and merges only adjacent runs. */
#pragma once
#include <array>
#include <meta>
#include <tuple>
#include <uring/core/subsystem.hpp>
#include <utility>
namespace uring {
template <plugins::Subsystem... Subsystems>
[[nodiscard]] consteval bool UniqueSubsystemIds() noexcept {
  std::array<bool, 256> seen{};
  for (auto id : std::array<std::uint8_t, sizeof...(Subsystems)>{Subsystems::kSubsystemId...}) {
    if (seen[id] || id == kInternalSubsystemId || id == kMailboxSubsystemId) return false;
    seen[id] = true;
  }
  return true;
}
template <plugins::Subsystem S>
class SingleDispatcher {
  static_assert(S::kSubsystemId != kInternalSubsystemId && S::kSubsystemId != kMailboxSubsystemId, "reserved subsystem ID");
  S& subsystem_;
  std::size_t unrouted_count_{};

 public:
  explicit SingleDispatcher(S& subsystem) noexcept : subsystem_(subsystem) {}
  [[nodiscard]] static consteval caps::RequiredCaps RequiredCaps() noexcept { return S::RequiredCaps(); }
  [[nodiscard]] constexpr bool CanRoute(std::uint8_t id) const noexcept { return id == S::kSubsystemId; }
  [[nodiscard]] constexpr std::size_t UnroutedCount() const noexcept { return unrouted_count_; }
  [[nodiscard, gnu::always_inline]] Result<void> DispatchBatch(std::span<const Delivery> deliveries) noexcept {
    bool had_unrouted = false;
    while (!deliveries.empty()) {
      const auto id = Subsystem(deliveries.front().completion.token);
      std::size_t count = 1;
      while (count < deliveries.size() && Subsystem(deliveries[count].completion.token) == id) ++count;
      if (CanRoute(id))
        plugins::Deliver(subsystem_, deliveries.first(count));
      else {
        unrouted_count_ += count;
        had_unrouted = true;
      }
      deliveries = deliveries.subspan(count);
    }
    if (had_unrouted) return std::unexpected(UringErrorCode::kNoEntry);
    return {};
  }
};
template <plugins::Subsystem... Subsystems>
class StaticDispatcher {
  static_assert(sizeof...(Subsystems) > 0 && UniqueSubsystemIds<Subsystems...>(),
                "subsystem IDs must be unique and nonreserved");
  std::tuple<Subsystems*...> subsystems_;
  std::size_t unrouted_count_{};
  template <std::size_t... Indices>
  struct IndexStorage {
    static constexpr std::size_t kValues[]{Indices...};
  };
  template <std::size_t... Indices>
  [[nodiscard]] static consteval auto IndicesFor(std::index_sequence<Indices...>) noexcept {
    return std::span<const std::size_t>{IndexStorage<Indices...>::kValues};
  }

 public:
  explicit StaticDispatcher(Subsystems&... subsystems) noexcept : subsystems_(&subsystems...) {}
  [[nodiscard]] static consteval caps::RequiredCaps RequiredCaps() noexcept {
    caps::RequiredCaps required{};
    template for (constexpr auto index : IndicesFor(std::index_sequence_for<Subsystems...>{})) {
      using S = std::tuple_element_t<index, std::tuple<Subsystems...>>;
      required = MergeCaps(required, S::RequiredCaps());
    }
    return required;
  }
  [[nodiscard]] constexpr bool CanRoute(std::uint8_t id) const noexcept { return ((id == Subsystems::kSubsystemId) || ...); }
  [[nodiscard]] constexpr std::size_t UnroutedCount() const noexcept { return unrouted_count_; }
  [[nodiscard]] Result<void> DispatchBatch(std::span<const Delivery> deliveries) noexcept {
    bool had_unrouted = false;
    while (!deliveries.empty()) {
      const auto id = Subsystem(deliveries.front().completion.token);
      std::size_t count = 1;
      while (count < deliveries.size() && Subsystem(deliveries[count].completion.token) == id) ++count;
      bool found = false;
      template for (constexpr auto index : IndicesFor(std::index_sequence_for<Subsystems...>{})) {
        using S = std::tuple_element_t<index, std::tuple<Subsystems...>>;
        if (id == S::kSubsystemId) {
          plugins::Deliver(*std::get<index>(subsystems_), deliveries.first(count));
          found = true;
        }
      }
      if (!found) {
        unrouted_count_ += count;
        had_unrouted = true;
      }
      deliveries = deliveries.subspan(count);
    }
    if (had_unrouted) return std::unexpected(UringErrorCode::kNoEntry);
    return {};
  }
};
class DynamicDispatcher {
  // Static analyzers without reflection can misreport this field as unused.
  [[maybe_unused]] std::array<CompletionDelegate, 256> delegates_{};
  std::size_t unrouted_count_{};
  std::array<caps::RequiredCaps, 256> requirements_{};

 public:
  [[nodiscard]] Result<void> Register(const SubsystemDescriptor& descriptor) noexcept {
    const auto id = descriptor.subsystem_id;
    if (id == kInternalSubsystemId || id == kMailboxSubsystemId || !descriptor.completion)
      return std::unexpected(UringErrorCode::kInvalid);
    if (delegates_[id]) return std::unexpected(UringErrorCode::kBusy);
    delegates_[id] = descriptor.completion;
    requirements_[id] = descriptor.required_caps;
    return {};
  }
  [[nodiscard]] Result<void> Detach(std::uint8_t id) noexcept {
    if (!delegates_[id]) return std::unexpected(UringErrorCode::kNoEntry);
    delegates_[id] = {};
    requirements_[id] = {};
    return {};
  }
  [[nodiscard]] caps::RequiredCaps RequiredCaps() const noexcept {
    caps::RequiredCaps required{};
    for (std::size_t i = 0; i < delegates_.size(); ++i)
      if (delegates_[i]) required = MergeCaps(required, requirements_[i]);
    return required;
  }
  [[nodiscard]] constexpr bool CanRoute(std::uint8_t id) const noexcept { return static_cast<bool>(delegates_[id]); }
  [[nodiscard]] constexpr std::size_t UnroutedCount() const noexcept { return unrouted_count_; }
  [[nodiscard]] Result<void> DispatchBatch(std::span<const Delivery> deliveries) noexcept {
    bool had_unrouted = false;
    while (!deliveries.empty()) {
      const auto id = Subsystem(deliveries.front().completion.token);
      if (deliveries.size() > 2)
        uarch::mem::prefetch_read<uarch::mem::L1>(delegates_[Subsystem(deliveries[2].completion.token)]);
      const auto delegate = delegates_[id];
      std::size_t count = 1;
      while (count < deliveries.size() && Subsystem(deliveries[count].completion.token) == id) ++count;
      if (delegate)
        delegate(deliveries.first(count));
      else {
        unrouted_count_ += count;
        had_unrouted = true;
      }
      deliveries = deliveries.subspan(count);
    }
    if (had_unrouted) return std::unexpected(UringErrorCode::kNoEntry);
    return {};
  }
};
}  // namespace uring
