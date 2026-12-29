/** @file @brief One issuer stages intents and releases copied CQ batches before callbacks. */
#pragma once
#include <atomic>
#include <memory>
#include <uring/caps/kernel_caps.hpp>
#include <uring/config/proactor_config.hpp>
#include <uring/core/control_command.hpp>
#include <uring/core/dispatcher.hpp>
#include <uring/core/drain.hpp>
#include <uring/core/operation_slab.hpp>
#include <uring/core/route_dispatcher.hpp>
#include <uring/ops/core.hpp>
#include <uring/resources/resource_registry.hpp>
#include <uring/ring/ring.hpp>
#include <uring/sys/mmap_region.hpp>
namespace uring {
namespace detail {
struct SubmissionIntent {
  UserDataToken token{};
  std::uint32_t deferred_slot{};
  std::uint8_t count{};
  std::uint8_t subsystem_id{};
  std::uint8_t next_cancel{};
  std::uint8_t next_failure{};
};
struct DeferredSqePack {
  std::array<abi::FlatSqe128, 4> images{};
  std::array<std::uint8_t, 4> widths{};
  std::uint8_t count{};
  std::array<std::uint8_t, 3> reserved{};
};
static_assert(uarch::NoPadding<SubmissionIntent> && sizeof(SubmissionIntent) == 16 && uarch::GprPair<SubmissionIntent>);
static_assert(uarch::NoPadding<DeferredSqePack> && sizeof(DeferredSqePack) == 520);
template <unsigned LogCapacity, unsigned LogDeferredCapacity>
struct ProactorArena {
  static constexpr std::size_t kCapacity = 1ULL << LogCapacity;
  static constexpr std::size_t kDeferredCapacity = 1ULL << LogDeferredCapacity;
  OperationSlab<SubmissionIntent, LogCapacity> slab{kInternalSubsystemId};
  DeferredQueue<kCapacity> deferred{};
  DeferredQueue<kCapacity> cancellations{};
  DeferredQueue<kCapacity> failed{};
  ControlQueue<kCapacity> controls{};
  DeferredQueue<kCapacity> control_order{};
  resources::ResourceRegistry resources{};
  std::array<UserDataToken, kCapacity> active{};
  std::array<uarch::Bitmap64, ((kCapacity + 63) >> 6)> occupied{};
  void SetActive(std::uint32_t slot, UserDataToken token) noexcept {
    active[slot] = token;
    auto& word = occupied[slot >> 6];
    word = token == kNullToken ? word.clear(slot & 63U) : word.set(slot & 63U);
  }
  template <class Visit>
  void ForEachActive(Visit visit) const noexcept {
    for (std::size_t i = 0; i < occupied.size(); ++i) {
      auto word = occupied[i];
      while (auto bit = word.pop_lowest_one()) visit(active[(i << 6) + *bit]);
    }
  }
  std::array<std::uint32_t, 256> subsystem_in_flight{};
  std::array<uarch::Bitmap64, 4> stopped{};
  std::array<uarch::Bitmap64, 4> routable{};
  bool restrict_routable{};
  std::array<DeferredSqePack, kDeferredCapacity> deferred_packs{};
  uarch::Pool<DeferredSqePack, LogDeferredCapacity> deferred_pool{
      *uarch::Pool<DeferredSqePack, LogDeferredCapacity>::try_new(std::span<DeferredSqePack>{deferred_packs})};
  std::array<std::uint32_t, kDeferredCapacity> deferred_next{};
  std::uint32_t deferred_free{1};
  ProactorArena() noexcept {
    for (std::uint32_t i = 1; i < kDeferredCapacity; ++i) deferred_next[i] = i + 1 < kDeferredCapacity ? i + 1 : 0;
  }
};

// Ownership moves only the mapping and pointer; self-referencing pool views stay at their mapped address.
template <class Tables>
class ProactorArenaStorage {
  static_assert(alignof(Tables) <= 4096);
  sys::MmapRegion mapping_;
  Tables* tables_;
  explicit ProactorArenaStorage(sys::MmapRegion mapping) noexcept
      : mapping_(std::move(mapping)), tables_(std::construct_at(reinterpret_cast<Tables*>(mapping_.bytes().data()))) {}

 public:
  ProactorArenaStorage(const ProactorArenaStorage&) = delete ("arena ownership is unique");
  ProactorArenaStorage& operator=(const ProactorArenaStorage&) = delete ("arena ownership is unique");
  ProactorArenaStorage(ProactorArenaStorage&& other) noexcept
      : mapping_(std::move(other.mapping_)), tables_(std::exchange(other.tables_, nullptr)) {}
  ProactorArenaStorage& operator=(ProactorArenaStorage&&) = delete ("arena storage is stable after construction");
  ~ProactorArenaStorage() noexcept {
    if (tables_) std::destroy_at(tables_);
  }
  [[nodiscard]] static Result<ProactorArenaStorage> Create() noexcept {
    constexpr auto bytes = (sizeof(Tables) + 4095U) & ~std::size_t{4095U};
    auto mapping =
        sys::MmapRegion::Map(nullptr, bytes, sys::kProtRead | sys::kProtWrite, sys::kMapPrivate | sys::kMapAnonymous, -1, 0);
    if (!mapping) return std::unexpected(mapping.error());
    return ProactorArenaStorage{std::move(*mapping)};
  }
  [[nodiscard]] static ProactorArenaStorage Require() noexcept {
    auto arena = Create();
    if (!arena) sys::Panic("Proactor arena allocation failed");
    return std::move(*arena);
  }
  [[nodiscard]] Tables* operator->() noexcept { return tables_; }
  [[nodiscard]] const Tables* operator->() const noexcept { return tables_; }
};
inline std::atomic<std::uint64_t> next_ring_instance{1};
}  // namespace detail

template <class RingBackend = ring::KernelRing, unsigned LogCapacity = 11, unsigned LogDeferredCapacity = 8>
class BasicProactor final : public detail::ProactorLoops<BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>> {
  template <class>
  friend class detail::ProactorLoops;
  static_assert(LogCapacity >= 1 && LogCapacity <= 22);
  static_assert(LogDeferredCapacity >= 1 && LogDeferredCapacity <= 22);

 public:
  static constexpr unsigned kLogCapacity = LogCapacity;
  static constexpr std::size_t kDeferredCapacity = 1ULL << LogDeferredCapacity;
  static constexpr std::size_t kCapacity = 1ULL << kLogCapacity;
  static constexpr std::size_t kBatch = 16;
  using Slab = OperationSlab<detail::SubmissionIntent, kLogCapacity>;
  using Arena = detail::ProactorArena<LogCapacity, LogDeferredCapacity>;
  using ArenaStorage = detail::ProactorArenaStorage<Arena>;
  static_assert(Slab::kCapacity == kCapacity && kBatch <= kMaxDispatchPins);

 private:
  RingBackend ring_;
  ArenaStorage state_;
  std::uint64_t instance_{detail::next_ring_instance.fetch_add(1, std::memory_order_relaxed)};
  std::uint32_t cancel_tag_{MakeCancelTag()};
  std::size_t in_flight_{};
  std::size_t internal_in_flight_{};
  DrainState drain_{};
  std::span<const ring::ReapedCqe> current_completions_{};
  std::span<const Delivery> current_deliveries_{};
  bool driving_{};
  bool in_callback_dispatch_{};

  [[nodiscard]] std::uint32_t MakeCancelTag() const noexcept { return Generation(InternalCancelToken(instance_)); }
  [[nodiscard]] static constexpr bool MaskContains(const std::array<uarch::Bitmap64, 4>& mask, std::uint8_t id) noexcept {
    return mask[uarch::PowerOfTwo<6>::div(id)].test(static_cast<std::uint32_t>(uarch::PowerOfTwo<6>::rem(id)));
  }
  static constexpr void SetMask(std::array<uarch::Bitmap64, 4>& mask, std::uint8_t id) noexcept {
    const auto word = uarch::PowerOfTwo<6>::div(id);
    mask[word] = mask[word].set(static_cast<std::uint32_t>(uarch::PowerOfTwo<6>::rem(id)));
  }
  static constexpr void ClearMask(std::array<uarch::Bitmap64, 4>& mask, std::uint8_t id) noexcept {
    const auto word = uarch::PowerOfTwo<6>::div(id);
    mask[word] = mask[word].clear(static_cast<std::uint32_t>(uarch::PowerOfTwo<6>::rem(id)));
  }
  [[nodiscard]] detail::DeferredSqePack* DeferredPack(std::uint32_t slot) noexcept {
    auto index = uarch::PoolIndex<detail::DeferredSqePack>::try_new(slot);
    return index ? state_->deferred_pool.get(*index) : nullptr;
  }
  void ReleaseDeferred(detail::SubmissionIntent& intent) noexcept {
    const auto slot = intent.deferred_slot;
    if (slot == 0) return;
    state_->deferred_next[slot] = state_->deferred_free;
    state_->deferred_free = slot;
    intent.deferred_slot = 0;
  }
  // One slab has one canonical owner; payload routing validates the external subsystem tag.
  [[nodiscard]] static constexpr UserDataToken Local(UserDataToken token) noexcept {
    return MakeToken(Slot(token), Member(token), kInternalSubsystemId, Generation(token));
  }
  [[nodiscard]] detail::SubmissionIntent* Intent(UserDataToken token) noexcept {
    auto* intent = state_->slab.Get(Local(token));
    return intent && intent->subsystem_id == Subsystem(token) ? intent : nullptr;
  }
  void RemoveActive(UserDataToken token) noexcept {
    if (state_->cancellations.Contains(Slot(token)) && !state_->cancellations.Remove(Slot(token)))
      sys::Panic("cancel removal failed");
    state_->SetActive(Slot(token), kNullToken);
    --state_->subsystem_in_flight[Subsystem(token)];
    --in_flight_;
  }
  template <ops::OpDescriptor Op>
  static constexpr bool InvalidMultishot(const Op& op) noexcept {
    if constexpr (Op::kKind == OpKind::kOneShot &&
                  (Op::kOpcode == abi::kOpTimeout || Op::kOpcode == abi::kOpUringCmd || Op::kOpcode == abi::kOpUringCmd128)) {
      constexpr auto mask = Op::kOpcode == abi::kOpTimeout ? abi::kTimeoutMultishot : abi::kUringCmdMultishot;
      typename Op::Sqe image{};
      op.Encode(image);
      if constexpr (Op::kSqeSlots == 2)
        return (image.sqe.operation_flags & mask) != 0;
      else
        return (image.operation_flags & mask) != 0;
    }
    return false;
  }
  template <class Op, class Destination>
  static void EncodeTyped(const Op& op, Destination& __restrict destination) noexcept {
    if constexpr (std::same_as<Destination, typename Op::Sqe>)
      op.Encode(destination);
    else
      sys::Panic("SQE encoder width mismatch");
  }
  [[nodiscard]] Result<std::uint32_t> ValidateShape(std::uint8_t count,
                                                    const std::array<std::uint8_t, 4>& widths) const noexcept {
    if (count == 0 || count > widths.size()) return std::unexpected(UringErrorCode::kInvalid);
    const auto& sq = ring_.Sq();
    const auto mode = sq.SqMode();
    std::uint32_t slots = 0;
    bool has_128 = false;
    for (std::size_t i = 0; i < count; ++i) {
      const auto width = widths[i];
      if (width != 1 && width != 2) return std::unexpected(UringErrorCode::kInvalid);
      if (mode == SqRingMode::kSq64 && width == 2) return std::unexpected(UringErrorCode::kNotSupported);
      has_128 |= width == 2;
      slots += mode == SqRingMode::kSq128 ? 1U : static_cast<std::uint32_t>(width);
    }
    const auto worst_case = slots + static_cast<unsigned>(mode == SqRingMode::kSqMixed && has_128);
    if (worst_case > sq.RingEntries()) return std::unexpected(UringErrorCode::kInvalid);
    return slots;
  }
  template <class Encoder>
  [[nodiscard]] Result<void> Publish(UserDataToken token, std::uint8_t count, const std::array<std::uint8_t, 4>& widths,
                                     Encoder&& encode) noexcept {
    auto& sq = ring_.Sq();
    auto shape = ValidateShape(count, widths);
    if (!shape) return std::unexpected(shape.error());
    bool pad = false;
    std::uint32_t offset = 0;
    for (std::size_t i = 0; i < count; ++i) {
      if (sq.SqMode() == SqRingMode::kSqMixed && widths[i] == 2 && ((sq.Tail() + offset) & sq.Mask()) == sq.Mask()) pad = true;
      offset += sq.SqMode() == SqRingMode::kSq128 ? 1U : static_cast<std::uint32_t>(widths[i]);
    }
    if (pad) {
      offset = 1;
      for (std::size_t i = 0; i < count; ++i) {
        if (widths[i] == 2 && ((sq.Tail() + offset) & sq.Mask()) == sq.Mask())
          return std::unexpected(UringErrorCode::kSqRingFull);
        offset += widths[i];
      }
    }
    const auto required = *shape + static_cast<unsigned>(pad);
    if (sq.FreeSlots() < required) return std::unexpected(UringErrorCode::kSqRingFull);
    auto batch = SqeBatch::Begin(sq);
    if (pad) {
      auto entry = batch.Reserve64();
      if (!entry) return std::unexpected(UringErrorCode::kSqRingFull);
      **entry = ChainShape<OneShot128Op>::MakePadNopSqe();
    }
    for (std::uint8_t i = 0; i < count; ++i) {
      abi::FlatSqe* destination{};
      if (widths[i] == 2) {
        auto entry = batch.Reserve128();
        if (!entry) return std::unexpected(UringErrorCode::kSqRingFull);
        abi::FlatSqe128 image{};
        encode(i, image);
        entry->Store(image);
        destination = &entry->sqe;
      } else {
        auto entry = batch.Reserve64();
        if (!entry) return std::unexpected(UringErrorCode::kSqRingFull);
        encode(i, **entry);
        destination = *entry;
      }
      destination->user_data = ring::WithChainMember(token, i).raw();
      if (i + 1 < count) destination->flags |= static_cast<std::uint8_t>(abi::kSqeIoLink);
    }
    if (!state_->slab.Arm(Local(token))) return std::unexpected(UringErrorCode::kProtocolViolation);
    batch.Commit();
    return {};
  }
  [[nodiscard]] Result<void> Replay() noexcept;
  [[nodiscard]] bool NeedsCancel(OpHeader header, UserDataToken target) noexcept {
    // Once a zero-copy primary completes, only its buffer release is outstanding.
    if (Kind(header) == OpKind::kZeroCopy && header.get<^^OpHeaderSpec::primary_done>()) return false;
    if (Kind(header) == OpKind::kChain) {
      const auto finished = header.get<^^OpHeaderSpec::member_terminal_seen>() | header.get<^^OpHeaderSpec::member_more_seen>();
      if ((static_cast<unsigned>(finished) & (1U << Member(target))) != 0) return false;
    }
    return !ring_.Cq().TerminalPending(target);
  }
  [[nodiscard]] Result<std::uint32_t> SyncCancel(UserDataToken token) noexcept;
  [[nodiscard]] Result<std::uint32_t> ProcessCancellations() noexcept;
  void RequeueControl(std::uint32_t slot, const ControlCommand& command) noexcept {
    if (!state_->controls.TryEnqueue(slot, command) || !state_->control_order.TryEnqueue(slot))
      sys::Panic("control requeue failed");
  }
  template <class Dispatcher>
  [[nodiscard]] Result<void> ApplyControls(Dispatcher& dispatcher) noexcept;
  template <class Encoder>
  [[nodiscard]] Result<UserDataToken> StageIntent(std::uint8_t subsystem, OpKind kind, std::uint8_t count,
                                                  const std::array<std::uint8_t, 4>& widths,
                                                  const std::array<std::uint8_t, 4>& opcodes, Encoder&& encode) noexcept;

 public:
  explicit BasicProactor(RingBackend&& backend) noexcept
    requires(std::move_constructible<RingBackend> && !std::same_as<RingBackend, KernelRing>)
      : ring_(std::move(backend)), state_(ArenaStorage::Require()) {}
  BasicProactor(RingBackend&& backend, ArenaStorage arena, ProactorConfig config = {}) noexcept
    requires std::move_constructible<RingBackend>
      : detail::ProactorLoops<BasicProactor>(config), ring_(std::move(backend)), state_(std::move(arena)) {}
  template <class... Args>
  explicit BasicProactor(std::in_place_t, Args&&... args) noexcept
    requires(!std::same_as<RingBackend, KernelRing>)
      : ring_(std::forward<Args>(args)...), state_(ArenaStorage::Require()) {}
  BasicProactor(detail::ConfiguredTag, ProactorConfig config, ArenaStorage arena) noexcept
    requires std::same_as<RingBackend, ScriptedRing>
      : detail::ProactorLoops<BasicProactor>(config),
        ring_(config.entries, config.cq_entries.value_or(config.entries * 2), config.geometry),
        state_(std::move(arena)) {}
  [[nodiscard]] static Result<BasicProactor> CreateFromBackend(KernelRing&& backend) noexcept
    requires std::same_as<RingBackend, KernelRing>
  {
    if (backend.Fd() < 0 && !backend.HasRegisteredFd()) return std::unexpected(UringErrorCode::kBadRing);
    const auto& params = backend.Params();
    ProactorConfig config{.entries = params.sq_entries, .cq_entries = params.cq_entries, .geometry = backend.Mode()};
    if (params.flags & abi::kSetupSqPoll)
      config.mode = (params.flags & abi::kSetupIoPoll) ? ProactorMode::SqPollIoPoll() : ProactorMode::SqPoll();
    else if (params.flags & abi::kSetupIoPoll)
      config.mode = ProactorMode::IoPoll();
    auto arena = ArenaStorage::Create();
    if (!arena) return std::unexpected(arena.error());
    return Result<BasicProactor>{std::in_place, std::move(backend), std::move(*arena), config};
  }
  [[nodiscard]] static ProactorBuilder Builder() noexcept { return {}; }
  [[nodiscard]] static Result<BasicProactor> CreateConfigured(ProactorConfig config) noexcept {
    auto valid = config.Validate();
    if (!valid) return std::unexpected(valid.error());
    valid = config.ValidateAffinity();
    if (!valid) return std::unexpected(valid.error());
    if constexpr (std::same_as<RingBackend, ScriptedRing>) {
      if (config.entries > 64 || config.cq_entries.value_or(config.entries * 2) > 64 || !std::has_single_bit(config.entries) ||
          !std::has_single_bit(config.cq_entries.value_or(config.entries * 2)))
        return std::unexpected(UringErrorCode::kInvalid);
    }
    auto arena = ArenaStorage::Create();
    if (!arena) return std::unexpected(arena.error());
    if constexpr (std::same_as<RingBackend, KernelRing>) {
      auto ring = detail::OpenConfiguredRing(config);
      if (!ring) return std::unexpected(ring.error());
      return Result<BasicProactor>{std::in_place, std::move(*ring), std::move(*arena), config};
    } else {
      return Result<BasicProactor>{std::in_place, detail::ConfiguredTag{}, config, std::move(*arena)};
    }
  }
  BasicProactor(const BasicProactor&) = delete;
  BasicProactor& operator=(const BasicProactor&) = delete;
  BasicProactor(BasicProactor&&) = delete;
  BasicProactor& operator=(BasicProactor&&) = delete;
  ~BasicProactor() noexcept {
    if (in_flight_ != 0 || internal_in_flight_ != 0) sys::Panic("drain Proactor before destruction");
  }
  [[nodiscard]] static Result<BasicProactor> Create(std::uint32_t entries = 64, RingMode mode = RingMode::kStandard64_16,
                                                    caps::RequiredCaps required = {}) noexcept
    requires std::same_as<RingBackend, KernelRing>
  {
    required.setup_flags |= ring::ModeSetupFlags(mode);
    auto capabilities = caps::KernelCaps::Probe(required);
    if (!capabilities) return std::unexpected(capabilities.error());
    abi::IoUringParams params{};
    params.flags = ring::BuildSingleIssuerFlags(mode, required.setup_flags);
    auto backend = KernelRing::CreateWithParams(entries, params);
    if (!backend) return std::unexpected(backend.error());
    auto arena = ArenaStorage::Create();
    if (!arena) return std::unexpected(arena.error());
    return Result<BasicProactor>{std::in_place, std::move(*backend), std::move(*arena),
                                 ProactorConfig{.entries = entries, .geometry = mode}};
  }
  [[nodiscard]] std::span<const ring::ReapedCqe> CurrentCompletions() const noexcept {
    return in_callback_dispatch_ ? current_completions_ : std::span<const ring::ReapedCqe>{};
  }
  [[nodiscard]] const ring::ReapedCqe* Extended(const Delivery& delivery) const noexcept {
    if (!in_callback_dispatch_) return nullptr;
    const auto first = reinterpret_cast<std::uintptr_t>(current_deliveries_.data());
    const auto address = reinterpret_cast<std::uintptr_t>(&delivery);
    const auto offset = address - first;
    static_assert(sizeof(Delivery) == 32);
    if (address < first || offset >= current_deliveries_.size_bytes() || !uarch::PowerOfTwo<5>::is_multiple_of(offset))
      return nullptr;
    return &current_completions_[uarch::PowerOfTwo<5>::div(offset)];
  }
  [[nodiscard]] SubsystemHandle<BasicProactor> Handle(std::uint8_t id) noexcept { return {*this, id}; }
  template <class Dispatcher>
  void BindDispatcher(const Dispatcher& dispatcher) noexcept {
    state_->routable = {};
    for (std::uint16_t id = 1; id < 255; ++id) {
      if (dispatcher.CanRoute(static_cast<std::uint8_t>(id))) SetMask(state_->routable, static_cast<std::uint8_t>(id));
    }
    state_->restrict_routable = true;
  }
  template <SubsystemsEnum E>
  [[nodiscard]] SubsystemHandle<BasicProactor> Handle(E id) noexcept {
    return Handle(static_cast<std::uint8_t>(id));
  }
  [[nodiscard]] OperationKey KeyFor(UserDataToken token) const noexcept { return {token, instance_}; }
  template <SubsystemsEnum E, ops::OpDescriptor Op>
    requires requires(BasicProactor& engine, const Op& op) { engine.Arm(std::uint8_t{1}, op); }
  [[nodiscard]] Result<UserDataToken> Arm(E id, const Op& op) noexcept {
    return Arm(static_cast<std::uint8_t>(id), op);
  }
  template <SubsystemsEnum E, ops::OpDescriptor Op>
    requires requires(BasicProactor& engine, const Op& op) { engine.ArmOneShot(std::uint8_t{1}, op); }
  [[nodiscard]] Result<UserDataToken> ArmOneShot(E id, const Op& op) noexcept {
    return ArmOneShot(static_cast<std::uint8_t>(id), op);
  }
  template <SubsystemsEnum E, ops::OpDescriptor Op>
    requires requires(BasicProactor& engine, const Op& op) { engine.ArmMultishot(std::uint8_t{1}, op); }
  [[nodiscard]] Result<UserDataToken> ArmMultishot(E id, const Op& op) noexcept {
    return ArmMultishot(static_cast<std::uint8_t>(id), op);
  }
  template <SubsystemsEnum E, ops::OpDescriptor Op>
    requires requires(BasicProactor& engine, const Op& op) { engine.ArmZeroCopy(std::uint8_t{1}, op); }
  [[nodiscard]] Result<UserDataToken> ArmZeroCopy(E id, const Op& op) noexcept {
    return ArmZeroCopy(static_cast<std::uint8_t>(id), op);
  }
  template <SubsystemsEnum E, ops::OpDescriptor Op>
    requires requires(BasicProactor& engine, const Op& op) { engine.Arm128(std::uint8_t{1}, op); }
  [[nodiscard]] Result<UserDataToken> Arm128(E id, const Op& op) noexcept {
    return Arm128(static_cast<std::uint8_t>(id), op);
  }
  template <SubsystemsEnum E, ops::OpDescriptor... Ops>
  [[nodiscard]] Result<UserDataToken> ArmChain(E id, const Ops&... ops) noexcept {
    return ArmChain(static_cast<std::uint8_t>(id), ops...);
  }
  template <ops::OpDescriptor Op>
  [[nodiscard]] Result<OperationKey> ArmKey(std::uint8_t id, const Op& op) noexcept {
    auto token = Arm(id, op);
    if (!token) return std::unexpected(token.error());
    return KeyFor(*token);
  }
  template <ops::OpDescriptor... Ops>
  [[nodiscard]] Result<OperationKey> ArmChainKey(std::uint8_t id, const Ops&... ops) noexcept {
    auto token = ArmChain(id, ops...);
    if (!token) return std::unexpected(token.error());
    return KeyFor(*token);
  }
  template <SubsystemsEnum E, ops::OpDescriptor Op>
  [[nodiscard]] Result<OperationKey> ArmKey(E id, const Op& op) noexcept {
    return ArmKey(static_cast<std::uint8_t>(id), op);
  }
  template <SubsystemsEnum E, ops::OpDescriptor... Ops>
  [[nodiscard]] Result<OperationKey> ArmChainKey(E id, const Ops&... ops) noexcept {
    return ArmChainKey(static_cast<std::uint8_t>(id), ops...);
  }
  template <SubsystemsEnum E>
  [[nodiscard]] Result<void> QuiesceSubsystem(E id) noexcept {
    return QuiesceSubsystem(static_cast<std::uint8_t>(id));
  }
  [[nodiscard]] RingBackend& Backend() noexcept { return ring_; }
  [[nodiscard]] resources::ResourceRegistry& Resources() noexcept { return state_->resources; }
  [[nodiscard]] std::uint64_t Instance() const noexcept { return instance_; }
  [[nodiscard]] std::size_t InFlight() const noexcept { return in_flight_; }
  [[nodiscard]] std::size_t DeferredCount() const noexcept { return state_->deferred.Size(); }
  [[nodiscard]] DrainStage Stage() const noexcept { return drain_.Stage(); }
  [[nodiscard]] static constexpr UserDataToken InternalCancelToken(std::uint64_t instance) noexcept {
    auto tag = instance + 0x9e3779b97f4a7c15ULL;
    tag = (tag ^ (tag >> 30)) * 0xbf58476d1ce4e5b9ULL;
    tag = (tag ^ (tag >> 27)) * 0x94d049bb133111ebULL;
    return MakeToken(0, 0, 0, (static_cast<std::uint32_t>(tag ^ (tag >> 31))) | 0x80000000U);
  }
  [[nodiscard]] UserDataToken InternalCancelToken() const noexcept { return MakeToken(0, 0, 0, cancel_tag_); }
  [[nodiscard]] bool Contains(UserDataToken token) noexcept { return Intent(token) != nullptr; }
  template <ops::OpDescriptor Op>
  [[nodiscard]] Result<UserDataToken> Arm(std::uint8_t subsystem, const Op& op) noexcept {
    static_assert(!Op::kUntracked, "Proactor user operations require terminal CQEs");
    if (InvalidMultishot(op)) return std::unexpected(UringErrorCode::kInvalid);
    if constexpr (Op::kRequiresCqe32) {
      if (ring_.CqMode() == CqRingMode::kCq16) return std::unexpected(UringErrorCode::kNotSupported);
    }
    const std::array<std::uint8_t, 4> widths{static_cast<std::uint8_t>(Op::kSqeSlots), 0, 0, 0};
    return StageIntent(subsystem, Op::kKind, 1, widths, {static_cast<std::uint8_t>(Op::kOpcode), 0, 0, 0},
                       [&](std::uint8_t, auto& destination) noexcept { EncodeTyped(op, destination); });
  }
  template <ops::OpDescriptor Op>
    requires(Op::kKind == OpKind::kOneShot)
  [[nodiscard]] Result<UserDataToken> ArmOneShot(std::uint8_t id, const Op& op) noexcept {
    return Arm(id, op);
  }
  template <ops::OpDescriptor Op>
    requires(Op::kKind == OpKind::kMultishot)
  [[nodiscard]] Result<UserDataToken> ArmMultishot(std::uint8_t id, const Op& op) noexcept {
    return Arm(id, op);
  }
  template <ops::OpDescriptor Op>
    requires(Op::kKind == OpKind::kZeroCopy)
  [[nodiscard]] Result<UserDataToken> ArmZeroCopy(std::uint8_t id, const Op& op) noexcept {
    return Arm(id, op);
  }
  template <ops::OpDescriptor Op>
    requires(Op::kSqeSlots == 2)
  [[nodiscard]] Result<UserDataToken> Arm128(std::uint8_t id, const Op& op) noexcept {
    return Arm(id, op);
  }
  template <ops::OpDescriptor... Ops>
  [[nodiscard]] Result<UserDataToken> ArmChain(std::uint8_t id, const Ops&... ops) noexcept {
    if ((InvalidMultishot(ops) || ...)) return std::unexpected(UringErrorCode::kInvalid);
    using Shape = ChainShape<Ops...>;
    if constexpr ((Ops::kRequiresCqe32 || ...)) {
      if (ring_.CqMode() == CqRingMode::kCq16) return std::unexpected(UringErrorCode::kNotSupported);
    }
    std::array<std::uint8_t, 4> widths{};
    for (std::size_t i = 0; i < Shape::kMemberCount; ++i) widths[i] = Shape::kMemberSlots[i];
    return StageIntent(id, OpKind::kChain, static_cast<std::uint8_t>(Shape::kMemberCount), widths,
                       {static_cast<std::uint8_t>(Ops::kOpcode)...}, [&](std::uint8_t member, auto& destination) noexcept {
                         std::uint8_t index = 0;
                         auto encode = [&]<class Op>(const Op& op) noexcept {
                           static_assert(!Op::kUntracked);
                           if (index++ == member) EncodeTyped(op, destination);
                         };
                         (encode(ops), ...);
                       });
  }

  [[nodiscard]] Result<void> Cancel(UserDataToken token) noexcept {
    if (!Intent(token)) return std::unexpected(UringErrorCode::kInvalidToken);
    if (state_->cancellations.Contains(Slot(token)) || state_->failed.Contains(Slot(token))) return {};
    if (this->config_.mode.UsesIoPoll() && !state_->deferred.Contains(Slot(token)))
      return std::unexpected(UringErrorCode::kInvalid);
    if (!state_->slab.RequestCancel(Local(token))) return std::unexpected(UringErrorCode::kInvalidToken);
    const auto state = State(*state_->slab.Header(Local(token)));
    if (state == OpState::kDeferred || state == OpState::kReserved) {
      if (state_->deferred.Contains(Slot(token)) && !state_->deferred.Remove(Slot(token)))
        sys::Panic("deferred removal failed");
      ReleaseDeferred(*Intent(token));
      Intent(token)->next_failure = 0;
      if (!state_->slab.Arm(Local(token)) || !state_->failed.TryEnqueue(Slot(token)))
        sys::Panic("unsubmitted cancellation delivery failed");
    } else if ((state == OpState::kArmed || state == OpState::kAwaitNotif) && !state_->cancellations.Contains(Slot(token))) {
      if (!state_->cancellations.TryEnqueue(Slot(token))) sys::Panic("cancel capacity mismatch");
    }
    return {};
  }
  [[nodiscard]] Result<void> Cancel(OperationKey key) noexcept {
    if (key.ring_instance != instance_) return std::unexpected(UringErrorCode::kInvalidToken);
    return Cancel(key.token);
  }
  [[nodiscard]] Result<void> QuiesceSubsystem(std::uint8_t id) noexcept;
  [[nodiscard]] Result<void> BeginDrain() noexcept { return drain_.BeginDrain(); }
  template <class Dispatcher>
  [[nodiscard]] Result<void> DrainBlocking(Dispatcher& dispatcher, std::size_t max_drives = 1024) noexcept;
  [[nodiscard]] Result<void> Close() noexcept {
    if (driving_) return std::unexpected(UringErrorCode::kReentrantDrive);
    auto result = drain_.Close();
    if (!result) return result;
    if constexpr (std::same_as<RingBackend, KernelRing>) ring_ = KernelRing{};
    return {};
  }
  template <class Dispatcher>
  [[nodiscard]] Result<std::size_t> Drive(DriveMode mode, Dispatcher& dispatcher, detail::LoopRequest request = {}) noexcept;
};
using Proactor = BasicProactor<ring::KernelRing>;
using ScriptedProactor = BasicProactor<ring::ScriptedRing>;
static_assert(sizeof(Proactor) <= 8192);
// ScriptedRing embeds its fake rings, independently of the mapped operation tables.
static_assert(sizeof(ring::ScriptedRing) > 4096 || sizeof(ScriptedProactor) <= 8192);
static_assert(uarch::NoPadding<SubsystemHandle<Proactor>> && uarch::GprPair<SubsystemHandle<Proactor>>);
}  // namespace uring

#include <uring/core/proactor_loops.hpp>
