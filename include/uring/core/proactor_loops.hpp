#pragma once
#include <uring/core/proactor.hpp>
namespace uring {
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
[[nodiscard]] Result<void> BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::Replay() noexcept {
  while (!state_->deferred.Empty()) {
    const auto slot = state_->deferred.Front();
    auto* intent = Intent(state_->active[slot]);
    auto* pack = intent ? DeferredPack(intent->deferred_slot) : nullptr;
    if (!pack) return std::unexpected(UringErrorCode::kProtocolViolation);
    auto result =
        Publish(state_->active[slot], pack->count, pack->widths, [&](std::uint8_t member, auto& destination) noexcept {
          if constexpr (std::same_as<std::remove_cvref_t<decltype(destination)>, abi::FlatSqe128>)
            destination = pack->images[member];
          else
            destination = pack->images[member].sqe;
        });
    if (!result) {
      if (result.error() == UringErrorCode::kSqRingFull) return {};
      if (!state_->deferred.PopFront() || !state_->slab.Arm(Local(intent->token)) || !state_->failed.TryEnqueue(slot))
        sys::Panic("failed deferred delivery queue corrupt");
      ReleaseDeferred(*intent);
      intent->next_failure = 0;
      return result;
    }
    ReleaseDeferred(*intent);
    const auto popped = state_->deferred.PopFront();
    if (popped != slot) sys::Panic("deferred FIFO corrupt");
  }
  return {};
}
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
[[nodiscard]] Result<std::uint32_t> BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::SyncCancel(
    UserDataToken token) noexcept {
  const auto published = ring_.Sq().FlushTail();
  auto submitted = ring_.Submit();
  if (!submitted) return std::unexpected(submitted.error());

  abi::IoUringSyncCancelReg cancel{
      .addr = token.raw(), .timeout = this->bounded_shutdown_ ? abi::KernelTimespec{0, 0} : abi::KernelTimespec{-1, -1}};
  auto result = state_->resources.SyncCancel(ring_, cancel);
  if (!result && result.error() == UringErrorCode::kNoEntry && this->config_.mode.UsesSqPoll())
    return std::unexpected(UringErrorCode::kAgain);
  if (!result && result.error() != UringErrorCode::kNoEntry &&
      !(this->bounded_shutdown_ &&
        (result.error() == UringErrorCode::kTimerExpired || result.error() == UringErrorCode::kTimedOut)))
    return std::unexpected(result.error());
  return this->config_.mode.UsesSqPoll() ? published : *submitted;
}
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
[[nodiscard]] Result<std::uint32_t>
BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::ProcessCancellations() noexcept {
  std::uint32_t submitted = 0;
  const auto budget = state_->cancellations.Size();
  for (std::uint32_t i = 0; i < budget && !state_->cancellations.Empty(); ++i) {
    const auto slot = state_->cancellations.Front();
    const auto token = state_->active[slot];
    if (token != kNullToken) {
      const auto* h = state_->slab.Header(Local(token));
      if (h && (State(*h) == OpState::kArmed || State(*h) == OpState::kAwaitNotif)) {
        auto* intent = Intent(token);
        for (auto& member = intent->next_cancel; member < intent->count; ++member) {
          const auto target = ring::WithChainMember(token, member);
          if (!NeedsCancel(*h, target)) continue;
          auto entry = ring_.Sq().TryReserve64();
          if (entry) {
            ops::PrepareAsyncCancel(target).Encode(**entry);
            (*entry)->user_data = InternalCancelToken().raw();
            ++internal_in_flight_;
          } else {
            // An unsubmitted token is invisible to the synchronous kernel cancellation path.
            auto result = SyncCancel(target);
            if (!result) return result;
            submitted += *result;
          }
        }
        intent->next_cancel = 0;
      }
    }
    const auto popped = state_->cancellations.PopFront();
    if (popped != slot) sys::Panic("cancel FIFO corrupt");
  }
  return submitted;
}
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
template <class Dispatcher>
[[nodiscard]] Result<void> BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::ApplyControls(
    Dispatcher& dispatcher) noexcept {
  Result<void> first{};
  const auto budget = state_->control_order.Size();
  for (std::uint32_t i = 0; i < budget; ++i) {
    const auto slot = state_->control_order.PopFront();
    const auto command = state_->controls.PopFront();
    if (!command) sys::Panic("control FIFO mismatch");
    auto apply = [&]() noexcept -> Result<void> {
      if (command->kind == ControlKind::kDetach) {
        const auto id = static_cast<std::uint8_t>(command->argument);
        if (state_->subsystem_in_flight[id] != 0) {
          RequeueControl(slot, *command);
          return {};
        }
        if constexpr (requires { dispatcher.Detach(id); }) {
          auto result = dispatcher.Detach(id);
          if (!result) return result;
          ClearMask(state_->stopped, id);
        }
        if constexpr (requires { dispatcher.CanRoute(id); })
          if (state_->restrict_routable && !dispatcher.CanRoute(id)) ClearMask(state_->routable, id);
      } else if (command->kind == ControlKind::kSyncCancel) {
        auto* intent = Intent(command->key.token);
        if (!intent) return std::unexpected(UringErrorCode::kInvalidToken);
        if (state_->deferred.Contains(Slot(command->key.token))) {
          auto result = Cancel(command->key.token);
          if (!result) return result;
        } else {
          if (!state_->slab.RequestCancel(Local(command->key.token))) return std::unexpected(UringErrorCode::kInvalidToken);
          for (auto& member = intent->next_cancel; member < intent->count; ++member) {
            const auto target = ring::WithChainMember(command->key.token, member);
            const auto* header = state_->slab.Header(Local(target));
            if (!NeedsCancel(*header, target)) continue;
            auto result = SyncCancel(target);
            if (!result) {
              RequeueControl(slot, *command);
              return std::unexpected(result.error());
            }
          }
          intent->next_cancel = 0;
        }
      } else {
        if (in_flight_ != 0 || internal_in_flight_ != 0) {
          RequeueControl(slot, *command);
          return {};
        }
        const auto entries = static_cast<std::uint32_t>(command->argument);
        if constexpr (requires { ring_.ResizeRings(entries); }) {
          auto result = ring_.ResizeRings(entries);
          if (!result) return result;
        } else {
          // A register-only resize invalidates mmap cursors; require a backend that rebuilds them.
          return std::unexpected(UringErrorCode::kNotSupported);
        }
      }
      return {};
    };
    auto result = apply();
    if (!result && (first || first.error() == UringErrorCode::kAgain)) first = result;
  }
  return first;
}
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
template <class Encoder>
[[nodiscard]] Result<UserDataToken> BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::StageIntent(
    std::uint8_t subsystem, OpKind kind, std::uint8_t count, const std::array<std::uint8_t, 4>& widths,
    const std::array<std::uint8_t, 4>& opcodes, Encoder&& encode) noexcept {
  if (subsystem == kInternalSubsystemId || subsystem == kMailboxSubsystemId) return std::unexpected(UringErrorCode::kInvalid);
  if (state_->restrict_routable && !MaskContains(state_->routable, subsystem)) return std::unexpected(UringErrorCode::kNoEntry);
  if (drain_.Stage() != DrainStage::kRunning || MaskContains(state_->stopped, subsystem))
    return std::unexpected(UringErrorCode::kShuttingDown);
  if (this->config_.mode.UsesIoPoll())
    for (std::uint8_t i = 0; i < count; ++i)
      if (!this->config_.mode.AdmitsOpcode(opcodes[i])) return std::unexpected(UringErrorCode::kInvalid);
  auto shape = ValidateShape(count, widths);
  if (!shape) return std::unexpected(shape.error());
  auto allocated = state_->slab.TryAllocate(kind, count);
  if (!allocated) return std::unexpected(UringErrorCode::kSlabExhausted);
  const auto token = MakeToken(Slot(*allocated), 0, subsystem, Generation(*allocated));
  auto& stored = *state_->slab.Get(*allocated);
  stored = {token, 0, count, subsystem, 0, 0};
  Result<void> published = std::unexpected(UringErrorCode::kSqRingFull);
  if (state_->deferred.Empty()) published = Publish(token, count, widths, encode);
  if (!published) {
    if (published.error() != UringErrorCode::kSqRingFull || state_->deferred_free == 0) {
      if (!state_->slab.CancelUnsubmitted(*allocated)) sys::Panic("unsubmitted rollback failed");
      return std::unexpected(published.error());
    }
    const auto deferred_slot = state_->deferred_free;
    state_->deferred_free = state_->deferred_next[deferred_slot];
    auto& pack = *DeferredPack(deferred_slot);
    pack.count = count;
    pack.widths = widths;
    for (std::uint8_t i = 0; i < count; ++i) {
      pack.images[i] = {};
      if (widths[i] == 2)
        encode(i, pack.images[i]);
      else
        encode(i, pack.images[i].sqe);
    }
    stored.deferred_slot = deferred_slot;
    if (!state_->slab.Defer(*allocated) || !state_->deferred.TryEnqueue(Slot(token))) sys::Panic("deferred capacity mismatch");
  }
  state_->SetActive(Slot(token), token);
  ++in_flight_;
  ++state_->subsystem_in_flight[subsystem];
  return token;
}
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
[[nodiscard]] Result<void> BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::QuiesceSubsystem(
    std::uint8_t id) noexcept {
  if (id == kInternalSubsystemId || id == kMailboxSubsystemId) return std::unexpected(UringErrorCode::kInvalid);
  SetMask(state_->stopped, id);
  Result<void> first{};
  state_->ForEachActive([&](UserDataToken token) noexcept {
    if (Subsystem(token) != id || (this->config_.mode.UsesIoPoll() && !state_->deferred.Contains(Slot(token)))) return;
    auto result = Cancel(token);
    if (!result && first) first = result;
  });
  return first;
}
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
template <class Dispatcher>
[[nodiscard]] Result<void> BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::DrainBlocking(
    Dispatcher& dispatcher, std::size_t max_drives) noexcept {
  if (driving_) return std::unexpected(UringErrorCode::kReentrantDrive);
  if (Stage() == DrainStage::kClosed) return {};
  auto begun = BeginDrain();
  if (!begun) return begun;
  for (std::size_t i = 0; i < max_drives && Stage() != DrainStage::kQuiescent; ++i) {
    auto drove = Drive(DriveMode::kPoll, dispatcher);
    if (!drove && drove.error() != UringErrorCode::kNoEntry && drove.error() != UringErrorCode::kAgain)
      return std::unexpected(drove.error());
  }
  if (Stage() != DrainStage::kQuiescent) return std::unexpected(UringErrorCode::kDrainTimeout);
  return Close();
}
template <class RingBackend, unsigned LogCapacity, unsigned LogDeferredCapacity>
template <class Dispatcher>
[[nodiscard]] Result<std::size_t> BasicProactor<RingBackend, LogCapacity, LogDeferredCapacity>::Drive(
    DriveMode mode, Dispatcher& dispatcher, detail::LoopRequest request) noexcept {
  if (driving_ || in_callback_dispatch_) return std::unexpected(UringErrorCode::kReentrantDrive);
  if (Stage() == DrainStage::kClosed) return std::size_t{0};
  if constexpr (requires { Dispatcher::kIsRouteDispatcher; }) {
    if constexpr (Dispatcher::kIsRouteDispatcher)
      if (!state_->restrict_routable) BindDispatcher(dispatcher);
  }
  struct Guard {
    bool& flag;
    explicit Guard(bool& value) noexcept : flag(value) { flag = true; }
    ~Guard() noexcept { flag = false; }
  } driving{driving_};
  std::optional<UringErrorCode> error;
  auto remember = [&](const auto& result) noexcept {
    if (!result && (!error || *error == UringErrorCode::kAgain)) error = result.error();
  };
  if (Stage() == DrainStage::kStopping) {
    drain_.StartDraining();
    state_->ForEachActive([&](UserDataToken token) noexcept {
      if (state_->slab.Header(Local(token))->template get<^^OpHeaderSpec::cancel_requested>()) return;
      if (this->config_.mode.UsesIoPoll() && !state_->deferred.Contains(Slot(token))) return;
      remember(Cancel(token));
    });
  }

  auto controls = ApplyControls(dispatcher);
  remember(controls);
  if (request.submit) remember(ProcessCancellations());
  auto replay = Replay();
  remember(replay);
  if (request.submit) {
    std::uint32_t minimum = 0;
    if (!error && state_->failed.Empty() && (in_flight_ != 0 || internal_in_flight_ != 0 || request.timeout)) {
      minimum = request.minimum;
      if (minimum == 0 && mode == DriveMode::kWait && in_flight_ != 0) minimum = 1;
      if (minimum && ring_.Cq().Available() >= minimum) minimum = 0;
    }
    auto submitted = detail::EnterConfigured(ring_, this->config_, minimum, request.timeout);
    remember(submitted);
  } else if ((ring_.Sq().Flags() & (abi::kSqTaskrun | abi::kSqCqOverflow)) != 0 ||
             (this->config_.mode.kind == ProactorModeKind::kIoPoll && in_flight_ != 0 && ring_.Cq().Available() == 0)) {
    auto polled = detail::PollKernelOnly(ring_);
    remember(polled);
  }
  std::array<ring::ReapedCqe, kBatch> completions{};
  const auto count = ring_.Cq().ReapBatch(std::span<ring::ReapedCqe>{completions});
  std::array<Delivery, kBatch> deliveries{};
  std::size_t accepted = 0;
  for (std::size_t i = 0; i < count; ++i) {
    if (i + 2 < count) state_->slab.Prefetch(completions[i + 2].completion.token);
    const auto token = completions[i].completion.token;
    if (token == InternalCancelToken()) {
      if (internal_in_flight_ != 0) --internal_in_flight_;
      continue;
    }
    if (!state_->slab.CompleteIf(
            Local(token), ClassifyCqe(completions[i].completion.flags),
            [&](const detail::SubmissionIntent& intent) noexcept { return intent.subsystem_id == Subsystem(token); }))
      continue;
    deliveries[accepted] = {{token, instance_}, completions[i].completion};
    completions[accepted++] = completions[i];
  }
  std::size_t synthetic = 0;
  while (accepted < kBatch && !state_->failed.Empty()) {
    ++synthetic;
    auto* intent = Intent(state_->active[state_->failed.Front()]);
    if (!intent) sys::Panic("failed deferred token missing");
    const auto token = ring::WithChainMember(intent->token, static_cast<std::uint8_t>(intent->next_failure++));
    completions[accepted] = {.completion = {token, -static_cast<std::int32_t>(UringErrorCode::kCanceled), 0}};
    if (!state_->slab.Complete(Local(token), CqeClass::kTerminal)) sys::Panic("synthetic terminal rejected");
    deliveries[accepted++] = {{token, instance_}, {token, -static_cast<std::int32_t>(UringErrorCode::kCanceled), 0}};
    if (intent->next_failure == intent->count) static_cast<void>(state_->failed.PopFront());
  }
  Result<void> dispatched{};
  if (accepted != 0) {
    current_completions_ = {completions.data(), accepted};
    current_deliveries_ = {deliveries.data(), accepted};
    Guard callbacks{in_callback_dispatch_};
    auto result = dispatcher.DispatchBatch(std::span<const Delivery>{deliveries.data(), accepted});
    if (!result) dispatched = std::unexpected(result.error());
  }
  current_completions_ = {};
  current_deliveries_ = {};
  for (std::size_t i = 0; i < accepted; ++i) {
    const auto token = deliveries[i].completion.token;
    const auto state = state_->slab.ReleasePin(Slot(token));
    if (state == OpState::kFree || state == OpState::kExhausted) RemoveActive(token);
  }
  remember(dispatched);

  replay = Replay();
  remember(replay);
  drain_.Observe(in_flight_ + internal_in_flight_, state_->deferred.Empty() && state_->cancellations.Empty() &&
                                                       state_->failed.Empty() && state_->controls.Empty());
  if (error) return std::unexpected(*error);
  return request.harvest_count ? count + synthetic : accepted;
}
}  // namespace uring
