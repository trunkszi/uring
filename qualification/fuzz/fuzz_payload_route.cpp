// libFuzzer target: reflection EncodePayload/DecodePayload bijection and rejection boundaries,
// plus RouteDispatcher / StaticDispatcher / SingleDispatcher / FnDispatcher / DynamicDispatcher.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <uring/core/completion.hpp>
#include <uring/core/dispatcher.hpp>
#include <uring/core/payload_codec.hpp>
#include <uring/core/route_dispatcher.hpp>
#include <uring/core/user_data_token.hpp>

namespace {

[[noreturn]] void Fail(const char* msg) noexcept {
  std::fprintf(stderr, "fuzz_payload_route invariant violated: %s\n", msg);
  std::abort();
}

enum class SparseKind : std::uint8_t {
  kRead = 1,
  kWrite = 4,
  kCancel = 9,
  kClose = 42,
};

struct PackedRequest {
  bool urgent;
  SparseKind kind;
  std::uint8_t lane;
  std::uint16_t tag;
  std::uint16_t aux;
  constexpr bool operator==(const PackedRequest&) const noexcept = default;
};

static_assert(uring::PayloadEncodable<bool>);
static_assert(uring::PayloadEncodable<SparseKind>);
static_assert(uring::PayloadEncodable<PackedRequest>);
static_assert(uring::PayloadBits<PackedRequest>() == 56);

enum class FuzzRoute : std::uint8_t {
  kNet = 1,
  kDisk = 5,
  kTimer = 17,
  kControl = 200,
};
static_assert(uring::SubsystemsEnum<FuzzRoute>);

template <std::uint8_t Id>
struct CountingSubsystem {
  static constexpr std::uint8_t kSubsystemId = Id;
  static consteval uring::caps::RequiredCaps RequiredCaps() noexcept { return {}; }
  std::size_t deliveries{0};
  std::uint64_t checksum{0};
  void OnCompletions(std::span<const uring::Delivery> batch) noexcept {
    deliveries += batch.size();
    for (const auto& d : batch) {
      if (uring::Subsystem(d.completion.token) != Id) Fail("dispatcher delivered wrong subsystem");
      checksum ^= d.completion.token.raw() + static_cast<std::uint64_t>(static_cast<std::uint32_t>(d.completion.result));
    }
  }
};

void FuzzPayloads(const std::uint8_t* data, std::size_t size) noexcept {
  std::uint64_t raw = 0;
  const std::size_t take = size < sizeof(raw) ? size : sizeof(raw);
  std::memcpy(&raw, data, take);

  const auto op_payload = uring::OperationPayload::New(raw);
  if (raw <= uring::OperationPayload::kMaxRaw) {
    if (!op_payload || op_payload->Raw() != raw) Fail("OperationPayload::New rejected valid raw");
  } else if (op_payload.has_value()) {
    Fail("OperationPayload::New accepted >56-bit raw");
  }

  if (const auto decoded = uring::DecodePayload<bool>(raw); decoded) {
    if (uring::EncodePayload(*decoded) != raw) Fail("bool payload bijection broken");
  } else if (raw <= 1U) {
    Fail("bool payload rejected 0/1");
  }

  if (const auto decoded = uring::DecodePayload<SparseKind>(raw); decoded) {
    if (uring::EncodePayload(*decoded) != raw) Fail("SparseKind payload bijection broken");
    if (*decoded != SparseKind::kRead && *decoded != SparseKind::kWrite && *decoded != SparseKind::kCancel &&
        *decoded != SparseKind::kClose) {
      Fail("SparseKind decoded illegal enumerator");
    }
  }

  if (const auto decoded = uring::DecodePayload<PackedRequest>(raw); decoded) {
    if ((raw >> 56U) != 0U) Fail("PackedRequest accepted high bits above 56");
    if (uring::EncodePayload(*decoded) != raw) Fail("PackedRequest payload bijection broken");
  }

  constexpr std::array kKinds = {SparseKind::kRead, SparseKind::kWrite, SparseKind::kCancel, SparseKind::kClose};
  const PackedRequest valid{
      .urgent = (data[0] & 1U) != 0U,
      .kind = kKinds[data[0] % kKinds.size()],
      .lane = size > 1 ? data[1] : std::uint8_t{0},
      .tag = static_cast<std::uint16_t>(raw & 0xffffU),
      .aux = static_cast<std::uint16_t>((raw >> 16U) & 0xffffU),
  };
  const auto encoded = uring::EncodePayload(valid);
  const auto round = uring::DecodePayload<PackedRequest>(encoded);
  if (!round || *round != valid) Fail("valid PackedRequest encode/decode mismatch");
}

void FuzzDispatchers(const std::uint8_t* data, std::size_t size) noexcept {
  constexpr std::size_t kMaxBatch = 24;
  std::array<uring::Delivery, kMaxBatch> batch{};
  std::size_t count = 0;
  for (std::size_t pos = 0; pos + 4 <= size && count < kMaxBatch; pos += 4) {
    const std::uint8_t sub = data[pos];
    const std::uint32_t slot = 1U + (data[pos + 1] & 63U);
    const std::uint8_t member = data[pos + 2] & 3U;
    const std::int32_t res = static_cast<std::int8_t>(data[pos + 3]);
    const auto tok = uring::MakeToken(slot, member, sub, static_cast<std::uint32_t>(pos + 1U));
    batch[count++] = uring::Delivery{.key = {tok, 1ULL}, .completion = {tok, res, 0U}};
  }
  if (count == 0) return;
  const std::span<const uring::Delivery> span(batch.data(), count);

  std::size_t expected_routed = 0;
  std::size_t expected_unrouted = 0;
  for (const auto& d : span) {
    const auto id = uring::Subsystem(d.completion.token);
    if (id == 1 || id == 5 || id == 17 || id == 200)
      ++expected_routed;
    else
      ++expected_unrouted;
  }

  // 1. RouteDispatcher
  std::size_t route_hits = 0;
  auto router =
      uring::MakeRouteDispatcher<FuzzRoute>(route_hits, [](FuzzRoute, std::size_t& hits, const uring::Delivery&) { ++hits; });
  const auto route_res = router.DispatchBatch(span);
  if (router.UnroutedCount() != expected_unrouted || route_hits != expected_routed) Fail("RouteDispatcher counts mismatch");
  if ((expected_unrouted == 0) != route_res.has_value()) Fail("RouteDispatcher error status mismatch");

  // 2. StaticDispatcher
  CountingSubsystem<1> s1;
  CountingSubsystem<5> s5;
  CountingSubsystem<17> s17;
  CountingSubsystem<200> s200;
  uring::StaticDispatcher static_disp(s1, s5, s17, s200);
  const auto static_res = static_disp.DispatchBatch(span);
  if (static_disp.UnroutedCount() != expected_unrouted ||
      (s1.deliveries + s5.deliveries + s17.deliveries + s200.deliveries) != expected_routed) {
    Fail("StaticDispatcher counts mismatch");
  }
  if ((expected_unrouted == 0) != static_res.has_value()) Fail("StaticDispatcher error status mismatch");

  // 3. SingleDispatcher
  CountingSubsystem<1> single_sub;
  uring::SingleDispatcher single_disp(single_sub);
  static_cast<void>(single_disp.DispatchBatch(span));
  if (single_sub.deliveries + single_disp.UnroutedCount() != count) Fail("SingleDispatcher total mismatch");

  // 4. FnDispatcher
  std::size_t fn_hits = 0;
  auto fn_disp = uring::MakeFnDispatcher([&](const uring::Delivery&) noexcept { ++fn_hits; });
  static_cast<void>(fn_disp.DispatchBatch(span));
  if (fn_hits + fn_disp.UnroutedCount() != count) Fail("FnDispatcher total mismatch");

  // 5. DynamicDispatcher register/dispatch/detach
  uring::DynamicDispatcher dyn;
  if (dyn.Register({0, {}, {}}).has_value() || dyn.Register({255, {}, {}}).has_value()) {
    Fail("DynamicDispatcher accepted reserved subsystem ID");
  }
  std::size_t dyn_hits = 0;
  const auto dyn_cb = uring::CompletionDelegate::from_raw(
      [](void* ctx, std::span<const uring::Delivery> sub_batch) noexcept {
        *static_cast<std::size_t*>(ctx) += sub_batch.size();
      },
      &dyn_hits);
  for (std::uint8_t id : {std::uint8_t{1}, std::uint8_t{5}, std::uint8_t{17}, std::uint8_t{200}}) {
    const uring::SubsystemDescriptor desc{.subsystem_id = id, .required_caps = {}, .completion = dyn_cb};
    if (!dyn.Register(desc)) Fail("DynamicDispatcher failed valid register");
    if (dyn.Register(desc).has_value()) Fail("DynamicDispatcher accepted duplicate register");
  }
  const auto dyn_res = dyn.DispatchBatch(span);
  if (dyn_hits != expected_routed || dyn.UnroutedCount() != expected_unrouted ||
      (expected_unrouted == 0) != dyn_res.has_value()) {
    Fail("DynamicDispatcher counts mismatch");
  }
  for (std::uint8_t id : {std::uint8_t{1}, std::uint8_t{5}, std::uint8_t{17}, std::uint8_t{200}}) {
    if (!dyn.Detach(id)) Fail("DynamicDispatcher failed valid detach");
    if (dyn.Detach(id).has_value()) Fail("DynamicDispatcher accepted double detach");
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size == 0) return 0;
  FuzzPayloads(data, size);
  FuzzDispatchers(data, size);
  return 0;
}
