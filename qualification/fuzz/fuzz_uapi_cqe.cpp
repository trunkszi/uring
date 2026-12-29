// libFuzzer target: malformed FlatCqe/flags/route/UserDataToken decoding, CqCursor reap oracle,
// RingMappings::Sizes, ProactorConfig::Validate, and kernel version parsing boundaries.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <string_view>
#include <uring/abi/uapi_io_uring.hpp>
#include <uring/caps/kernel_caps.hpp>
#include <uring/config/proactor_config.hpp>
#include <uring/core/completion.hpp>
#include <uring/core/op_header.hpp>
#include <uring/core/user_data_token.hpp>
#include <uring/error/uring_error.hpp>
#include <uring/ring/completion_queue.hpp>
#include <uring/sys/mmap_region.hpp>

namespace {

class ByteReader {
 public:
  ByteReader(const std::uint8_t* data, std::size_t size) noexcept : data_(data), size_(size) {}

  [[nodiscard]] bool Empty() const noexcept { return pos_ >= size_; }

  [[nodiscard]] std::uint8_t ReadU8() noexcept {
    if (pos_ >= size_) return 0;
    return data_[pos_++];
  }

  template <class T>
  [[nodiscard]] T ReadPod() noexcept {
    T out{};
    if (pos_ >= size_) return out;
    const std::size_t take = (size_ - pos_) < sizeof(T) ? (size_ - pos_) : sizeof(T);
    std::memcpy(&out, data_ + pos_, take);
    pos_ += take;
    return out;
  }

 private:
  const std::uint8_t* data_;
  std::size_t size_;
  std::size_t pos_{0};
};

[[noreturn]] void Fail(const char* msg) noexcept {
  std::fprintf(stderr, "fuzz_uapi_cqe invariant violated: %s\n", msg);
  std::abort();
}

void FuzzTokensAndErrors(ByteReader& reader) noexcept {
  const auto raw_token = reader.ReadPod<std::uint64_t>();
  const auto token = uring::UserDataToken::from_raw(raw_token);
  const auto rebuilt =
      uring::MakeToken(uring::Slot(token), uring::Member(token), uring::Subsystem(token), uring::Generation(token));
  if (rebuilt != token) Fail("UserDataToken round-trip mismatch");

  const auto flags = reader.ReadPod<std::uint32_t>();
  const auto cls = uring::ClassifyCqe(flags);
  if ((flags & uring::kCqeFlagNotif) != 0) {
    if (cls != uring::CqeClass::kNotification) Fail("ClassifyCqe NOTIF priority mismatch");
  } else if ((flags & uring::kCqeFlagMore) != 0) {
    if (cls != uring::CqeClass::kMore) Fail("ClassifyCqe MORE priority mismatch");
  } else if (cls != uring::CqeClass::kTerminal) {
    Fail("ClassifyCqe terminal mismatch");
  }

  const auto raw_sys = reader.ReadPod<std::int64_t>();
  const auto sys_res = uring::FromRawSyscall(raw_sys);
  const auto res = uring::ToResult(raw_sys);
  if (raw_sys < 0 && raw_sys >= -4095) {
    if (sys_res.has_value() || res.has_value()) Fail("negative errno should fail");
    static_cast<void>(uring::ErrorName(res.error()));
  } else {
    if (!sys_res.has_value() || !res.has_value() || *res != raw_sys) Fail("non-errno syscall should succeed");
  }
}

void FuzzCqReapOracle(ByteReader& reader) noexcept {
  const std::uint32_t ring_entries = 1U << (1U + (reader.ReadU8() % 5U));  // 2..32
  const std::uint32_t mask = ring_entries - 1U;
  const auto mode = static_cast<uring::CqRingMode>(reader.ReadU8() % 3U);
  const std::uint32_t base_head = reader.ReadPod<std::uint32_t>();
  const std::uint32_t pending = reader.ReadU8() % (ring_entries + 1U);
  const std::size_t batch_cap = 1U + (reader.ReadU8() % 32U);

  std::array<uring::abi::FlatCqe, 64> storage{};
  const std::uint32_t total_slots = (mode == uring::CqRingMode::kCq32) ? (ring_entries * 2U) : ring_entries;
  for (std::uint32_t i = 0; i < total_slots; ++i) {
    storage[i] = reader.ReadPod<uring::abi::FlatCqe>();
  }

  std::uint32_t head = base_head;
  std::uint32_t tail = base_head + pending;
  std::uint32_t overflow = reader.ReadPod<std::uint32_t>();
  std::uint32_t cq_flags = reader.ReadPod<std::uint32_t>();

  uring::ring::CqCursor cursor(&head, &tail, mask, ring_entries, &overflow, &cq_flags, storage.data(), mode);

  std::array<uring::ring::ReapedCqe, 32> out{};
  const std::size_t got = cursor.ReapBatch(std::span<uring::ring::ReapedCqe>(out.data(), batch_cap));

  // Independent oracle replay of CqCursor::ReapBatch.
  std::uint32_t ref_head = base_head;
  std::size_t ref_count = 0;
  while (ref_head != tail && ref_count < batch_cap) {
    const std::uint32_t idx = ref_head & mask;
    if (mode == uring::CqRingMode::kCq32) {
      const auto& raw = storage[idx * 2U];
      const auto& ext = storage[idx * 2U + 1U];
      ref_head += 1U;
      if ((raw.flags & uring::abi::kCqeSkip) != 0U) continue;
      if (ref_count >= got) Fail("missing CQE32 item");
      if (out[ref_count].completion.token.raw() != raw.user_data || out[ref_count].completion.result != raw.res ||
          out[ref_count].completion.flags != (raw.flags | uring::abi::kCqe32)) {
        Fail("CQE32 payload mismatch");
      }
      const std::uint64_t exp1 =
          static_cast<std::uint64_t>(static_cast<std::uint32_t>(ext.res)) | (static_cast<std::uint64_t>(ext.flags) << 32U);
      if (out[ref_count].extra[0] != ext.user_data || out[ref_count].extra[1] != exp1) Fail("CQE32 extra mismatch");
      ++ref_count;
    } else if (mode == uring::CqRingMode::kCqMixed) {
      const auto& raw = storage[idx];
      const bool is_32 = (raw.flags & uring::abi::kCqe32) != 0U;
      const std::uint32_t step = is_32 ? 2U : 1U;
      if (tail - ref_head < step) break;
      const auto& ext = storage[(idx + 1U) & mask];
      ref_head += step;
      if ((raw.flags & uring::abi::kCqeSkip) != 0U) continue;
      if (ref_count >= got) Fail("missing mixed CQE item");
      if (out[ref_count].completion.token.raw() != raw.user_data || out[ref_count].completion.result != raw.res ||
          out[ref_count].completion.flags != raw.flags) {
        Fail("mixed CQE payload mismatch");
      }
      if (is_32) {
        const std::uint64_t exp1 =
            static_cast<std::uint64_t>(static_cast<std::uint32_t>(ext.res)) | (static_cast<std::uint64_t>(ext.flags) << 32U);
        if (out[ref_count].extra[0] != ext.user_data || out[ref_count].extra[1] != exp1) Fail("mixed CQE32 extra mismatch");
      } else if (out[ref_count].extra[0] != 0 || out[ref_count].extra[1] != 0) {
        Fail("mixed CQE16 extra non-zero");
      }
      ++ref_count;
    } else {
      const auto& raw = storage[idx];
      ref_head += 1U;
      if ((raw.flags & uring::abi::kCqeSkip) != 0U) continue;
      if (ref_count >= got) Fail("missing CQE16 item");
      if (out[ref_count].completion.token.raw() != raw.user_data || out[ref_count].completion.result != raw.res ||
          out[ref_count].completion.flags != raw.flags) {
        Fail("CQE16 payload mismatch");
      }
      ++ref_count;
    }
  }
  if (got != ref_count || head != ref_head) Fail("CqCursor reap count/head mismatch");

  // Verify the Completion-only overload matches identically on a fresh cursor.
  std::uint32_t head2 = base_head;
  uring::ring::CqCursor cursor2(&head2, &tail, mask, ring_entries, &overflow, &cq_flags, storage.data(), mode);
  std::array<uring::Completion, 32> comp_out{};
  const std::size_t got2 = cursor2.ReapBatch(std::span<uring::Completion>(comp_out.data(), batch_cap));
  if (got2 != got || head2 != head) Fail("Completion ReapBatch overload diverged");
  for (std::size_t i = 0; i < got2; ++i) {
    if (comp_out[i].token != out[i].completion.token || comp_out[i].result != out[i].completion.result ||
        comp_out[i].flags != out[i].completion.flags) {
      Fail("Completion ReapBatch element diverged");
    }
  }
}

void FuzzParamsAndVersion(ByteReader& reader, const std::uint8_t* data, std::size_t size) noexcept {
  auto params = reader.ReadPod<uring::abi::IoUringParams>();
  const auto sizes = uring::sys::RingMappings::Sizes(params);
  if (sizes.has_value()) {
    if (params.sq_entries == 0 || params.cq_entries == 0 || (params.sq_entries & (params.sq_entries - 1U)) != 0 ||
        (params.cq_entries & (params.cq_entries - 1U)) != 0) {
      Fail("RingMappings::Sizes accepted non-power-of-two ring entries");
    }
  }

  uring::ProactorConfig cfg{};
  cfg.entries = reader.ReadPod<std::uint32_t>();
  if ((reader.ReadU8() & 1U) != 0U) cfg.cq_entries = reader.ReadPod<std::uint32_t>();
  cfg.mode.kind = static_cast<uring::ProactorModeKind>(reader.ReadU8() % 6U);
  cfg.geometry = static_cast<uring::RingMode>(reader.ReadU8() % 5U);
  cfg.setup_flags = reader.ReadPod<std::uint32_t>();
  cfg.enable_optimizations = (reader.ReadU8() & 1U) != 0U;
  static_cast<void>(cfg.Validate());

  const std::size_t ver_len = size < 32 ? size : 32;
  const std::string_view rel(reinterpret_cast<const char*>(data), ver_len);
  static_cast<void>(uring::caps::ParseKernelVersion(rel));
  static_cast<void>(uring::caps::CheckKernelRelease(rel));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size == 0) return 0;
  ByteReader reader(data, size);
  FuzzTokensAndErrors(reader);
  FuzzCqReapOracle(reader);
  FuzzParamsAndVersion(reader, data, size);
  return 0;
}
