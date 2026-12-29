// Deterministic fault-injection probe executed under LD_PRELOAD=liburing_fault_inject.so.
// Never invokes execve (the seccomp filter survives execve while the SIGSYS handler does not).
#pragma once

#include <fcntl.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string_view>
#include <uring/caps/kernel_caps.hpp>
#include <uring/core/proactor.hpp>
#include <uring/ops/core.hpp>
#include <uring/resources/fixed_file_table.hpp>
#include <uring/resources/provided_buffer_ring.hpp>
#include <uring/ring/ring.hpp>
#include <uring/sys/unique_fd.hpp>
#include <uring_qual/proc_snapshot.hpp>

namespace uring::qual::stress {

inline int RunFaultProbe(std::string_view target_op, std::uint32_t cycles) noexcept {
  const auto before = CaptureProcSnapshot();
  if (!before) {
    std::fprintf(stderr, "fault_probe: baseline snapshot failed\n");
    return 1;
  }

  std::uint64_t setup_errors = 0;
  std::uint64_t register_errors = 0;
  std::uint64_t enter_errors = 0;
  std::uint64_t completed_cycles = 0;
  std::array<std::byte, 4U * 64U> pbuf_backing{};

  for (std::uint32_t c = 0; c < cycles; ++c) {
    if (target_op == "io_uring_setup" || target_op == "mmap") {
      auto ring = uring::KernelRing::Create(8U);
      if (!ring) {
        ++setup_errors;
        continue;
      }
      auto pbuf = uring::resources::ProvidedBufferRing::CreateKernelMapped(*ring, 4U, 64U, 1U, pbuf_backing);
      if (!pbuf) {
        ++register_errors;
      } else {
        if (!pbuf->Unregister()) {
          // Retry once if an injected register error ever landed on cleanup.
          static_cast<void>(pbuf->Unregister());
        }
      }
      ++completed_cycles;
      continue;
    }

    if (target_op == "io_uring_register") {
      // Probe path exercises kRegisterProbe + kRegisterQuery with clean fd unwind.
      if (auto caps = uring::caps::KernelCaps::Probe(uring::caps::RequiredCaps{}); !caps) {
        ++register_errors;
      }
      auto ring = uring::KernelRing::Create(8U);
      if (!ring) {
        ++setup_errors;
        continue;
      }
      uring::resources::FixedFileTable<64U> files;
      if (auto reg = files.RegisterSparseFiles(*ring, 64U); !reg) {
        ++register_errors;
      } else {
        const int raw_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (auto efd = uring::sys::UniqueFd::Adopt(raw_efd); efd) {
          const std::array<std::int32_t, 1> fds{efd->get()};
          if (!files.UpdateFiles(*ring, 0U, fds)) ++register_errors;
        }
        if (!files.UnregisterFiles(*ring)) {
          ++register_errors;
          static_cast<void>(files.UnregisterFiles(*ring));
        }
      }
      auto pbuf = uring::resources::ProvidedBufferRing::CreateKernelMapped(*ring, 4U, 64U, 1U, pbuf_backing);
      if (!pbuf) {
        ++register_errors;
      } else {
        if (!pbuf->Unregister()) {
          ++register_errors;
          // Single-shot injector fails only call_index; immediate retry avoids destructor panic.
          if (!pbuf->Unregister()) {
            std::fprintf(stderr, "fault_probe: pbuf unregister retry failed\n");
            return 1;
          }
        }
      }
      ++completed_cycles;
      continue;
    }

    if (target_op == "io_uring_enter") {
      auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
      if (!proactor) {
        ++setup_errors;
        continue;
      }
      std::uint32_t done = 0;
      auto disp = uring::MakeFnDispatcher([&](const uring::Delivery&) noexcept { ++done; });
      if (auto tok = proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop()); tok) {
        for (int attempt = 0; attempt < 8 && done == 0; ++attempt) {
          auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
          if (!drove) ++enter_errors;
        }
      }
      if (proactor->InFlight() != 0U) {
        static_cast<void>(proactor->DrainBlocking(disp, 64U));
      }
      static_cast<void>(proactor->Shutdown());
      ++completed_cycles;
      continue;
    }

    std::fprintf(stderr, "fault_probe: unsupported target-op\n");
    return 1;
  }

  const auto after = CaptureProcSnapshot();
  if (!after) {
    std::fprintf(stderr, "fault_probe: post snapshot failed\n");
    return 1;
  }
  const std::int64_t fd_delta = static_cast<std::int64_t>(after->fds) - static_cast<std::int64_t>(before->fds);
  const std::int64_t ring_fd_delta = static_cast<std::int64_t>(after->ring_fds) - static_cast<std::int64_t>(before->ring_fds);
  const std::int64_t map_delta = static_cast<std::int64_t>(after->maps) - static_cast<std::int64_t>(before->maps);
  const std::int64_t ring_map_delta =
      static_cast<std::int64_t>(after->ring_maps) - static_cast<std::int64_t>(before->ring_maps);
  const bool leaked = (fd_delta != 0) || (ring_fd_delta != 0) || (map_delta != 0) || (ring_map_delta != 0);

  std::printf(
      "{\"fault_probe\":true,\"target_op\":\"%.*s\",\"cycles\":%u,\"completed_cycles\":%llu,"
      "\"setup_errors\":%llu,\"register_errors\":%llu,\"enter_errors\":%llu,"
      "\"fd_delta\":%lld,\"ring_fd_delta\":%lld,\"map_delta\":%lld,\"ring_map_delta\":%lld,\"leaked\":%s}\n",
      static_cast<int>(target_op.size()), target_op.data(), cycles, static_cast<unsigned long long>(completed_cycles),
      static_cast<unsigned long long>(setup_errors), static_cast<unsigned long long>(register_errors),
      static_cast<unsigned long long>(enter_errors), static_cast<long long>(fd_delta), static_cast<long long>(ring_fd_delta),
      static_cast<long long>(map_delta), static_cast<long long>(ring_map_delta), leaked ? "true" : "false");
  std::fflush(stdout);
  return leaked ? 1 : 0;
}

}  // namespace uring::qual::stress
