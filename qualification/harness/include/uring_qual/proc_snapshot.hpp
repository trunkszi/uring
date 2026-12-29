#pragma once
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <expected>
#include <string_view>
#include <system_error>
#include <uring/sys/unique_fd.hpp>

namespace uring::qual {
/** Resources held by this process. Compare two snapshots taken at quiescent points to detect a leak. */
struct ProcSnapshot {
  std::uint64_t fds, ring_fds, maps, ring_maps, rss_kib, locked_kib, pinned_kib;
};

namespace detail {
inline constexpr std::string_view kRingInode = "anon_inode:[io_uring]";

[[nodiscard]] inline std::unexpected<std::errc> LastError() noexcept { return std::unexpected(static_cast<std::errc>(errno)); }

template <class Visit>
[[nodiscard]] std::expected<void, std::errc> ForEachLine(const char* path, Visit&& visit) noexcept {
  const auto file = sys::UniqueFd::Adopt(::open(path, O_RDONLY | O_CLOEXEC));
  if (!file) return LastError();
  std::array<char, 8192> buffer;
  std::size_t held = 0;
  while (true) {
    const auto got = ::read(file->get(), buffer.data() + held, buffer.size() - held);
    if (got < 0 && errno == EINTR) continue;
    if (got < 0) return LastError();
    if (got == 0) return {};
    std::string_view text(buffer.data(), held + static_cast<std::size_t>(got));
    for (auto end = text.find('\n'); end != text.npos; end = text.find('\n')) {
      visit(text.substr(0, end));
      text.remove_prefix(end + 1);
    }
    held = text.size();
    // A full buffer without a newline would make the next read return zero and look like end of file.
    if (held == buffer.size()) return std::unexpected(std::errc::value_too_large);
    std::memmove(buffer.data(), text.data(), held);
  }
}

[[nodiscard]] inline std::expected<void, std::errc> CountDescriptors(ProcSnapshot& out) noexcept {
  const auto directory = sys::UniqueFd::Adopt(::open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (!directory) return LastError();
  alignas(dirent64) std::array<char, 4096> entries;
  while (true) {
    const auto got = ::getdents64(directory->get(), entries.data(), entries.size());
    if (got < 0) return LastError();
    if (got == 0) return {};
    for (std::size_t offset = 0; offset < static_cast<std::size_t>(got);) {
      std::uint16_t length;
      std::memcpy(&length, entries.data() + offset + offsetof(dirent64, d_reclen), sizeof(length));
      const std::string_view name(entries.data() + offset + offsetof(dirent64, d_name));
      offset += length;
      int fd = -1;
      std::from_chars(name.data(), name.data() + name.size(), fd);
      if (fd < 0 || fd == directory->get()) continue;
      std::array<char, 64> target;
      const auto size = ::readlinkat(directory->get(), name.data(), target.data(), target.size());
      if (size < 0) return LastError();
      ++out.fds;
      out.ring_fds += std::string_view(target.data(), static_cast<std::size_t>(size)) == kRingInode;
    }
  }
}
}  // namespace detail

/** Allocates nothing, so taking a snapshot changes neither the maps it counts nor an allocation gate. */
[[nodiscard]] inline std::expected<ProcSnapshot, std::errc> CaptureProcSnapshot() noexcept {
  ProcSnapshot out{};
  if (const auto counted = detail::CountDescriptors(out); !counted) return std::unexpected(counted.error());
  const auto maps = detail::ForEachLine("/proc/self/maps", [&](std::string_view line) noexcept {
    ++out.maps;
    out.ring_maps += line.ends_with(detail::kRingInode);
  });
  if (!maps) return std::unexpected(maps.error());
  unsigned fields = 0;
  const auto status = detail::ForEachLine("/proc/self/status", [&](std::string_view line) noexcept {
    const auto read = [&](std::string_view key, std::uint64_t& value) noexcept {
      if (!line.starts_with(key)) return;
      const auto digits = line.find_first_of("0123456789", key.size());
      if (digits == line.npos) return;
      const auto text = line.substr(digits);
      fields += std::from_chars(text.data(), text.data() + text.size(), value).ec == std::errc{};
    };
    read("VmRSS:", out.rss_kib);
    read("VmLck:", out.locked_kib);
    read("VmPin:", out.pinned_kib);
  });
  if (!status) return std::unexpected(status.error());
  // A missing field must not read as "no pages locked".
  if (fields != 3) return std::unexpected(std::errc::bad_message);
  return out;
}
}  // namespace uring::qual
