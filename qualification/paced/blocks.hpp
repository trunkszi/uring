#pragma once
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "failure.hpp"
#include "scratch_file.hpp"

namespace uring::qual::paced {
inline constexpr std::uint32_t kBlockBytes = 4096;

/** A preallocated file whose every block names itself. */
class BlockFile {
 public:
  /** Writes the file to directory and flushes it to the device. */
  [[nodiscard]] static Outcome<BlockFile> Create(const std::string& directory) {
    auto file = ScratchFile::Create(directory);
    if (!file) return std::unexpected(file.error());
    std::vector<std::byte> batch(kBlocksPerWrite * kBlockBytes);
    for (std::uint64_t block = 0; block < kBlocks; block += kBlocksPerWrite) {
      for (std::uint64_t i = 0; i < kBlocksPerWrite; ++i) {
        const auto name = block + i;
        std::byte* const at = batch.data() + i * kBlockBytes;
        std::memcpy(at, &name, sizeof(name));
        std::memcpy(at + kBlockBytes - sizeof(name), &name, sizeof(name));
      }
      const auto written = ::write(file->Fd(), batch.data(), batch.size());
      if (written < 0) return FailErrno("write the block file");
      if (static_cast<std::size_t>(written) != batch.size()) return Fail("write the block file", ENOSPC);
    }
    if (::fsync(file->Fd()) != 0) return FailErrno("flush the block file");
    return BlockFile(*std::move(file));
  }

  /** Offset that operation op reads. Consecutive operations read distant blocks. */
  [[nodiscard]] static constexpr std::uint64_t Offset(std::uint64_t op) noexcept { return Block(op) * kBlockBytes; }

  /** Whether bytes are the complete block that operation op had to read. */
  [[nodiscard]] static bool Holds(std::uint64_t op, std::span<const std::byte> bytes) noexcept {
    const auto name = Block(op);
    return bytes.size() == kBlockBytes && std::memcmp(bytes.data(), &name, sizeof(name)) == 0 &&
           std::memcmp(bytes.last(sizeof(name)).data(), &name, sizeof(name)) == 0;
  }

  /** Opens the file while this value lives. */
  [[nodiscard]] const char* Path() const noexcept { return file_.Path(); }

 private:
  static constexpr std::uint64_t kBlocks = 1 << 14;
  static constexpr std::uint64_t kBlocksPerWrite = 256;

  explicit BlockFile(ScratchFile file) noexcept : file_(std::move(file)) {}
  // The odd stride visits every block of a power-of-two file.
  [[nodiscard]] static constexpr std::uint64_t Block(std::uint64_t op) noexcept {
    return op * 0x9E37'79B9'7F4A'7C15U % kBlocks;
  }

  ScratchFile file_;
};
}  // namespace uring::qual::paced
