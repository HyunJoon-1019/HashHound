#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace hh {

class Sha256 {
public:
    Sha256() noexcept;
    void update(const void* data, std::size_t length) noexcept;
    // 한 번만 호출한다. 결과는 소문자 16진수 64자.
    std::string finishHex() noexcept;

private:
    void compress(const std::uint8_t* block) noexcept;

    std::array<std::uint32_t, 8> state_;
    std::array<std::uint8_t, 64> buffer_{};
    std::size_t buffered_ = 0;
    std::uint64_t totalBytes_ = 0;
};

}  // namespace hh
