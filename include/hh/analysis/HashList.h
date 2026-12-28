#pragma once

#include <cstddef>
#include <filesystem>
#include <istream>
#include <string>
#include <unordered_map>

namespace hh {

// 형식: "<sha256> <이름>" 한 줄에 하나. '#'으로 시작하면 주석.
class HashList {
public:
    // 읽어 들인 항목 수를 돌려준다. 형식이 틀린 줄은 건너뛴다.
    std::size_t load(std::istream& input);
    std::size_t loadFile(const std::filesystem::path& file);

    const std::string* find(const std::string& sha256) const;
    std::size_t size() const noexcept { return entries_.size(); }
    const std::unordered_map<std::string, std::string>& entries() const noexcept { return entries_; }

private:
    std::unordered_map<std::string, std::string> entries_;
};

}  // namespace hh
