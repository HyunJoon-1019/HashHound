#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

namespace hh {

struct ZipEntry {
    std::string name;  // 항상 유효한 UTF-8
    std::uint64_t size = 0;
    bool directory = false;
    bool readable = false;  // 암호화/미지원 압축 방식이면 false
};

// miniz를 감싼 읽기 전용 ZIP 리더. 디스크에는 아무것도 풀지 않는다.
class ZipReader {
public:
    ZipReader();
    ~ZipReader();
    ZipReader(const ZipReader&) = delete;
    ZipReader& operator=(const ZipReader&) = delete;

    bool openFile(const std::filesystem::path& file);
    // data는 이 객체보다 오래 살아 있어야 한다.
    bool openMemory(const std::string& data);

    std::size_t count() const;
    bool entry(std::size_t index, ZipEntry& out) const;
    // limit보다 큰 항목은 풀지 않는다.
    bool extract(std::size_t index, std::uint64_t limit, std::string& out) const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

}  // namespace hh
