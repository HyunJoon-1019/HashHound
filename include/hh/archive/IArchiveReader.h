#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

#include "hh/core/FileType.h"

namespace hh {

struct ArchiveEntry {
    std::string name;  // 항상 유효한 UTF-8
    std::uint64_t size = 0;
    bool directory = false;
    bool readable = false;  // 암호화/미지원 방식이면 false
};

// 압축 파일을 앞에서부터 한 항목씩 읽는다. 디스크에는 아무것도 풀지 않는다.
class IArchiveReader {
public:
    virtual ~IArchiveReader() = default;
    // 다음 항목이 없거나 더 읽을 수 없으면 false. 뒤의 경우 failed()가 true다.
    virtual bool next(ArchiveEntry& entry) = 0;
    // 방금 next()로 받은 항목의 내용. limit보다 크면 false.
    virtual bool read(std::uint64_t limit, std::string& out) = 0;
    virtual bool failed() const = 0;
    // true면 항목을 건너뛰어도 압축을 풀어야 한다 (solid 압축). 건너뛴 크기도 예산에 넣는다.
    virtual bool sequential() const = 0;
};

// 내부를 읽을 수 있는 형식인가
bool canInspectArchive(FileType type) noexcept;

// 열지 못하면 nullptr. data는 리더보다 오래 살아 있어야 한다.
std::unique_ptr<IArchiveReader> openArchiveFile(const std::filesystem::path& file, FileType type);
std::unique_ptr<IArchiveReader> openArchiveMemory(const std::string& data, FileType type);

}  // namespace hh
