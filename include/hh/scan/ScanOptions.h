#pragma once

#include <cstddef>
#include <cstdint>

namespace hh {

// 압축 폭탄에 대비한 상한
struct ArchiveLimits {
    int maxDepth = 3;
    std::size_t maxEntries = 5000;
    std::uint64_t maxEntryBytes = 64ULL * 1024 * 1024;
    std::uint64_t maxTotalBytes = 512ULL * 1024 * 1024;
};

// 사용자가 바꿀 수 있는 검사 범위. 범위 때문에 건너뛴 것은 "검사 불가"로 남긴다.
struct ScanOptions {
    bool inspectArchives = true;
    ArchiveLimits archive;
    std::uint64_t maxFileBytes = 0;  // 0이면 제한 없음
};

}  // namespace hh
