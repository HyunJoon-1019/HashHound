#pragma once

#include <atomic>
#include <functional>

#include "hh/core/ScanResult.h"
#include "hh/scan/ScanOptions.h"

namespace hh {

class IArchiveReader;

// ZIP·7z·RAR 내부를 메모리에서만 풀어 검사한다. 문제가 있는 항목만 sink로 내보내고
// 컨테이너(parent)의 판정에 반영한다.
class ArchiveInspector {
public:
    using Analyze = std::function<void(ScanResult&, const std::string& header, const std::string& content)>;
    using Sink = std::function<void(ScanResult&&)>;

    ArchiveInspector(Analyze analyze, ArchiveLimits limits = {}) : analyze_(std::move(analyze)), limits_(limits) {}

    void inspect(ScanResult& parent, const Sink& sink, const std::atomic_bool* cancel) const;

private:
    struct Tally;
    void walk(IArchiveReader& archive, const std::string& prefix, int depth, Tally& tally, const Sink& sink,
              const std::atomic_bool* cancel) const;

    Analyze analyze_;
    ArchiveLimits limits_;
};

}  // namespace hh
