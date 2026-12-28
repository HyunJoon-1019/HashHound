#pragma once

#include <atomic>
#include <filesystem>
#include <vector>

#include "hh/scan/ScanEngine.h"

namespace hh {

// 폴더 순회는 호출한 스레드가, 파일 검사는 작업 스레드들이 맡는다.
// sink와 progress는 한 번에 한 스레드에서만 불린다. 결과 순서는 정해져 있지 않다.
class ParallelScanner {
public:
    // threads가 0이면 CPU 수에 맞춘다. 압축 검사가 메모리를 많이 쓰므로 kMaxThreads를 넘지 않는다.
    ParallelScanner(const ScanEngine& engine, unsigned threads = 0);

    void scan(const std::vector<std::filesystem::path>& roots, const ResultSink& sink,
              const std::atomic_bool& cancel, const ProgressSink& progress = {}) const;

    static constexpr unsigned kMaxThreads = 4;
    unsigned threads() const { return threads_; }

private:
    const ScanEngine& engine_;
    unsigned threads_;
};

}  // namespace hh
