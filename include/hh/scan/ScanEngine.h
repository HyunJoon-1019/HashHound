#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <vector>

#include "hh/analysis/HashList.h"
#include "hh/analysis/IAnalyzer.h"
#include "hh/scan/ScanOptions.h"

namespace hh {

using ResultSink = std::function<void(ScanResult&&)>;

// 순회와 분석기 실행만 담당한다. 판정 규칙은 각 분석기에 있다.
class ScanEngine {
public:
    void addAnalyzer(std::unique_ptr<IAnalyzer> analyzer);

    void setOptions(const ScanOptions& options) { options_ = options; }

    // 압축 내부에서 발견한 항목은 sink로 먼저 전달한다.
    ScanResult scanFile(const std::filesystem::path& file, const ResultSink& sink = {},
                        const std::atomic_bool* cancel = nullptr) const;
    void scan(const std::vector<std::filesystem::path>& roots, const ResultSink& sink,
              const std::atomic_bool& cancel) const;

private:
    void runAnalyzers(ScanResult& result, const std::string& header) const;

    std::vector<std::unique_ptr<IAnalyzer>> analyzers_;
    ScanOptions options_;
};

// 기본 분석기 구성
ScanEngine makeDefaultEngine(std::shared_ptr<const HashList> hashList);

}  // namespace hh
