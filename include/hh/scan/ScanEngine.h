#pragma once

#include <atomic>
#include <filesystem>
#include <functional>
#include <memory>
#include <vector>

#include "hh/analysis/HashList.h"
#include "hh/analysis/IAnalyzer.h"
#include "hh/analysis/RuleSet.h"
#include "hh/scan/ScanOptions.h"

namespace hh {

using ResultSink = std::function<void(ScanResult&&)>;
// 파일 하나를 검사하기 직전에 불린다.
using ProgressSink = std::function<void(const std::filesystem::path&)>;

// 파일 하나에 분석기를 실행한다. 폴더 검사는 ParallelScanner가 맡는다.
// 설정(addAnalyzer, setOptions)이 끝난 뒤의 scanFile은 여러 스레드에서 동시에 불러도 된다.
// 판정 규칙은 각 분석기에 있다.
class ScanEngine {
public:
    void addAnalyzer(std::unique_ptr<IAnalyzer> analyzer);

    void setOptions(const ScanOptions& options) { options_ = options; }

    // 압축 내부에서 발견한 항목은 sink로 먼저 전달한다.
    ScanResult scanFile(const std::filesystem::path& file, const ResultSink& sink = {},
                        const std::atomic_bool* cancel = nullptr) const;

private:
    void runAnalyzers(ScanResult& result, const std::string& header, const std::string* content = nullptr) const;

    std::vector<std::unique_ptr<IAnalyzer>> analyzers_;
    ScanOptions options_;
};

// 기본 분석기 구성
ScanEngine makeDefaultEngine(std::shared_ptr<const HashList> hashList,
                             std::shared_ptr<const RuleSet> rules = nullptr);

}  // namespace hh
