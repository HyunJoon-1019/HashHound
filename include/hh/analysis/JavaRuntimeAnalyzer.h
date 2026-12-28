#pragma once

#include <array>
#include <optional>
#include <string>

#include "hh/analysis/IAnalyzer.h"

namespace hh {

using JavaVersion = std::array<int, 4>;

std::optional<JavaVersion> parseJavaVersion(const std::string& text);

struct JavaAdvisoryMatch {
    bool affected = false;
    std::string fixedVersion;  // 비어 있으면 해당 라인에 수정판이 없음
};

JavaAdvisoryMatch matchCve2026_114938(const JavaVersion& version);

// JDK/JRE의 release 파일을 읽어 버전을 확인한다. java는 실행하지 않는다.
class JavaRuntimeAnalyzer final : public IAnalyzer {
public:
    void analyze(const FileContext& context, ScanResult& result) const override;
};

}  // namespace hh
