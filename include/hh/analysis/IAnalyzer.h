#pragma once

#include <string>

#include "hh/core/ScanResult.h"

namespace hh {

struct FileContext {
    const std::filesystem::path& path;
    const std::string& header;  // 파일 앞부분(최대 64KiB)
};

// 검사 항목 하나 = 구현 클래스 하나. 새 검사는 이 인터페이스만 구현해 등록한다.
// analyze()는 검사 스레드에서 호출되며 대상 파일을 절대 실행하지 않는다.
class IAnalyzer {
public:
    virtual ~IAnalyzer() = default;
    virtual void analyze(const FileContext& context, ScanResult& result) const = 0;
};

}  // namespace hh
